import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { DEFAULT_WHITELIST_TOOLS } from "./rules.js";
import {
  UNCERTAIN_DECISIONS,
  type CircuitBreakerConfig,
  type GeminiAutoConfig,
  type LoadedConfig,
  type RubricInstructions,
  type UncertainDecision,
} from "./types.js";

const MAX_INSTRUCTION_BYTES = 4096;

const ROOT_KEYS = new Set([
  "enabled",
  "model",
  "geminiApiPath",
  "requestTimeoutSec",
  "probabilityThreshold",
  "uncertainDecision",
  "contextBudgetBytes",
  "whitelistTools",
  "extraWhitelistTools",
  "blacklistPatterns",
  "instructions",
  "circuitBreaker",
  "diagnosticSnapshot",
]);

const INSTRUCTION_KEYS = new Set(["risk", "authorization", "policy"]);

const BREAKER_KEYS = new Set([
  "enabled",
  "maxConsecutiveDenials",
  "windowSize",
  "windowDenialThreshold",
]);

export const DEFAULT_CONFIG: GeminiAutoConfig = {
  enabled: true,
  model: "gemini-decision-2",
  geminiApiPath: "",
  requestTimeoutSec: 20,
  probabilityThreshold: 0.55,
  uncertainDecision: "force_ask",
  contextBudgetBytes: 24576,
  whitelistTools: [...DEFAULT_WHITELIST_TOOLS],
  extraWhitelistTools: [],
  blacklistPatterns: [],
  instructions: {},
  circuitBreaker: {
    enabled: true,
    maxConsecutiveDenials: 3,
    windowSize: 5,
    windowDenialThreshold: 4,
  },
  diagnosticSnapshot: false,
};

export function redactSecrets(text: string): string {
  return text
    .replace(/AIza[A-Za-z0-9_-]{10,}/g, "[REDACTED_KEY]")
    .replace(/ya29\.[A-Za-z0-9._-]+/g, "[REDACTED_TOKEN]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(/(x-goog-api-key["']?\s*[:=]\s*["']?)[^\s"',}]+/gi, "$1[REDACTED]");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  scope: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`Unknown config key '${scope}${key}'`);
    }
  }
}

function assertStringArray(value: unknown, key: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw new Error(`Config '${key}' must be an array of strings`);
  }
  return [...value];
}

function assertPositiveInt(value: unknown, key: string, min = 1): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min) {
    throw new Error(`Config '${key}' must be an integer >= ${min}`);
  }
  return value;
}

function parseBoolEnv(raw: string, name: string): boolean {
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1") return true;
  if (normalized === "false" || normalized === "0") return false;
  throw new Error(`Env ${name} must be true, false, 1, or 0`);
}

function parseUncertainDecision(raw: unknown, label: string): UncertainDecision {
  if (
    typeof raw === "string" &&
    (UNCERTAIN_DECISIONS as readonly string[]).includes(raw)
  ) {
    return raw as UncertainDecision;
  }
  throw new Error(
    `${label} must be one of: ${UNCERTAIN_DECISIONS.join(", ")}`,
  );
}

export function resolveConfigPath(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env.GEMINI_AUTO_CONFIG?.trim();
  if (explicit) return explicit;
  const xdgConfig = env.XDG_CONFIG_HOME?.trim();
  if (xdgConfig && isAbsolute(xdgConfig)) {
    return join(xdgConfig, "gemini-auto", "config.json");
  }
  return join(homedir(), ".config", "gemini-auto", "config.json");
}

export function resolveDataDir(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env.GEMINI_AUTO_DATA_DIR?.trim();
  if (explicit) return explicit;
  const pluginData = env.PLUGIN_DATA?.trim();
  if (pluginData) return pluginData;
  const xdgData = env.XDG_DATA_HOME?.trim();
  if (xdgData && isAbsolute(xdgData)) {
    return join(xdgData, "gemini-auto");
  }
  return join(homedir(), ".local", "share", "gemini-auto");
}

function parseInstructions(raw: unknown): RubricInstructions {
  if (!isPlainObject(raw)) {
    throw new Error("Config 'instructions' must be an object");
  }
  assertAllowedKeys(raw, INSTRUCTION_KEYS, "instructions.");
  const out: RubricInstructions = {};
  for (const key of ["risk", "authorization", "policy"] as const) {
    if (raw[key] === undefined) continue;
    const value = raw[key];
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new Error(`Config 'instructions.${key}' must be a non-empty string`);
    }
    if (Buffer.byteLength(value, "utf8") > MAX_INSTRUCTION_BYTES) {
      throw new Error(
        `Config 'instructions.${key}' exceeds ${MAX_INSTRUCTION_BYTES} UTF-8 bytes`,
      );
    }
    out[key] = value;
  }
  return out;
}

function parseBreaker(
  raw: unknown,
  base: CircuitBreakerConfig,
): CircuitBreakerConfig {
  if (!isPlainObject(raw)) {
    throw new Error("Config 'circuitBreaker' must be an object");
  }
  assertAllowedKeys(raw, BREAKER_KEYS, "circuitBreaker.");
  const next: CircuitBreakerConfig = { ...base };
  if (raw.enabled !== undefined) {
    if (typeof raw.enabled !== "boolean") {
      throw new Error("Config 'circuitBreaker.enabled' must be a boolean");
    }
    next.enabled = raw.enabled;
  }
  if (raw.maxConsecutiveDenials !== undefined) {
    next.maxConsecutiveDenials = assertPositiveInt(
      raw.maxConsecutiveDenials,
      "circuitBreaker.maxConsecutiveDenials",
    );
  }
  if (raw.windowSize !== undefined) {
    next.windowSize = assertPositiveInt(
      raw.windowSize,
      "circuitBreaker.windowSize",
    );
  }
  if (raw.windowDenialThreshold !== undefined) {
    next.windowDenialThreshold = assertPositiveInt(
      raw.windowDenialThreshold,
      "circuitBreaker.windowDenialThreshold",
    );
  }
  if (next.windowDenialThreshold > next.windowSize) {
    throw new Error(
      "Config 'circuitBreaker.windowDenialThreshold' cannot exceed 'windowSize'",
    );
  }
  return next;
}

export function parseConfigObject(raw: unknown): GeminiAutoConfig {
  if (!isPlainObject(raw)) {
    throw new Error("Config file root must be a JSON object");
  }
  assertAllowedKeys(raw, ROOT_KEYS, "");

  const cfg: GeminiAutoConfig = {
    ...DEFAULT_CONFIG,
    whitelistTools: [...DEFAULT_CONFIG.whitelistTools],
    extraWhitelistTools: [...DEFAULT_CONFIG.extraWhitelistTools],
    blacklistPatterns: [...DEFAULT_CONFIG.blacklistPatterns],
    instructions: { ...DEFAULT_CONFIG.instructions },
    circuitBreaker: { ...DEFAULT_CONFIG.circuitBreaker },
  };

  if (raw.enabled !== undefined) {
    if (typeof raw.enabled !== "boolean") {
      throw new Error("Config 'enabled' must be a boolean");
    }
    cfg.enabled = raw.enabled;
  }
  if (raw.model !== undefined) {
    if (typeof raw.model !== "string" || raw.model.trim().length === 0) {
      throw new Error("Config 'model' must be a non-empty string");
    }
    cfg.model = raw.model.trim();
  }
  if (raw.geminiApiPath !== undefined) {
    if (typeof raw.geminiApiPath !== "string") {
      throw new Error("Config 'geminiApiPath' must be a string");
    }
    cfg.geminiApiPath = raw.geminiApiPath.trim();
  }
  if (raw.requestTimeoutSec !== undefined) {
    const val = assertPositiveInt(raw.requestTimeoutSec, "requestTimeoutSec");
    if (val > 28) {
      throw new Error("Config 'requestTimeoutSec' must be between 1 and 28");
    }
    cfg.requestTimeoutSec = val;
  }
  if (raw.probabilityThreshold !== undefined) {
    if (
      typeof raw.probabilityThreshold !== "number" ||
      !Number.isFinite(raw.probabilityThreshold) ||
      raw.probabilityThreshold < 0 ||
      raw.probabilityThreshold > 1
    ) {
      throw new Error(
        "Config 'probabilityThreshold' must be a finite number between 0 and 1",
      );
    }
    cfg.probabilityThreshold = raw.probabilityThreshold;
  }
  if (raw.uncertainDecision !== undefined) {
    cfg.uncertainDecision = parseUncertainDecision(
      raw.uncertainDecision,
      "Config 'uncertainDecision'",
    );
  }
  if (raw.contextBudgetBytes !== undefined) {
    cfg.contextBudgetBytes = assertPositiveInt(
      raw.contextBudgetBytes,
      "contextBudgetBytes",
      1024,
    );
  }
  if (raw.whitelistTools !== undefined) {
    cfg.whitelistTools = assertStringArray(raw.whitelistTools, "whitelistTools");
  }
  if (raw.extraWhitelistTools !== undefined) {
    cfg.extraWhitelistTools = assertStringArray(
      raw.extraWhitelistTools,
      "extraWhitelistTools",
    );
  }
  if (raw.blacklistPatterns !== undefined) {
    cfg.blacklistPatterns = assertStringArray(
      raw.blacklistPatterns,
      "blacklistPatterns",
    );
  }
  if (raw.instructions !== undefined) {
    cfg.instructions = parseInstructions(raw.instructions);
  }
  if (raw.circuitBreaker !== undefined) {
    cfg.circuitBreaker = parseBreaker(raw.circuitBreaker, cfg.circuitBreaker);
  }
  if (raw.diagnosticSnapshot !== undefined) {
    if (typeof raw.diagnosticSnapshot !== "boolean") {
      throw new Error("Config 'diagnosticSnapshot' must be a boolean");
    }
    cfg.diagnosticSnapshot = raw.diagnosticSnapshot;
  }

  return cfg;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): LoadedConfig {
  const configPath = resolveConfigPath(env);
  const dataDir = resolveDataDir(env);
  const configFileExists = existsSync(configPath);

  let config: GeminiAutoConfig = {
    ...DEFAULT_CONFIG,
    whitelistTools: [...DEFAULT_CONFIG.whitelistTools],
    extraWhitelistTools: [...DEFAULT_CONFIG.extraWhitelistTools],
    blacklistPatterns: [...DEFAULT_CONFIG.blacklistPatterns],
    instructions: {},
    circuitBreaker: { ...DEFAULT_CONFIG.circuitBreaker },
  };

  if (configFileExists) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(configPath, "utf8")) as unknown;
    } catch (err) {
      throw new Error(
        `Invalid JSON in config file ${configPath}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
      );
    }
    config = parseConfigObject(parsed);
  }

  const envOverrides: string[] = [];

  if (env.GEMINI_AUTO_ENABLED !== undefined && env.GEMINI_AUTO_ENABLED !== "") {
    config.enabled = parseBoolEnv(
      env.GEMINI_AUTO_ENABLED,
      "GEMINI_AUTO_ENABLED",
    );
    envOverrides.push("GEMINI_AUTO_ENABLED");
  }
  if (env.GEMINI_AUTO_MODEL !== undefined && env.GEMINI_AUTO_MODEL.trim() !== "") {
    config.model = env.GEMINI_AUTO_MODEL.trim();
    envOverrides.push("GEMINI_AUTO_MODEL");
  }
  if (env.GEMINI_AUTO_CLI_PATH !== undefined) {
    config.geminiApiPath = env.GEMINI_AUTO_CLI_PATH.trim();
    envOverrides.push("GEMINI_AUTO_CLI_PATH");
  }
  if (env.GEMINI_AUTO_TIMEOUT !== undefined && env.GEMINI_AUTO_TIMEOUT.trim() !== "") {
    const parsed = Number(env.GEMINI_AUTO_TIMEOUT.trim());
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 28) {
      throw new Error("Env GEMINI_AUTO_TIMEOUT must be an integer between 1 and 28");
    }
    config.requestTimeoutSec = parsed;
    envOverrides.push("GEMINI_AUTO_TIMEOUT");
  }
  if (
    env.GEMINI_AUTO_THRESHOLD !== undefined &&
    env.GEMINI_AUTO_THRESHOLD.trim() !== ""
  ) {
    const parsed = Number(env.GEMINI_AUTO_THRESHOLD.trim());
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
      throw new Error(
        "Env GEMINI_AUTO_THRESHOLD must be a finite number between 0 and 1",
      );
    }
    config.probabilityThreshold = parsed;
    envOverrides.push("GEMINI_AUTO_THRESHOLD");
  }
  if (
    env.GEMINI_AUTO_UNCERTAIN_DECISION !== undefined &&
    env.GEMINI_AUTO_UNCERTAIN_DECISION.trim() !== ""
  ) {
    config.uncertainDecision = parseUncertainDecision(
      env.GEMINI_AUTO_UNCERTAIN_DECISION.trim(),
      "Env GEMINI_AUTO_UNCERTAIN_DECISION",
    );
    envOverrides.push("GEMINI_AUTO_UNCERTAIN_DECISION");
  }

  const compiledBlacklist: RegExp[] = [];
  for (const pattern of config.blacklistPatterns) {
    try {
      compiledBlacklist.push(new RegExp(pattern));
    } catch (err) {
      throw new Error(
        `Invalid regex in config 'blacklistPatterns': '${pattern}' (${err instanceof Error ? err.message : String(err)})`,
      );
    }
  }

  const effectiveWhitelist = new Set<string>([
    ...config.whitelistTools,
    ...config.extraWhitelistTools,
  ]);

  return {
    config,
    configPath,
    configFileExists,
    dataDir,
    envOverrides,
    compiledBlacklist,
    effectiveWhitelist,
  };
}

export function createStarterConfigJson(): string {
  const starter = {
    enabled: DEFAULT_CONFIG.enabled,
    model: DEFAULT_CONFIG.model,
    requestTimeoutSec: DEFAULT_CONFIG.requestTimeoutSec,
    probabilityThreshold: DEFAULT_CONFIG.probabilityThreshold,
    uncertainDecision: DEFAULT_CONFIG.uncertainDecision,
    extraWhitelistTools: [],
    blacklistPatterns: [],
    circuitBreaker: DEFAULT_CONFIG.circuitBreaker,
  };
  return `${JSON.stringify(starter, null, 2)}\n`;
}

export function writeStarterConfig(
  configPath: string,
  force: boolean,
): { written: boolean; configPath: string } {
  if (existsSync(configPath) && !force) {
    return { written: false, configPath };
  }
  mkdirSync(dirname(configPath), { recursive: true, mode: 0o700 });
  writeFileSync(configPath, createStarterConfigJson(), {
    encoding: "utf8",
    mode: 0o600,
  });
  return { written: true, configPath };
}
