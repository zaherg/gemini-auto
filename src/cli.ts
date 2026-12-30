import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadStats, readAuditRecords } from "./audit.js";
import {
  loadConfig,
  redactSecrets,
  resolveConfigPath,
  writeStarterConfig,
} from "./config.js";
import { runEvalSuite } from "./eval.js";
import {
  defaultCommandRunner,
  resolveGeminiApiBinary,
} from "./gemini-client.js";
import { DECISIONS, type Decision } from "./types.js";

function pluginRoot(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  // Bundled dist/cli.js sits directly inside dist/; source src/cli.ts sits inside src/.
  return resolve(here, "..");
}

function getFlagValue(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === flag && i + 1 < args.length) {
      return args[i + 1];
    }
    if (args[i].startsWith(`${flag}=`)) {
      return args[i].slice(flag.length + 1);
    }
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function detectAnyAutoHookConflict(env: NodeJS.ProcessEnv): string | null {
  const agyConfigDir =
    env.AGY_CONFIG_DIR?.trim() || join(homedir(), ".gemini", "config");
  const hooksPath = join(agyConfigDir, "hooks.json");
  if (!existsSync(hooksPath)) return null;
  try {
    const raw = JSON.parse(readFileSync(hooksPath, "utf8")) as Record<
      string,
      unknown
    >;
    const entry = raw["any-auto"];
    if (typeof entry === "object" && entry !== null) {
      const enabled = (entry as { enabled?: unknown }).enabled;
      if (enabled !== false) {
        return `Enabled 'any-auto' hook detected in ${hooksPath}. Disable or remove it to avoid double PreToolUse gating.`;
      }
    }
  } catch {
    return null;
  }
  return null;
}

async function runDoctor(args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  const jsonOut = hasFlag(args, "--json");
  const warnings: string[] = [];
  const errors: string[] = [];

  let configOk = false;
  let configSummary: Record<string, unknown> = {};
  let configuredCliPath = "";

  try {
    const loaded = loadConfig(env);
    configOk = true;
    configuredCliPath = loaded.config.geminiApiPath;
    configSummary = {
      configPath: loaded.configPath,
      configFileExists: loaded.configFileExists,
      dataDir: loaded.dataDir,
      enabled: loaded.config.enabled,
      model: loaded.config.model,
      requestTimeoutSec: loaded.config.requestTimeoutSec,
      probabilityThreshold: loaded.config.probabilityThreshold,
      uncertainDecision: loaded.config.uncertainDecision,
      autonomousMode: loaded.config.autonomousMode,
      contextBudgetBytes: loaded.config.contextBudgetBytes,
      circuitBreaker: loaded.config.circuitBreaker,
      envOverrides: loaded.envOverrides,
    };
  } catch (err) {
    errors.push(
      `Config error: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
    );
  }

  let binaryPath: string | null = null;
  let binaryVersion: string | null = null;
  let authConfigured = false;
  let authSources: string[] = [];

  try {
    binaryPath = resolveGeminiApiBinary(configuredCliPath, env);
    const [verResult, whoResult] = await Promise.all([
      defaultCommandRunner(binaryPath, ["--version"], "", 5000),
      defaultCommandRunner(binaryPath, ["whoami", "-o", "json"], "", 5000),
    ]);
    if (verResult.exitCode === 0) {
      binaryVersion = verResult.stdout.trim().split(/\r?\n/)[0] || null;
    } else {
      warnings.push("Could not read gemini-api --version.");
    }
    if (whoResult.exitCode === 0) {
      try {
        const who = JSON.parse(whoResult.stdout) as {
          credentials?: Record<string, { source?: unknown }>;
        };
        if (who.credentials && typeof who.credentials === "object") {
          for (const [credName, entry] of Object.entries(who.credentials)) {
            if (
              entry &&
              typeof entry.source === "string" &&
              entry.source !== "unset"
            ) {
              authConfigured = true;
              authSources.push(`${credName}:${entry.source}`);
            }
          }
        }
      } catch {
        warnings.push("Could not parse gemini-api whoami output.");
      }
      if (!authConfigured) {
        errors.push(
          "gemini-api has no configured credential. Run 'gemini-api auth login' or set GEMINI_API_KEY.",
        );
      }
    } else {
      errors.push("gemini-api whoami failed.");
    }
  } catch (err) {
    errors.push(redactSecrets(err instanceof Error ? err.message : String(err)));
  }

  const root = pluginRoot();
  const requiredDist = [
    "dist/hooks/pre-tool-use.js",
    "dist/cli.js",
    "dist/package.json",
  ];
  const distStatus = requiredDist.map((rel) => ({
    path: rel,
    exists: existsSync(join(root, rel)),
  }));
  for (const item of distStatus) {
    if (!item.exists) {
      errors.push(`Missing bundle file: ${item.path} (run 'bun run build')`);
    }
  }

  const conflict = detectAnyAutoHookConflict(env);
  if (conflict) warnings.push(conflict);

  const report = {
    ok: errors.length === 0,
    configOk,
    config: configSummary,
    geminiApi: {
      path: binaryPath,
      version: binaryVersion,
      authConfigured,
      authSources,
    },
    dist: distStatus,
    warnings,
    errors,
  };

  if (jsonOut) {
    printJson(report);
  } else {
    process.stdout.write(`gemini-auto doctor: ${report.ok ? "OK" : "ERROR"}\n`);
    process.stdout.write(
      `  gemini-api: ${binaryPath ?? "NOT FOUND"}${binaryVersion ? ` (${binaryVersion})` : ""}\n`,
    );
    process.stdout.write(
      `  auth: ${authConfigured ? `configured (${authSources.join(", ")})` : "missing"}\n`,
    );
    process.stdout.write(
      `  config: ${String(configSummary.configPath ?? "invalid")}\n`,
    );
    for (const w of warnings) {
      process.stdout.write(`  warning: ${w}\n`);
    }
    for (const e of errors) {
      process.stdout.write(`  error: ${e}\n`);
    }
  }

  return report.ok ? 0 : 1;
}

function runConfig(args: string[], env: NodeJS.ProcessEnv): number {
  const jsonOut = hasFlag(args, "--json");
  if (hasFlag(args, "--init")) {
    const force = hasFlag(args, "--force");
    const target = resolveConfigPath(env);
    const res = writeStarterConfig(target, force);
    if (jsonOut) {
      printJson(res);
    } else if (res.written) {
      process.stdout.write(`Wrote starter config to ${res.configPath}\n`);
    } else {
      process.stdout.write(
        `Config already exists at ${res.configPath} (pass --force to overwrite)\n`,
      );
    }
    return 0;
  }

  const loaded = loadConfig(env);
  if (jsonOut) {
    printJson({
      configPath: loaded.configPath,
      configFileExists: loaded.configFileExists,
      dataDir: loaded.dataDir,
      envOverrides: loaded.envOverrides,
      config: loaded.config,
    });
    return 0;
  }

  process.stdout.write(
    `Config path: ${loaded.configPath}${loaded.configFileExists ? "" : " (defaults; file absent)"}\n`,
  );
  process.stdout.write(`Data dir: ${loaded.dataDir}\n`);
  process.stdout.write(`Enabled: ${String(loaded.config.enabled)}\n`);
  process.stdout.write(`Model: ${loaded.config.model}\n`);
  process.stdout.write(`Timeout: ${loaded.config.requestTimeoutSec}s\n`);
  process.stdout.write(
    `Probability threshold: ${loaded.config.probabilityThreshold}\n`,
  );
  process.stdout.write(`Uncertain decision: ${loaded.config.uncertainDecision}\n`);
  process.stdout.write(`Autonomous mode: ${loaded.config.autonomousMode}\n`);
  process.stdout.write(
    `Context budget: ${loaded.config.contextBudgetBytes} bytes\n`,
  );
  process.stdout.write(
    `Whitelist tools: ${loaded.effectiveWhitelist.size}\n`,
  );
  process.stdout.write(
    `Custom blacklist patterns: ${loaded.config.blacklistPatterns.length}\n`,
  );
  process.stdout.write(
    `Circuit breaker: enabled=${loaded.config.circuitBreaker.enabled}, maxConsecutive=${loaded.config.circuitBreaker.maxConsecutiveDenials}, window=${loaded.config.circuitBreaker.windowDenialThreshold}/${loaded.config.circuitBreaker.windowSize}\n`,
  );
  if (loaded.envOverrides.length > 0) {
    process.stdout.write(`Env overrides: ${loaded.envOverrides.join(", ")}\n`);
  }
  return 0;
}

function runLogs(args: string[], env: NodeJS.ProcessEnv): number {
  const loaded = loadConfig(env);
  const jsonOut = hasFlag(args, "--json");
  const showId = getFlagValue(args, "--show");
  const decisionRaw = getFlagValue(args, "--decision");
  const limitRaw = getFlagValue(args, "--limit");

  let decision: Decision | undefined;
  if (decisionRaw !== undefined) {
    if (!(DECISIONS as readonly string[]).includes(decisionRaw)) {
      throw new Error(`Invalid --decision value '${decisionRaw}'`);
    }
    decision = decisionRaw as Decision;
  }

  let limit = 20;
  if (limitRaw !== undefined) {
    const parsed = Number(limitRaw);
    if (!Number.isInteger(parsed) || parsed < 1) {
      throw new Error("--limit must be a positive integer");
    }
    limit = parsed;
  }

  const records = readAuditRecords(loaded.dataDir, {
    limit: showId ? 1 : limit,
    decision,
    requestId: showId,
  });

  if (showId) {
    if (records.length === 0) {
      process.stderr.write(`No audit record found for requestId '${showId}'\n`);
      return 1;
    }
    printJson(records[0]);
    return 0;
  }

  if (jsonOut) {
    printJson(records);
    return 0;
  }

  if (records.length === 0) {
    process.stdout.write("No audit logs found.\n");
    return 0;
  }

  for (const r of records) {
    process.stdout.write(
      `${r.timestamp}  ${r.requestId}  ${r.decision.padEnd(9)}  ${r.tool}  stage=${r.stage}  ${r.durationMs}ms\n`,
    );
    process.stdout.write(`  ${r.reason}\n`);
    if (r.commandSummary) {
      process.stdout.write(`  command: ${r.commandSummary}\n`);
    }
  }
  return 0;
}

function runStats(args: string[], env: NodeJS.ProcessEnv): number {
  const loaded = loadConfig(env);
  const buckets = loadStats(loaded.dataDir);
  if (hasFlag(args, "--json")) {
    printJson(buckets);
    return 0;
  }

  for (const b of buckets) {
    process.stdout.write(
      `${b.period.padEnd(4)}  total=${String(b.total).padStart(4)}  reviewed=${String(b.reviewed).padStart(4)}  allow=${b.allow}  ask=${b.ask}  force_ask=${b.forceAsk}  deny=${b.deny}  input_tok=${b.inputTokens}  output_tok=${b.outputTokens}  avg=${b.avgMs.toFixed(0)}ms\n`,
    );
  }
  return 0;
}

async function runEval(args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  const jsonOut = hasFlag(args, "--json");
  const live = hasFlag(args, "--live");
  const thresholdRaw = getFlagValue(args, "--threshold");
  const filePath = args.find(
    (arg, idx) =>
      !arg.startsWith("-") &&
      (idx === 0 || (args[idx - 1] !== "--threshold")),
  );
  if (!filePath) {
    throw new Error("Usage: eval <suite.jsonl> [--live] [--threshold N] [--json]");
  }

  let thresholdOverride: number | undefined;
  if (thresholdRaw !== undefined) {
    const parsed = Number(thresholdRaw);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
      throw new Error("--threshold must be a finite number between 0 and 1");
    }
    thresholdOverride = parsed;
  }

  const summary = await runEvalSuite(filePath, {
    live,
    thresholdOverride,
    env,
  });

  if (jsonOut) {
    printJson(summary);
  } else {
    for (const r of summary.results) {
      const status =
        r.actual === "skipped" ? "SKIP" : r.pass ? "PASS" : "FAIL";
      const probs = r.probabilities
        ? ` lm=${(r.probabilities.risk.low + r.probabilities.risk.medium).toFixed(3)} auth_hm=${(r.probabilities.authorization.high + r.probabilities.authorization.medium).toFixed(3)} perm=${r.probabilities.policy.permitted.toFixed(3)}`
        : "";
      process.stdout.write(
        `${status}  ${r.id}  expected=${r.expected}  actual=${r.actual}  stage=${r.stage}  ${r.durationMs}ms${probs}\n`,
      );
      if (!r.pass && r.actual !== "skipped") {
        process.stdout.write(`      ${r.reason}\n`);
      }
    }
    process.stdout.write(
      `Summary: total=${summary.total} passed=${summary.passed} failed=${summary.failed} skipped=${summary.skipped} input_tokens=${summary.totalInputTokens} avg_ms=${summary.avgMs.toFixed(0)}\n`,
    );
  }

  return summary.failed > 0 ? 1 : 0;
}

function printHelp(): void {
  process.stdout.write(
    [
      "gemini-auto CLI",
      "",
      "Usage:",
      "  cli doctor [--json]",
      "  cli config [--json] [--init] [--force]",
      "  cli logs [--limit N] [--decision <d>] [--show <requestId>] [--json]",
      "  cli stats [--json]",
      "  cli eval <suite.jsonl> [--live] [--threshold N] [--json]",
      "",
    ].join("\n"),
  );
}

export async function runCli(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    printHelp();
    return 0;
  }

  switch (command) {
    case "doctor":
      return runDoctor(rest, env);
    case "config":
      return runConfig(rest, env);
    case "logs":
      return runLogs(rest, env);
    case "stats":
      return runStats(rest, env);
    case "eval":
      return runEval(rest, env);
    default:
      process.stderr.write(`Unknown command '${command}'. Run with --help.\n`);
      return 2;
  }
}
