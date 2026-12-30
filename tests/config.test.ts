import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  DEFAULT_CONFIG,
  loadConfig,
  parseConfigObject,
  redactSecrets,
  writeStarterConfig,
} from "../src/config.js";

const TEST_ROOT = join(import.meta.dir, "..", ".test-tmp");

let dir: string;

beforeEach(() => {
  mkdirSync(TEST_ROOT, { recursive: true });
  dir = mkdtempSync(join(TEST_ROOT, "config-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("config", () => {
  test("returns defaults when config file does not exist", () => {
    const loaded = loadConfig({
      GEMINI_AUTO_CONFIG: join(dir, "missing.json"),
      GEMINI_AUTO_DATA_DIR: join(dir, "data"),
    });
    expect(loaded.configFileExists).toBe(false);
    expect(loaded.config.model).toBe(DEFAULT_CONFIG.model);
    expect(loaded.config.probabilityThreshold).toBe(0.55);
    expect(loaded.config.uncertainDecision).toBe("force_ask");
    expect(loaded.config.autonomousMode).toBe("inherit");
    expect(loaded.effectiveWhitelist.has("read_file")).toBe(true);
  });

  test("loads file overrides and applies env overrides on top", () => {
    const cfgPath = join(dir, "config.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        model: "gemini-decision-1",
        probabilityThreshold: 0.7,
        uncertainDecision: "ask",
        autonomousMode: "off",
        extraWhitelistTools: ["my_safe_tool"],
        blacklistPatterns: ["danger-cmd"],
        instructions: { risk: "Custom risk rule" },
        circuitBreaker: { maxConsecutiveDenials: 5 },
      }),
      "utf8",
    );

    const loaded = loadConfig({
      GEMINI_AUTO_CONFIG: cfgPath,
      GEMINI_AUTO_DATA_DIR: join(dir, "data"),
      GEMINI_AUTO_MODEL: "gemini-decision-2",
      GEMINI_AUTO_THRESHOLD: "0.62",
      GEMINI_AUTO_ENABLED: "false",
      GEMINI_AUTO_AUTONOMOUS_MODE: "routine",
    });
    expect(loaded.config.enabled).toBe(false);
    expect(loaded.config.model).toBe("gemini-decision-2");
    expect(loaded.config.probabilityThreshold).toBe(0.62);
    expect(loaded.config.uncertainDecision).toBe("ask");
    expect(loaded.config.autonomousMode).toBe("routine");
    expect(loaded.config.circuitBreaker.maxConsecutiveDenials).toBe(5);
    expect(loaded.effectiveWhitelist.has("my_safe_tool")).toBe(true);
    expect(loaded.compiledBlacklist).toHaveLength(1);
    expect(loaded.envOverrides).toEqual([
      "GEMINI_AUTO_ENABLED",
      "GEMINI_AUTO_MODEL",
      "GEMINI_AUTO_THRESHOLD",
      "GEMINI_AUTO_AUTONOMOUS_MODE",
    ]);
  });

  test("rejects unknown keys and invalid ranges", () => {
    expect(() => parseConfigObject({ unknownKey: true })).toThrow(
      "Unknown config key 'unknownKey'",
    );
    expect(() => parseConfigObject({ instructions: { extra: "x" } })).toThrow(
      "Unknown config key 'instructions.extra'",
    );
    expect(() => parseConfigObject({ circuitBreaker: { foo: 1 } })).toThrow(
      "Unknown config key 'circuitBreaker.foo'",
    );
    expect(() => parseConfigObject({ requestTimeoutSec: 30 })).toThrow();
    expect(() => parseConfigObject({ probabilityThreshold: 1.1 })).toThrow();
    expect(() =>
      parseConfigObject({
        circuitBreaker: { windowSize: 3, windowDenialThreshold: 4 },
      }),
    ).toThrow();
    expect(() =>
      parseConfigObject({ instructions: { policy: "   " } }),
    ).toThrow();
    expect(() =>
      parseConfigObject({ instructions: { policy: "a".repeat(4097) } }),
    ).toThrow();
    expect(() => parseConfigObject({ autonomousMode: "yolo" })).toThrow(
      "Config 'autonomousMode' must be one of: off, inherit, routine",
    );
    expect(() =>
      loadConfig({
        GEMINI_AUTO_CONFIG: join(dir, "missing.json"),
        GEMINI_AUTO_DATA_DIR: join(dir, "data"),
        GEMINI_AUTO_AUTONOMOUS_MODE: "invalid",
      }),
    ).toThrow("Env GEMINI_AUTO_AUTONOMOUS_MODE must be one of: off, inherit, routine");
  });

  test("writeStarterConfig is idempotent unless forced", () => {
    const cfgPath = join(dir, "nested", "config.json");
    expect(writeStarterConfig(cfgPath, false).written).toBe(true);
    expect(
      parseConfigObject(JSON.parse(readFileSync(cfgPath, "utf8"))).autonomousMode,
    ).toBe("inherit");
    expect(writeStarterConfig(cfgPath, false).written).toBe(false);
    expect(writeStarterConfig(cfgPath, true).written).toBe(true);
  });

  test("redacts token-like secrets from errors", () => {
    const raw =
      'error AIzaSyTestKey1234567890 Bearer abc.def-ghi Basic dXNlcjpwYXNz x-goog-api-key: secret123 x-api-key: apikey456 ya29.token123 https://alice:hunter2@host.example/api curl -u bob:pw123 curl -ucarl:pw456 {"password":"secretpw","access_token":"acctok"} API_TOKEN=tokval123 ghp_1234567890abcdef1234 sk-1234567890abcdef1234 grep -ufoo';
    const redacted = redactSecrets(raw);
    expect(redacted).not.toContain("AIzaSyTestKey");
    expect(redacted).not.toContain("abc.def-ghi");
    expect(redacted).not.toContain("dXNlcjpwYXNz");
    expect(redacted).not.toContain("secret123");
    expect(redacted).not.toContain("apikey456");
    expect(redacted).not.toContain("ya29.token123");
    expect(redacted).not.toContain("hunter2");
    expect(redacted).not.toContain("pw123");
    expect(redacted).not.toContain("pw456");
    expect(redacted).not.toContain("secretpw");
    expect(redacted).not.toContain("acctok");
    expect(redacted).not.toContain("tokval123");
    expect(redacted).not.toContain("ghp_1234567890");
    expect(redacted).not.toContain("sk-1234567890");
    expect(redacted).toContain("grep -ufoo");

    const start = performance.now();
    expect(redactSecrets("a".repeat(20000))).toHaveLength(20000);
    expect(performance.now() - start).toBeLessThan(50);
  });

  test("fails closed on broken symlink config instead of loading defaults", () => {
    const brokenCfg = join(dir, "broken-config.json");
    symlinkSync(join(dir, "does-not-exist.json"), brokenCfg);
    expect(() =>
      loadConfig({
        GEMINI_AUTO_CONFIG: brokenCfg,
        GEMINI_AUTO_DATA_DIR: join(dir, "data"),
      }),
    ).toThrow("Cannot read config file");
  });
});
