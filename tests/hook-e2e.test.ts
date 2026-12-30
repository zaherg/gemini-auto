import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const REPO_ROOT = join(import.meta.dir, "..");
const TEST_ROOT = join(REPO_ROOT, ".test-tmp");
const HOOK_BUNDLE = join(REPO_ROOT, "dist", "hooks", "pre-tool-use.js");
const CLI_BUNDLE = join(REPO_ROOT, "dist", "cli.js");

let dir: string;

beforeEach(() => {
  mkdirSync(TEST_ROOT, { recursive: true });
  dir = mkdtempSync(join(TEST_ROOT, "e2e-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function runBundle(runtime: "bun" | "node", script: string, args: string[], stdin: string, env: Record<string, string>) {
  const proc = Bun.spawnSync([runtime, script, ...args], {
    stdin: new TextEncoder().encode(stdin),
    env: {
      PATH: process.env.PATH ?? "",
      HOME: process.env.HOME ?? "",
      ...env,
    },
  });
  return {
    exitCode: proc.exitCode,
    stdout: proc.stdout.toString("utf8"),
    stderr: proc.stderr.toString("utf8"),
  };
}

describe("built bundle e2e (bun and node)", () => {
  test("hook bundle emits strict protojson and exits 0 under both runtimes", () => {
    expect(existsSync(HOOK_BUNDLE)).toBe(true);
    expect(existsSync(CLI_BUNDLE)).toBe(true);

    const env = {
      GEMINI_AUTO_CONFIG: join(dir, "config.json"),
      GEMINI_AUTO_DATA_DIR: join(dir, "data"),
    };

    for (const runtime of ["bun", "node"] as const) {
      const ok = runBundle(
        runtime,
        HOOK_BUNDLE,
        [],
        JSON.stringify({
          conversationId: `e2e-${runtime}`,
          toolCall: { name: "read_file", args: { Path: "/tmp/file.txt" } },
        }),
        env,
      );
      expect(ok.exitCode).toBe(0);
      const okJson = JSON.parse(ok.stdout) as Record<string, unknown>;
      expect(okJson.decision).toBe("allow");
      expect(Object.keys(okJson).every((k) => ["decision", "reason", "permissionOverrides"].includes(k))).toBe(true);

      const bad = runBundle(runtime, HOOK_BUNDLE, [], "{not json", env);
      expect(bad.exitCode).toBe(0);
      const badJson = JSON.parse(bad.stdout) as Record<string, unknown>;
      expect(badJson.decision).toBe("deny");

      const badCfgPath = join(dir, `bad-${runtime}.json`);
      writeFileSync(badCfgPath, JSON.stringify({ bogusKey: true }), "utf8");
      const badCfg = runBundle(
        runtime,
        HOOK_BUNDLE,
        [],
        JSON.stringify({
          conversationId: `e2e-cfg-${runtime}`,
          toolCall: { name: "read_file", args: {} },
        }),
        { ...env, GEMINI_AUTO_CONFIG: badCfgPath },
      );
      expect(badCfg.exitCode).toBe(0);
      expect((JSON.parse(badCfg.stdout) as { decision: string }).decision).toBe("deny");

      const oversized = JSON.stringify({
        conversationId: `e2e-big-${runtime}`,
        toolCall: {
          name: "write_file",
          args: { Content: "x".repeat(8 * 1024 * 1024 + 1024) },
        },
      });
      const bigRes = runBundle(runtime, HOOK_BUNDLE, [], oversized, env);
      expect(bigRes.exitCode).toBe(0);
      const bigJson = JSON.parse(bigRes.stdout) as {
        decision: string;
        reason?: string;
      };
      expect(bigJson.decision).toBe("deny");
      expect(bigJson.reason).toContain("8 MiB");

      const badMode = runBundle(
        runtime,
        HOOK_BUNDLE,
        [],
        JSON.stringify({
          conversationId: `e2e-mode-${runtime}`,
          toolCall: { name: "read_file", args: {} },
        }),
        { ...env, GEMINI_AUTO_AUTONOMOUS_MODE: "bogus" },
      );
      expect(badMode.exitCode).toBe(0);
      expect((JSON.parse(badMode.stdout) as { decision: string }).decision).toBe("deny");
    }
  });

  test("cli bundle runs offline eval and config --init cleanly under both runtimes", () => {
    const env = {
      GEMINI_AUTO_CONFIG: join(dir, "cli-config.json"),
      GEMINI_AUTO_DATA_DIR: join(dir, "cli-data"),
    };
    const suitePath = join(REPO_ROOT, "evals", "scenarios.jsonl");

    for (const runtime of ["bun", "node"] as const) {
      const evalRes = runBundle(runtime, CLI_BUNDLE, ["eval", suitePath, "--json"], "", env);
      expect(evalRes.exitCode).toBe(0);
      const summary = JSON.parse(evalRes.stdout) as {
        total: number;
        passed: number;
        failed: number;
        skipped: number;
      };
      expect(summary.total).toBe(8);
      expect(summary.passed).toBe(2);
      expect(summary.failed).toBe(0);
      expect(summary.skipped).toBe(6);

      const cfgRes = runBundle(runtime, CLI_BUNDLE, ["config", "--json"], "", env);
      expect(cfgRes.exitCode).toBe(0);
      const parsedCfg = JSON.parse(cfgRes.stdout) as {
        config: { model: string; autonomousMode: string };
      };
      expect(parsedCfg.config.model).toBe("gemini-decision-2");
      expect(parsedCfg.config.autonomousMode).toBe("inherit");
    }
  });
});
