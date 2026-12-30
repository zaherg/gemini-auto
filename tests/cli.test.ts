import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runCli } from "../src/cli.js";

const TEST_ROOT = join(import.meta.dir, "..", ".test-tmp");

let dir: string;

beforeEach(() => {
  mkdirSync(TEST_ROOT, { recursive: true });
  dir = mkdtempSync(join(TEST_ROOT, "cli-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("cli doctor", () => {
  test("reports local gemini-api readiness, auth, dist files, and hook conflicts", async () => {
    const fakeAgyDir = join(dir, "agy-config");
    mkdirSync(fakeAgyDir, { recursive: true });
    writeFileSync(
      join(fakeAgyDir, "hooks.json"),
      JSON.stringify({ "any-auto": { enabled: true } }),
      "utf8",
    );

    const chunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }) as typeof process.stdout.write;

    let code = -1;
    try {
      code = await runCli(["doctor", "--json"], {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GEMINI_AUTO_CONFIG: join(dir, "config.json"),
        GEMINI_AUTO_DATA_DIR: join(dir, "data"),
        AGY_CONFIG_DIR: fakeAgyDir,
      });
    } finally {
      process.stdout.write = origWrite;
    }

    expect(code).toBe(0);
    const report = JSON.parse(chunks.join("")) as {
      ok: boolean;
      configOk: boolean;
      config: { autonomousMode: string };
      geminiApi: { path: string | null; authConfigured: boolean; authSources: string[] };
      dist: Array<{ path: string; exists: boolean }>;
      warnings: string[];
      errors: string[];
    };
    expect(report.ok).toBe(true);
    expect(report.configOk).toBe(true);
    expect(report.config.autonomousMode).toBe("inherit");
    expect(report.geminiApi.path).not.toBeNull();
    expect(report.geminiApi.authConfigured).toBe(true);
    expect(report.dist.every((d) => d.exists)).toBe(true);
    expect(report.warnings.some((w) => w.includes("any-auto"))).toBe(true);
    expect(report.errors).toEqual([]);
  });
});
