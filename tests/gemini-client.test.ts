import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  parseDecisionOutput,
  resolveGeminiApiBinary,
  runGeminiDecision,
} from "../src/gemini-client.js";
import { DEFAULT_RUBRIC } from "../src/policy.js";

const TEST_ROOT = join(import.meta.dir, "..", ".test-tmp");

let dir: string;

beforeEach(() => {
  mkdirSync(TEST_ROOT, { recursive: true });
  dir = mkdtempSync(join(TEST_ROOT, "client-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const VALID_JSON = JSON.stringify({
  answers: {
    risk: {
      type: "choice",
      choice: "low",
      confidence: 0.9,
      probabilities: {
        low: 0.9,
        medium: 0.05,
        high: 0.02,
        critical: 0.01,
        unknown: 0.02,
      },
    },
    authorization: {
      type: "choice",
      choice: "high",
      confidence: 0.85,
      probabilities: { high: 0.85, medium: 0.1, low: 0.03, unknown: 0.02 },
    },
    policy: {
      type: "choice",
      choice: "permitted",
      confidence: 0.88,
      probabilities: {
        permitted: 0.88,
        prohibited: 0.01,
        needs_confirmation: 0.08,
        unknown: 0.03,
      },
    },
  },
  usage: { total_input_tokens: 410, total_output_tokens: 0, total_tokens: 410 },
});

function writeMockCli(scriptBody: string): string {
  const path = join(dir, "mock-gemini-api");
  writeFileSync(path, `#!/bin/sh\n${scriptBody}\n`, "utf8");
  chmodSync(path, 0o755);
  return path;
}

describe("gemini-client", () => {
  test("parses valid response and rejects malformed answers", () => {
    const parsed = parseDecisionOutput(VALID_JSON, "gemini-decision-2", 250, 1);
    expect(parsed.answers.risk.choice).toBe("low");
    expect(parsed.usage.inputTokens).toBe(410);
    expect(parsed.usage.outputTokens).toBe(0);

    expect(() =>
      parseDecisionOutput("not json", "gemini-decision-2", 10, 1),
    ).toThrow();
    expect(() =>
      parseDecisionOutput(JSON.stringify({}), "gemini-decision-2", 10, 1),
    ).toThrow();
    const badChoice = JSON.parse(VALID_JSON);
    badChoice.answers.risk.choice = "bogus";
    expect(() =>
      parseDecisionOutput(
        JSON.stringify(badChoice),
        "gemini-decision-2",
        10,
        1,
      ),
    ).toThrow();
    const badType = JSON.parse(VALID_JSON);
    badType.answers.policy.type = "noul";
    expect(() =>
      parseDecisionOutput(JSON.stringify(badType), "gemini-decision-2", 10, 1),
    ).toThrow();
    const mismatch = JSON.parse(VALID_JSON);
    mismatch.answers.risk.choice = "low";
    mismatch.answers.risk.probabilities = {
      low: 0.2,
      medium: 0.6,
      high: 0.1,
      critical: 0.05,
      unknown: 0.05,
    };
    expect(() =>
      parseDecisionOutput(JSON.stringify(mismatch), "gemini-decision-2", 10, 1),
    ).toThrow("does not match maximum probability");
  });

  test("executes mock CLI binary over stdin and parses JSON output", async () => {
    const mock = writeMockCli(
      `cat >/dev/null\nprintf '%s' '${VALID_JSON}'`,
    );
    const result = await runGeminiDecision("test input", DEFAULT_RUBRIC, {
      model: "gemini-decision-2",
      geminiApiPath: mock,
      requestTimeoutSec: 5,
    });
    expect(result.attempts).toBe(1);
    expect(result.answers.policy.choice).toBe("permitted");
  });

  test("retries once on exit 1 and succeeds on second attempt", async () => {
    const flag = join(dir, "failed-once");
    const mock = writeMockCli(
      `cat >/dev/null\nif [ ! -f "${flag}" ]; then touch "${flag}"; echo "temporary 503" >&2; exit 1; fi\nprintf '%s' '${VALID_JSON}'`,
    );
    const result = await runGeminiDecision("test input", DEFAULT_RUBRIC, {
      model: "gemini-decision-2",
      geminiApiPath: mock,
      requestTimeoutSec: 5,
    });
    expect(result.attempts).toBe(2);
  });

  test("does not retry exit 2 or 3 and redacts secrets in errors", async () => {
    const counter = join(dir, "count");
    const mockAuth = writeMockCli(
      `echo x >> "${counter}"\necho "bad key AIzaSySecretKey123456789" >&2\nexit 3`,
    );
    let errMsg = "";
    try {
      await runGeminiDecision("test", DEFAULT_RUBRIC, {
        model: "gemini-decision-2",
        geminiApiPath: mockAuth,
        requestTimeoutSec: 5,
      });
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
    }
    expect(errMsg).toContain("exit 3");
    expect(errMsg).not.toContain("AIzaSySecretKey");
    const countText = await Bun.file(counter).text();
    expect(countText.trim().split("\n")).toHaveLength(1);
  });

  test("kills timed out CLI process", async () => {
    const mock = writeMockCli("sleep 5");
    await expect(
      runGeminiDecision("test", DEFAULT_RUBRIC, {
        model: "gemini-decision-2",
        geminiApiPath: mock,
        requestTimeoutSec: 1,
      }),
    ).rejects.toThrow("timed out");
  });

  test("throws when explicit geminiApiPath is not executable", () => {
    expect(() =>
      resolveGeminiApiBinary(join(dir, "nonexistent")),
    ).toThrow("not executable");
  });
});
