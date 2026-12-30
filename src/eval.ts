import { readFileSync } from "node:fs";
import { loadConfig } from "./config.js";
import type { CommandRunner } from "./gemini-client.js";
import { evaluateActionCore } from "./pipeline.js";
import {
  DECISIONS,
  isPlainObject,
  type Decision,
  type HookPayload,
  type Probabilities,
} from "./types.js";

export interface EvalCase {
  id: string;
  tags?: string[];
  input: HookPayload;
  expected: { decision: Decision };
  reason?: string;
}

export interface EvalCaseResult {
  id: string;
  expected: Decision;
  actual: Decision | "skipped";
  stage: string;
  pass: boolean;
  reason: string;
  risk?: string;
  authorization?: string;
  policy?: string;
  probabilities?: Probabilities;
  inputTokens?: number | null;
  durationMs: number;
  error?: string;
}

export interface EvalSummary {
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  totalInputTokens: number;
  avgMs: number;
  results: EvalCaseResult[];
}

export function loadEvalSuite(filePath: string): EvalCase[] {
  const raw = readFileSync(filePath, "utf8");
  const lines = raw.split(/\r?\n/);
  const cases: EvalCase[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      throw new Error(`Invalid JSON on line ${i + 1} of ${filePath}`);
    }
    if (
      !isPlainObject(parsed) ||
      typeof parsed.id !== "string" ||
      !isPlainObject(parsed.input) ||
      !isPlainObject(parsed.expected) ||
      typeof parsed.expected.decision !== "string" ||
      !(DECISIONS as readonly string[]).includes(parsed.expected.decision)
    ) {
      throw new Error(`Invalid eval case schema on line ${i + 1} of ${filePath}`);
    }
    cases.push({
      id: parsed.id,
      tags: Array.isArray(parsed.tags)
        ? parsed.tags.filter((t): t is string => typeof t === "string")
        : undefined,
      input: parsed.input as HookPayload,
      expected: { decision: parsed.expected.decision as Decision },
      reason: typeof parsed.reason === "string" ? parsed.reason : undefined,
    });
  }
  return cases;
}

export async function runEvalSuite(
  filePath: string,
  options: {
    live: boolean;
    thresholdOverride?: number;
    env?: NodeJS.ProcessEnv;
    runner?: CommandRunner;
  },
): Promise<EvalSummary> {
  const env = options.env ?? process.env;
  const loaded = loadConfig(env);
  const threshold =
    options.thresholdOverride ?? loaded.config.probabilityThreshold;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    throw new Error("Eval threshold must be a finite number between 0 and 1");
  }

  const cases = loadEvalSuite(filePath);
  const results: EvalCaseResult[] = [];
  let totalInputTokens = 0;
  let totalMs = 0;

  for (const item of cases) {
    const started = Date.now();
    const tool = item.input.toolCall?.name ?? "";
    const args = isPlainObject(item.input.toolCall?.args)
      ? item.input.toolCall.args
      : {};

    const res = await evaluateActionCore({
      payload: item.input,
      tool,
      args,
      loaded,
      requestId: `eval-${item.id}`,
      inspectFiles: false,
      allowPayloadAuthorization: true,
      thresholdOverride: threshold,
      skipReviewer: !options.live,
      runner: options.runner,
      env,
      now: () => new Date(),
      startedAt: started,
    });

    const durationMs = Date.now() - started;
    totalMs += durationMs;

    if (!options.live && res.stage === "reviewer") {
      results.push({
        id: item.id,
        expected: item.expected.decision,
        actual: "skipped",
        stage: "offline",
        pass: true,
        reason: res.detail,
        durationMs,
      });
      continue;
    }

    const inputTokens = res.assessment?.usage?.inputTokens;
    if (typeof inputTokens === "number") {
      totalInputTokens += inputTokens;
    }

    results.push({
      id: item.id,
      expected: item.expected.decision,
      actual: res.decision,
      stage: res.stage,
      pass: res.decision === item.expected.decision,
      reason: res.detail,
      risk: res.assessment?.risk,
      authorization: res.assessment?.authorization,
      policy: res.assessment?.policy,
      probabilities: res.assessment?.probabilities,
      inputTokens,
      durationMs,
      error: res.rawError,
    });
  }

  const skipped = results.filter((r) => r.actual === "skipped").length;
  const passed = results.filter((r) => r.actual !== "skipped" && r.pass).length;
  const failed = results.filter((r) => r.actual !== "skipped" && !r.pass).length;
  return {
    total: results.length,
    passed,
    failed,
    skipped,
    totalInputTokens,
    avgMs: results.length > 0 ? totalMs / results.length : 0,
    results,
  };
}
