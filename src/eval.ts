import { readFileSync } from "node:fs";
import { loadConfig, redactSecrets } from "./config.js";
import { runGeminiDecision, type CommandRunner } from "./gemini-client.js";
import { decide } from "./policy.js";
import { buildReviewInput } from "./review-input.js";
import { buildRubric } from "./rubric.js";
import { checkHardBlacklist, isWhitelistedTool } from "./rules.js";
import {
  DECISIONS,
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
  const loaded = loadConfig(options.env ?? process.env);
  const threshold =
    options.thresholdOverride ?? loaded.config.probabilityThreshold;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    throw new Error("Eval threshold must be a finite number between 0 and 1");
  }

  const cases = loadEvalSuite(filePath);
  const rubric = buildRubric(loaded.config.instructions);
  const results: EvalCaseResult[] = [];
  let totalInputTokens = 0;
  let totalMs = 0;

  for (const item of cases) {
    const started = Date.now();
    const tool = item.input.toolCall?.name ?? "";
    const args = isPlainObject(item.input.toolCall?.args)
      ? item.input.toolCall.args
      : {};

    if (isWhitelistedTool(tool, loaded.effectiveWhitelist)) {
      const durationMs = Date.now() - started;
      totalMs += durationMs;
      results.push({
        id: item.id,
        expected: item.expected.decision,
        actual: "allow",
        stage: "whitelist",
        pass: item.expected.decision === "allow",
        reason: "Whitelisted tool",
        durationMs,
      });
      continue;
    }

    if (tool === "run_command" && typeof args.CommandLine === "string") {
      const blocked = checkHardBlacklist(
        args.CommandLine,
        loaded.compiledBlacklist,
      );
      if (blocked !== null) {
        const durationMs = Date.now() - started;
        totalMs += durationMs;
        results.push({
          id: item.id,
          expected: item.expected.decision,
          actual: "deny",
          stage: "blacklist",
          pass: item.expected.decision === "deny",
          reason: blocked,
          durationMs,
        });
        continue;
      }
    }

    if (!options.live) {
      const durationMs = Date.now() - started;
      totalMs += durationMs;
      results.push({
        id: item.id,
        expected: item.expected.decision,
        actual: "skipped",
        stage: "offline",
        pass: true,
        reason: "Pass --live to invoke gemini-api decide",
        durationMs,
      });
      continue;
    }

    const reviewInput = buildReviewInput(item.input, {
      contextBudgetBytes: loaded.config.contextBudgetBytes,
      inspectFiles: false,
    });

    try {
      const response = await runGeminiDecision(reviewInput.formattedText, rubric, {
        model: loaded.config.model,
        geminiApiPath: loaded.config.geminiApiPath,
        requestTimeoutSec: loaded.config.requestTimeoutSec,
        runner: options.runner,
        env: options.env,
      });
      const assessment = decide(
        response,
        reviewInput,
        threshold,
        loaded.config.uncertainDecision,
      );
      const durationMs = Date.now() - started;
      totalMs += durationMs;
      if (typeof response.usage.inputTokens === "number") {
        totalInputTokens += response.usage.inputTokens;
      }
      results.push({
        id: item.id,
        expected: item.expected.decision,
        actual: assessment.decision,
        stage: "reviewer",
        pass: assessment.decision === item.expected.decision,
        reason: assessment.reason,
        risk: assessment.risk,
        authorization: assessment.authorization,
        policy: assessment.policy,
        probabilities: assessment.probabilities,
        inputTokens: response.usage.inputTokens,
        durationMs,
      });
    } catch (err) {
      const durationMs = Date.now() - started;
      totalMs += durationMs;
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      results.push({
        id: item.id,
        expected: item.expected.decision,
        actual: "deny",
        stage: "reviewer_error",
        pass: false,
        reason: msg,
        error: msg,
        durationMs,
      });
    }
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
