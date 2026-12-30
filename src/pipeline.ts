import { randomUUID } from "node:crypto";
import { appendAuditRecord } from "./audit.js";
import {
  collectAuthorization,
  computeAuthorizationEpoch,
} from "./authorization.js";
import {
  checkTripped,
  observeUserEpoch,
  recordDecision,
  withBreakerLock,
} from "./breaker.js";
import { loadConfig, redactSecrets, resolveDataDir } from "./config.js";
import { runGeminiDecision, type CommandRunner } from "./gemini-client.js";
import { buildRubric, decide, errorAssessment } from "./policy.js";
import { buildReviewInput } from "./review-input.js";
import { checkHardBlacklist, isWhitelistedTool } from "./rules.js";
import { buildPermissionOverrides, extractCommandLine } from "./shell-parser.js";
import {
  isPlainObject,
  type Assessment,
  type AuditRecord,
  type HookPayload,
  type LoadedConfig,
  type PreToolUseOutput,
  type ReviewInput,
  type Rubric,
  type Stage,
} from "./types.js";

function summarizeCommand(
  tool: string,
  args: Record<string, unknown>,
): string | undefined {
  if (tool !== "run_command") return undefined;
  const trimmed = extractCommandLine(args).trim();
  if (!trimmed) return undefined;
  return redactSecrets(trimmed.slice(0, 1024)).slice(0, 200);
}

function formatDecisionReason(
  decision: PreToolUseOutput["decision"],
  detail: string,
): string {
  const tag =
    decision === "allow"
      ? "ALLOWED"
      : decision === "deny"
        ? "DENIED"
        : decision === "force_ask"
          ? "FORCE_ASK"
          : "ASK";
  return `[gemini-auto: ${tag}] ${detail}`;
}

export interface CoreEvaluationResult {
  stage: Stage;
  decision: PreToolUseOutput["decision"];
  detail: string;
  assessment?: Assessment;
  reviewInput?: ReviewInput;
  rubric?: Rubric;
  rawError?: string;
}

export async function evaluateActionCore(params: {
  payload: HookPayload;
  tool: string;
  args: Record<string, unknown>;
  loaded: LoadedConfig;
  requestId: string;
  inspectFiles: boolean;
  allowPayloadAuthorization: boolean;
  thresholdOverride?: number;
  skipReviewer?: boolean;
  runner?: CommandRunner;
  env: NodeJS.ProcessEnv;
  now: () => Date;
  startedAt: number;
  beforeReviewer?: (reviewInput: ReviewInput) => Promise<CoreEvaluationResult | null>;
}): Promise<CoreEvaluationResult> {
  const { tool, args, loaded } = params;

  if (isWhitelistedTool(tool, loaded.effectiveWhitelist)) {
    return {
      stage: "whitelist",
      decision: "allow",
      detail: "Whitelisted tool.",
    };
  }

  if (tool === "run_command") {
    const commandText = extractCommandLine(args);
    if (commandText.length > 0) {
      const blockedReason = checkHardBlacklist(
        commandText,
        loaded.compiledBlacklist,
      );
      if (blockedReason !== null) {
        return {
          stage: "blacklist",
          decision: "deny",
          detail: blockedReason,
        };
      }
    }
  }

  if (params.skipReviewer) {
    return {
      stage: "reviewer",
      decision: "ask",
      detail: "Pass --live to invoke gemini-api decide",
    };
  }

  const reviewInput = buildReviewInput(
    { ...params.payload, toolCall: { name: tool, args } },
    {
      requestId: params.requestId,
      contextBudgetBytes: loaded.config.contextBudgetBytes,
      inspectFiles: params.inspectFiles,
      allowPayloadAuthorization: params.allowPayloadAuthorization,
      autonomousMode: loaded.config.autonomousMode,
    },
  );

  if (params.beforeReviewer) {
    const shortCircuit = await params.beforeReviewer(reviewInput);
    if (shortCircuit !== null) {
      return { ...shortCircuit, reviewInput };
    }
  }

  const rubric = buildRubric(loaded.config.instructions, {
    autonomousRoutine: reviewInput.autonomousRoutineFallback,
  });
  const threshold =
    params.thresholdOverride ?? loaded.config.probabilityThreshold;

  try {
    const response = await runGeminiDecision(reviewInput.formattedText, rubric, {
      model: loaded.config.model,
      geminiApiPath: loaded.config.geminiApiPath,
      requestTimeoutSec: loaded.config.requestTimeoutSec,
      runner: params.runner,
      env: params.env,
    });
    const assessment = decide(
      response,
      reviewInput,
      threshold,
      loaded.config.uncertainDecision,
    );
    return {
      stage: assessment.errorStage ? "reviewer_error" : "reviewer",
      decision: assessment.decision,
      detail: assessment.reason,
      assessment,
      reviewInput,
      rubric,
      rawError: assessment.errorStage ? assessment.reason : undefined,
    };
  } catch (err) {
    const rawError = redactSecrets(
      err instanceof Error ? err.message : String(err),
    );
    const assessment = errorAssessment(
      `Gemini decision reviewer unavailable: ${rawError}`,
      "reviewer_error",
      Math.max(0, params.now().getTime() - params.startedAt),
      undefined,
      loaded.config.uncertainDecision,
    );
    return {
      stage: "reviewer_error",
      decision: assessment.decision,
      detail: assessment.reason,
      assessment,
      reviewInput,
      rubric,
      rawError,
    };
  }
}

export interface PipelineOptions {
  env?: NodeJS.ProcessEnv;
  runner?: CommandRunner;
  now?: () => Date;
}

export async function evaluatePreToolUse(
  rawStdin: string,
  options: PipelineOptions = {},
): Promise<PreToolUseOutput> {
  const env = options.env ?? process.env;
  const now = options.now ?? (() => new Date());
  const startedAt = now().getTime();
  const requestId = randomUUID().slice(0, 12);

  let dataDir: string | null = null;
  let conversationId: string | undefined;
  let tool = "unknown";
  let commandSummary: string | undefined;

  const finish = (
    stage: Stage,
    decision: PreToolUseOutput["decision"],
    detail: string,
    extra: {
      assessment?: Assessment;
      authorizationSource?: string;
      error?: string;
      diagnosticSnapshot?: AuditRecord["diagnosticSnapshot"];
      permissionOverrides?: string[];
    } = {},
  ): PreToolUseOutput => {
    const reason = formatDecisionReason(decision, detail);
    if (dataDir) {
      const a = extra.assessment;
      appendAuditRecord(dataDir, {
        schemaVersion: 1,
        timestamp: now().toISOString(),
        requestId,
        conversationId,
        tool,
        commandSummary,
        stage,
        decision,
        ruleId: a?.ruleId,
        reason: redactSecrets(reason),
        risk: a?.risk,
        authorization: a?.authorization,
        authorizationSource: extra.authorizationSource,
        policy: a?.policy,
        probabilities: a?.probabilities,
        failedChecks: a?.failedChecks,
        model: a?.model,
        inputTokens: a?.usage?.inputTokens,
        outputTokens: a?.usage?.outputTokens,
        durationMs: Math.max(0, now().getTime() - startedAt),
        attempts: a?.attempts,
        rubricVersion: a?.rubricVersion,
        decisionPolicyVersion: a?.decisionPolicyVersion,
        error: extra.error ? redactSecrets(extra.error) : undefined,
        diagnosticSnapshot: extra.diagnosticSnapshot,
      });
    }
    return extra.permissionOverrides && extra.permissionOverrides.length > 0
      ? { decision, reason, permissionOverrides: extra.permissionOverrides }
      : { decision, reason };
  };

  let loaded: LoadedConfig;
  try {
    loaded = loadConfig(env);
    dataDir = loaded.dataDir;
  } catch (err) {
    try {
      dataDir = resolveDataDir(env);
    } catch {
      dataDir = null;
    }
    const msg = redactSecrets(err instanceof Error ? err.message : String(err));
    return finish("invalid_input", "deny", `Configuration error: ${msg}`, {
      error: msg,
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawStdin);
  } catch {
    return finish("invalid_input", "deny", "Invalid PreToolUse JSON on stdin.", {
      error: "invalid_json",
    });
  }

  if (!isPlainObject(parsed)) {
    return finish(
      "invalid_input",
      "deny",
      "PreToolUse payload must be a JSON object.",
      { error: "payload_not_object" },
    );
  }

  const payload = parsed as HookPayload;
  conversationId =
    typeof payload.conversationId === "string" &&
    payload.conversationId.length > 0
      ? payload.conversationId
      : undefined;

  const toolCall = parsed.toolCall;
  if (
    !isPlainObject(toolCall) ||
    typeof toolCall.name !== "string" ||
    toolCall.name.trim().length === 0
  ) {
    return finish(
      "invalid_input",
      "deny",
      "PreToolUse payload missing valid toolCall.name.",
      { error: "missing_tool_name" },
    );
  }

  if (toolCall.args !== undefined && !isPlainObject(toolCall.args)) {
    tool = toolCall.name;
    return finish(
      "invalid_input",
      "deny",
      "PreToolUse payload toolCall.args must be an object.",
      { error: "invalid_tool_args" },
    );
  }

  tool = toolCall.name.trim();
  const args: Record<string, unknown> = isPlainObject(toolCall.args)
    ? toolCall.args
    : {};
  commandSummary = summarizeCommand(tool, args);

  if (!loaded.config.enabled) {
    return finish("disabled", "ask", "Auto-approval disabled by configuration.");
  }

  const result = await evaluateActionCore({
    payload,
    tool,
    args,
    loaded,
    requestId,
    inspectFiles: true,
    allowPayloadAuthorization: false,
    runner: options.runner,
    env,
    now,
    startedAt,
    beforeReviewer:
      loaded.config.circuitBreaker.enabled && conversationId
        ? async (reviewInput) => {
            const epoch = computeAuthorizationEpoch(reviewInput.authorization);
            try {
              const trippedReason = await withBreakerLock(
                loaded.dataDir,
                conversationId!,
                (state) => {
                  observeUserEpoch(state, epoch);
                  return checkTripped(state, loaded.config.circuitBreaker);
                },
              );
              return trippedReason !== null
                ? {
                    stage: "circuit_breaker",
                    decision: "deny",
                    detail: trippedReason,
                  }
                : null;
            } catch (err) {
              const msg = redactSecrets(
                err instanceof Error ? err.message : String(err),
              );
              return {
                stage: "state_error",
                decision: "deny",
                detail: `Cannot read circuit breaker state: ${msg}`,
                rawError: msg,
              };
            }
          }
        : undefined,
  });

  if (result.stage === "blacklist") {
    if (loaded.config.circuitBreaker.enabled && conversationId) {
      try {
        const { auth } = collectAuthorization(
          { ...payload, toolCall: { name: tool, args } },
          {
            allowPayloadAuthorization: false,
            autonomousMode: loaded.config.autonomousMode,
          },
        );
        const epoch = computeAuthorizationEpoch(auth);
        await withBreakerLock(loaded.dataDir, conversationId, (state) => {
          observeUserEpoch(state, epoch);
          recordDecision(state, "deny", loaded.config.circuitBreaker.windowSize);
        });
      } catch {
        // Do not mask blacklist denial with a breaker lock error.
      }
    }
    return finish("blacklist", "deny", result.detail);
  }

  if (
    (result.stage === "reviewer" || result.stage === "reviewer_error") &&
    loaded.config.circuitBreaker.enabled &&
    conversationId &&
    (result.decision === "allow" || result.decision === "deny")
  ) {
    try {
      await withBreakerLock(loaded.dataDir, conversationId, (state) => {
        recordDecision(
          state,
          result.decision,
          loaded.config.circuitBreaker.windowSize,
        );
      });
    } catch (err) {
      const msg = redactSecrets(
        err instanceof Error ? err.message : String(err),
      );
      return finish(
        "state_error",
        "deny",
        `Fail-closed: cannot persist circuit breaker: ${msg}`,
        { assessment: result.assessment, error: msg },
      );
    }
  }

  return finish(result.stage, result.decision, result.detail, {
    assessment: result.assessment,
    authorizationSource: result.reviewInput
      ? result.reviewInput.autonomousRoutineFallback
        ? "autonomous_routine"
        : result.reviewInput.authorizationDiagnostics.source
      : undefined,
    error: result.rawError,
    diagnosticSnapshot:
      loaded.config.diagnosticSnapshot && result.reviewInput && result.rubric
        ? {
            formattedInput: redactSecrets(result.reviewInput.formattedText),
            rubric: result.rubric,
          }
        : undefined,
    permissionOverrides:
      result.decision === "allow"
        ? buildPermissionOverrides(tool, args)
        : undefined,
  });
}
