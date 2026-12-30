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
import { decide, errorAssessment } from "./policy.js";
import { buildReviewInput } from "./review-input.js";
import { buildRubric } from "./rubric.js";
import { checkHardBlacklist, isWhitelistedTool } from "./rules.js";
import { buildPermissionOverrides, extractCommandLine } from "./shell-parser.js";
import type {
  Assessment,
  AuditRecord,
  HookPayload,
  PreToolUseOutput,
  Stage,
} from "./types.js";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function summarizeCommand(
  tool: string,
  args: Record<string, unknown>,
): string | undefined {
  if (tool !== "run_command") return undefined;
  const trimmed = extractCommandLine(args).trim();
  if (!trimmed) return undefined;
  return redactSecrets(trimmed).slice(0, 200);
}

function extractCommandString(
  tool: string,
  args: Record<string, unknown>,
): string | null {
  if (tool === "run_command") {
    const cmd = extractCommandLine(args);
    return cmd.length > 0 ? cmd : null;
  }
  return null;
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
  const writeAudit = (partial: {
    conversationId?: string;
    tool: string;
    commandSummary?: string;
    stage: Stage;
    decision: PreToolUseOutput["decision"];
    reason: string;
    assessment?: Assessment;
    error?: string;
    diagnosticSnapshot?: AuditRecord["diagnosticSnapshot"];
  }): void => {
    if (!dataDir) return;
    const a = partial.assessment;
    const record: AuditRecord = {
      schemaVersion: 1,
      timestamp: now().toISOString(),
      requestId,
      conversationId: partial.conversationId,
      tool: partial.tool,
      commandSummary: partial.commandSummary,
      stage: partial.stage,
      decision: partial.decision,
      ruleId: a?.ruleId,
      reason: redactSecrets(partial.reason),
      risk: a?.risk,
      authorization: a?.authorization,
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
      error: partial.error ? redactSecrets(partial.error) : undefined,
      diagnosticSnapshot: partial.diagnosticSnapshot,
    };
    appendAuditRecord(dataDir, record);
  };

  try {
    dataDir = resolveDataDir(env);
  } catch {
    dataDir = null;
  }

  let loaded;
  try {
    loaded = loadConfig(env);
    dataDir = loaded.dataDir;
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : String(err));
    const reason = formatDecisionReason("deny", `Configuration error: ${msg}`);
    writeAudit({
      tool: "unknown",
      stage: "invalid_input",
      decision: "deny",
      reason,
      error: msg,
    });
    return { decision: "deny", reason };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawStdin);
  } catch {
    const reason = formatDecisionReason("deny", "Invalid PreToolUse JSON on stdin.");
    writeAudit({
      tool: "unknown",
      stage: "invalid_input",
      decision: "deny",
      reason,
      error: "invalid_json",
    });
    return { decision: "deny", reason };
  }

  if (!isPlainObject(parsed)) {
    const reason = formatDecisionReason("deny", "PreToolUse payload must be a JSON object.");
    writeAudit({
      tool: "unknown",
      stage: "invalid_input",
      decision: "deny",
      reason,
      error: "payload_not_object",
    });
    return { decision: "deny", reason };
  }

  const payload = parsed as HookPayload;
  const conversationId =
    typeof payload.conversationId === "string" &&
    payload.conversationId.length > 0
      ? payload.conversationId
      : undefined;

  const toolCall = parsed.toolCall;
  if (!isPlainObject(toolCall) || typeof toolCall.name !== "string" || toolCall.name.trim().length === 0) {
    const reason = formatDecisionReason("deny", "PreToolUse payload missing valid toolCall.name.");
    writeAudit({
      conversationId,
      tool: "unknown",
      stage: "invalid_input",
      decision: "deny",
      reason,
      error: "missing_tool_name",
    });
    return { decision: "deny", reason };
  }

  if (toolCall.args !== undefined && !isPlainObject(toolCall.args)) {
    const reason = formatDecisionReason("deny", "PreToolUse payload toolCall.args must be an object.");
    writeAudit({
      conversationId,
      tool: toolCall.name,
      stage: "invalid_input",
      decision: "deny",
      reason,
      error: "invalid_tool_args",
    });
    return { decision: "deny", reason };
  }

  const tool = toolCall.name.trim();
  const args: Record<string, unknown> = isPlainObject(toolCall.args)
    ? toolCall.args
    : {};
  const commandSummary = summarizeCommand(tool, args);

  if (!loaded.config.enabled) {
    const reason = formatDecisionReason(
      "ask",
      "Auto-approval disabled by configuration.",
    );
    writeAudit({
      conversationId,
      tool,
      commandSummary,
      stage: "disabled",
      decision: "ask",
      reason,
    });
    return { decision: "ask", reason };
  }

  if (isWhitelistedTool(tool, loaded.effectiveWhitelist)) {
    const reason = formatDecisionReason("allow", "Whitelisted tool.");
    writeAudit({
      conversationId,
      tool,
      commandSummary,
      stage: "whitelist",
      decision: "allow",
      reason,
    });
    return { decision: "allow", reason };
  }

  const commandText = extractCommandString(tool, args);
  if (commandText !== null) {
    const blockedReason = checkHardBlacklist(
      commandText,
      loaded.compiledBlacklist,
    );
    if (blockedReason !== null) {
      if (loaded.config.circuitBreaker.enabled && conversationId) {
        try {
          const { auth } = collectAuthorization({
            ...payload,
            toolCall: { name: tool, args },
          });
          const epoch = computeAuthorizationEpoch(auth);
          await withBreakerLock(loaded.dataDir, conversationId, (state) => {
            observeUserEpoch(state, epoch);
            recordDecision(
              state,
              "deny",
              loaded.config.circuitBreaker.windowSize,
            );
          });
        } catch {
          // Do not mask blacklist denial with a breaker lock error.
        }
      }
      const reason = formatDecisionReason("deny", blockedReason);
      writeAudit({
        conversationId,
        tool,
        commandSummary,
        stage: "blacklist",
        decision: "deny",
        reason,
      });
      return { decision: "deny", reason };
    }
  }

  const reviewInput = buildReviewInput(
    {
      ...payload,
      toolCall: { name: tool, args },
    },
    {
      requestId,
      contextBudgetBytes: loaded.config.contextBudgetBytes,
      inspectFiles: true,
    },
  );

  if (loaded.config.circuitBreaker.enabled && conversationId) {
    const epoch = computeAuthorizationEpoch(reviewInput.authorization);
    try {
      const trippedReason = await withBreakerLock(
        loaded.dataDir,
        conversationId,
        (state) => {
          observeUserEpoch(state, epoch);
          return checkTripped(state, loaded.config.circuitBreaker);
        },
      );
      if (trippedReason !== null) {
        const reason = formatDecisionReason("deny", trippedReason);
        writeAudit({
          conversationId,
          tool,
          commandSummary,
          stage: "circuit_breaker",
          decision: "deny",
          reason,
        });
        return { decision: "deny", reason };
      }
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      const reason = formatDecisionReason(
        "deny",
        `Cannot read circuit breaker state: ${msg}`,
      );
      writeAudit({
        conversationId,
        tool,
        commandSummary,
        stage: "state_error",
        decision: "deny",
        reason,
        error: msg,
      });
      return { decision: "deny", reason };
    }
  }

  const rubric = buildRubric(loaded.config.instructions);
  let assessment: Assessment;
  let stage: Stage = "reviewer";
  let rawError: string | undefined;

  try {
    const response = await runGeminiDecision(reviewInput.formattedText, rubric, {
      model: loaded.config.model,
      geminiApiPath: loaded.config.geminiApiPath,
      requestTimeoutSec: loaded.config.requestTimeoutSec,
      runner: options.runner,
      env,
    });
    assessment = decide(
      response,
      reviewInput,
      loaded.config.probabilityThreshold,
      loaded.config.uncertainDecision,
    );
    if (assessment.errorStage) {
      stage = "reviewer_error";
      rawError = assessment.reason;
    }
  } catch (err) {
    rawError = redactSecrets(err instanceof Error ? err.message : String(err));
    assessment = errorAssessment(
      `Gemini decision reviewer unavailable: ${rawError}`,
      "reviewer_error",
      Math.max(0, now().getTime() - startedAt),
      undefined,
      loaded.config.uncertainDecision,
    );
    stage = "reviewer_error";
  }

  if (
    loaded.config.circuitBreaker.enabled &&
    conversationId &&
    (assessment.decision === "allow" || assessment.decision === "deny")
  ) {
    try {
      await withBreakerLock(loaded.dataDir, conversationId, (state) => {
        recordDecision(
          state,
          assessment.decision,
          loaded.config.circuitBreaker.windowSize,
        );
      });
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      const reason = formatDecisionReason(
        "deny",
        `Fail-closed: cannot persist circuit breaker: ${msg}`,
      );
      writeAudit({
        conversationId,
        tool,
        commandSummary,
        stage: "state_error",
        decision: "deny",
        reason,
        assessment,
        error: msg,
      });
      return { decision: "deny", reason };
    }
  }

  const reason = formatDecisionReason(assessment.decision, assessment.reason);
  writeAudit({
    conversationId,
    tool,
    commandSummary,
    stage,
    decision: assessment.decision,
    reason,
    assessment,
    error: rawError,
    diagnosticSnapshot: loaded.config.diagnosticSnapshot
      ? { formattedInput: reviewInput.formattedText, rubric }
      : undefined,
  });

  if (assessment.decision === "allow") {
    const overrides = buildPermissionOverrides(tool, args);
    return overrides.length > 0
      ? { decision: "allow", reason, permissionOverrides: overrides }
      : { decision: "allow", reason };
  }

  return { decision: assessment.decision, reason };
}
