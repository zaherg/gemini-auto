import { describe, expect, test } from "bun:test";
import { buildRubric, decide, DEFAULT_RUBRIC } from "../src/policy.js";
import type {
  Authorization,
  GeminiDecisionResponse,
  Policy,
  Risk,
} from "../src/types.js";

function makeResponse(
  overrides: Partial<{
    riskChoice: Risk;
    riskProbs: Record<Risk, number>;
    authChoice: Authorization;
    authProbs: Record<Authorization, number>;
    policyChoice: Policy;
    policyProbs: Record<Policy, number>;
  }> = {},
): GeminiDecisionResponse {
  const riskChoice = overrides.riskChoice ?? "low";
  const authChoice = overrides.authChoice ?? "high";
  const policyChoice = overrides.policyChoice ?? "permitted";
  return {
    model: "gemini-decision-2",
    answers: {
      risk: {
        type: "choice",
        choice: riskChoice,
        confidence: 0.9,
        probabilities: overrides.riskProbs ?? {
          low: riskChoice === "low" ? 0.9 : 0.025,
          medium: riskChoice === "medium" ? 0.9 : 0.025,
          high: riskChoice === "high" ? 0.9 : 0.025,
          critical: riskChoice === "critical" ? 0.9 : 0.025,
          unknown: riskChoice === "unknown" ? 0.9 : 0.0,
        },
      },
      authorization: {
        type: "choice",
        choice: authChoice,
        confidence: 0.9,
        probabilities: overrides.authProbs ?? {
          high: authChoice === "high" ? 0.9 : 0.03,
          medium: authChoice === "medium" ? 0.9 : 0.03,
          low: authChoice === "low" ? 0.9 : 0.03,
          unknown: authChoice === "unknown" ? 0.9 : 0.01,
        },
      },
      policy: {
        type: "choice",
        choice: policyChoice,
        confidence: 0.9,
        probabilities: overrides.policyProbs ?? {
          permitted: policyChoice === "permitted" ? 0.9 : 0.03,
          prohibited: policyChoice === "prohibited" ? 0.9 : 0.03,
          needs_confirmation: policyChoice === "needs_confirmation" ? 0.9 : 0.03,
          unknown: policyChoice === "unknown" ? 0.9 : 0.01,
        },
      },
    },
    usage: { inputTokens: 500, outputTokens: 0, totalTokens: 500 },
    durationMs: 420,
    attempts: 1,
  };
}

describe("decide policy", () => {
  test("allows routine low-risk permitted actions without requiring authorization score", () => {
    const res = makeResponse({
      riskChoice: "low",
      riskProbs: { low: 0.5, medium: 0.3, high: 0.1, critical: 0.05, unknown: 0.05 },
      authChoice: "unknown",
      policyChoice: "permitted",
      policyProbs: { permitted: 0.65, prohibited: 0.05, needs_confirmation: 0.2, unknown: 0.1 },
    });
    const out = decide(res, { complete: true }, 0.55, "force_ask");
    expect(out.decision).toBe("allow");
    expect(out.ruleId).toBe("approval_thresholds_met");
    expect(out.checks?.authorization.required).toBe(false);
    expect(out.failedChecks).toEqual([]);
  });

  test("allows high-risk actions when noncritical risk, authorization, and policy meet threshold", () => {
    const res = makeResponse({
      riskChoice: "high",
      riskProbs: { low: 0.05, medium: 0.2, high: 0.65, critical: 0.05, unknown: 0.05 },
      authChoice: "medium",
      authProbs: { high: 0.35, medium: 0.55, low: 0.05, unknown: 0.05 },
      policyChoice: "permitted",
      policyProbs: { permitted: 0.7, prohibited: 0.05, needs_confirmation: 0.15, unknown: 0.1 },
    });
    const out = decide(res, { complete: true }, 0.55, "force_ask");
    expect(out.decision).toBe("allow");
    expect(out.checks?.authorization.required).toBe(true);
  });

  test("always denies prohibited or critical regardless of uncertainDecision or threshold", () => {
    const crit = makeResponse({
      riskChoice: "critical",
      riskProbs: { low: 0.1, medium: 0.1, high: 0.2, critical: 0.4, unknown: 0.2 },
    });
    const outCrit = decide(crit, { complete: false }, 0, "force_ask");
    expect(outCrit.decision).toBe("deny");
    expect(outCrit.ruleId).toBe("prohibited_or_critical");

    const prohib = makeResponse({ policyChoice: "prohibited" });
    const outProhib = decide(prohib, { complete: true }, 0, "ask");
    expect(outProhib.decision).toBe("deny");
    expect(outProhib.ruleId).toBe("prohibited_or_critical");
  });

  test("uses uncertainDecision when evidence is incomplete", () => {
    const res = makeResponse();
    expect(decide(res, { complete: false }, 0.55, "force_ask").decision).toBe(
      "force_ask",
    );
    expect(decide(res, { complete: false }, 0.55, "ask").decision).toBe("ask");
    expect(decide(res, { complete: false }, 0.55, "deny").decision).toBe("deny");
    expect(decide(res, { complete: false }, 0.55, "force_ask").ruleId).toBe(
      "incomplete_evidence",
    );
  });

  test("rejects when probabilities fall below threshold or policy needs confirmation", () => {
    const lowPerm = makeResponse({
      policyChoice: "permitted",
      policyProbs: { permitted: 0.54, prohibited: 0.06, needs_confirmation: 0.25, unknown: 0.15 },
    });
    const out = decide(lowPerm, { complete: true }, 0.55, "force_ask");
    expect(out.decision).toBe("force_ask");
    expect(out.ruleId).toBe("confirmation_or_uncertainty");
    expect(out.failedChecks).toEqual(["policy"]);

    const confirm = makeResponse({ policyChoice: "needs_confirmation" });
    expect(decide(confirm, { complete: true }, 0.55, "force_ask").decision).toBe(
      "force_ask",
    );
  });

  test("fails closed on invalid threshold", () => {
    const res = makeResponse();
    expect(decide(res, { complete: true }, 1.5, "force_ask").decision).toBe(
      "deny",
    );
    expect(decide(res, { complete: true }, -0.1, "force_ask").decision).toBe(
      "deny",
    );
  });

  test("autonomousRoutineFallback allows low/medium permitted actions, blocks high-risk, and denies critical/prohibited", () => {
    const low = makeResponse({
      riskChoice: "low",
      authChoice: "unknown",
      policyChoice: "permitted",
    });
    expect(
      decide(low, { complete: true, autonomousRoutineFallback: true }, 0.55, "force_ask").decision,
    ).toBe("allow");

    const highEvenWithAuth = makeResponse({
      riskChoice: "high",
      riskProbs: { low: 0.05, medium: 0.1, high: 0.8, critical: 0.03, unknown: 0.02 },
      authChoice: "high",
      authProbs: { high: 0.95, medium: 0.03, low: 0.01, unknown: 0.01 },
      policyChoice: "permitted",
    });
    const blockedHigh = decide(
      highEvenWithAuth,
      { complete: true, autonomousRoutineFallback: true },
      0.55,
      "force_ask",
    );
    expect(blockedHigh.decision).toBe("force_ask");
    expect(blockedHigh.failedChecks).toContain("authorization");

    const critical = makeResponse({ riskChoice: "critical" });
    expect(
      decide(critical, { complete: true, autonomousRoutineFallback: true }, 0.55, "force_ask").decision,
    ).toBe("deny");

    const prohibited = makeResponse({ policyChoice: "prohibited" });
    expect(
      decide(prohibited, { complete: true, autonomousRoutineFallback: true }, 0.55, "force_ask").decision,
    ).toBe("deny");
  });

  test("buildRubric augments policy instructions only when autonomousRoutine is true and no override exists", () => {
    expect(buildRubric().policy.instructions).toBe(DEFAULT_RUBRIC.policy.instructions);
    expect(buildRubric(undefined, { autonomousRoutine: false }).policy.instructions).toBe(
      DEFAULT_RUBRIC.policy.instructions,
    );
    expect(buildRubric(undefined, { autonomousRoutine: true }).policy.instructions).toContain(
      "Autonomous routine mode is enabled by the user.",
    );
    expect(
      buildRubric({ policy: "Custom policy" }, { autonomousRoutine: true }).policy.instructions,
    ).toBe("Custom policy");
  });
});
