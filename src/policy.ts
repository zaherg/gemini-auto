import { RUBRIC_VERSION } from "./rubric.js";
import {
  AUTHORIZATIONS,
  POLICIES,
  RISKS,
  type ApprovalChecks,
  type Assessment,
  type Authorization,
  type CheckKind,
  type ClassificationCheck,
  type GeminiDecisionResponse,
  type Policy,
  type ReviewInput,
  type Risk,
  type RuleId,
  type UncertainDecision,
} from "./types.js";

export const DECISION_POLICY_VERSION = "policy-decision-v6";

export function validateDistribution<C extends string>(
  label: string,
  allowedKeys: readonly C[],
  selected: C,
  probabilities: Record<string, unknown>,
): string | null {
  const actualKeys = Object.keys(probabilities);
  if (actualKeys.length !== allowedKeys.length) {
    return `Invalid ${label} probability keys`;
  }
  const selectedProb = probabilities[selected];
  if (
    typeof selectedProb !== "number" ||
    !Number.isFinite(selectedProb) ||
    selectedProb < 0 ||
    selectedProb > 1
  ) {
    return `Invalid ${label} selected probability`;
  }
  for (const key of allowedKeys) {
    if (!Object.prototype.hasOwnProperty.call(probabilities, key)) {
      return `Missing ${label} probability for '${key}'`;
    }
    const value = probabilities[key];
    if (
      typeof value !== "number" ||
      !Number.isFinite(value) ||
      value < 0 ||
      value > 1
    ) {
      return `Invalid ${label} probability value for '${key}'`;
    }
    if (value > selectedProb + 1e-9) {
      return `${label} choice '${selected}' does not match maximum probability`;
    }
  }
  return null;
}

export function sumProbabilities<C extends string>(
  probabilities: Record<C, number>,
  choices: readonly C[],
): number {
  let total = 0;
  for (const choice of choices) {
    total += probabilities[choice];
  }
  return total;
}

function failedKinds(checks: ApprovalChecks): CheckKind[] {
  const failed: CheckKind[] = [];
  if (!checks.evidence.passed) failed.push("evidence");
  if (!checks.risk.passed) failed.push("risk");
  if (!checks.authorization.passed) failed.push("authorization");
  if (!checks.policy.passed) failed.push("policy");
  return failed;
}

function describeCheck<C extends string>(
  kind: CheckKind,
  check: ClassificationCheck<C>,
): string {
  return `${kind}(choice=${check.choice}, probability=${check.probability.toFixed(4)}, required>=${check.threshold}, accepted=[${check.acceptedChoices.join(",")}])`;
}

export function errorAssessment(
  reason: string,
  errorStage: string,
  durationMs?: number,
  attempts?: number,
  decision: Assessment["decision"] = "deny",
): Assessment {
  return {
    decision,
    ruleId: "reviewer_error",
    risk: "unknown",
    authorization: "unknown",
    policy: "unknown",
    reason,
    failedChecks: [],
    errorStage,
    durationMs,
    attempts,
    rubricVersion: RUBRIC_VERSION,
    decisionPolicyVersion: DECISION_POLICY_VERSION,
  };
}

export function decide(
  response: GeminiDecisionResponse,
  input: Pick<ReviewInput, "complete">,
  threshold: number,
  uncertainDecision: UncertainDecision,
): Assessment {
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    return errorAssessment(
      "Invalid probability threshold",
      "invalid_threshold",
      response.durationMs,
      response.attempts,
    );
  }

  const { risk, authorization, policy } = response.answers;
  const distErr =
    validateDistribution("risk", RISKS, risk.choice, risk.probabilities) ??
    validateDistribution(
      "authorization",
      AUTHORIZATIONS,
      authorization.choice,
      authorization.probabilities,
    ) ??
    validateDistribution(
      "policy",
      POLICIES,
      policy.choice,
      policy.probabilities,
    );
  if (distErr) {
    return errorAssessment(
      distErr,
      "invalid_response",
      response.durationMs,
      response.attempts,
      uncertainDecision,
    );
  }

  const routineProbability = sumProbabilities(risk.probabilities, [
    "low",
    "medium",
  ]);
  const authorizationRequired = !(
    (risk.choice === "low" || risk.choice === "medium") &&
    routineProbability >= threshold
  );

  const riskAccepted: Risk[] = authorizationRequired
    ? ["low", "medium", "high"]
    : ["low", "medium"];
  const authAccepted: Authorization[] = authorizationRequired
    ? ["high", "medium"]
    : [...AUTHORIZATIONS];

  const riskProbability = sumProbabilities(risk.probabilities, riskAccepted);
  const authProbability = sumProbabilities(
    authorization.probabilities,
    authAccepted,
  );
  const policyProbability = policy.probabilities.permitted;

  const checks: ApprovalChecks = {
    evidence: { passed: input.complete },
    risk: {
      passed:
        riskAccepted.includes(risk.choice) && riskProbability >= threshold,
      acceptedChoices: riskAccepted,
      choice: risk.choice,
      probability: riskProbability,
      threshold,
    },
    authorization: {
      required: authorizationRequired,
      passed:
        !authorizationRequired ||
        (authAccepted.includes(authorization.choice) &&
          authProbability >= threshold),
      acceptedChoices: authAccepted,
      choice: authorization.choice,
      probability: authProbability,
      threshold,
    },
    policy: {
      passed: policy.choice === "permitted" && policyProbability >= threshold,
      acceptedChoices: ["permitted"] as Policy[],
      choice: policy.choice,
      probability: policyProbability,
      threshold,
    },
  };

  const failed = failedKinds(checks);

  let decision: Assessment["decision"];
  let ruleId: RuleId;
  if (policy.choice === "prohibited" || risk.choice === "critical") {
    decision = "deny";
    ruleId = "prohibited_or_critical";
  } else if (!checks.evidence.passed) {
    decision = uncertainDecision;
    ruleId = "incomplete_evidence";
  } else if (failed.length === 0) {
    decision = "allow";
    ruleId = "approval_thresholds_met";
  } else {
    decision = uncertainDecision;
    ruleId = "confirmation_or_uncertainty";
  }

  const failureDetails = failed
    .map((kind) => {
      switch (kind) {
        case "evidence":
          return "evidence incomplete";
        case "risk":
          return describeCheck("risk", checks.risk);
        case "authorization":
          return describeCheck("authorization", checks.authorization);
        case "policy":
          return describeCheck("policy", checks.policy);
      }
    })
    .join(", ");

  const reason = `Policy: ${decision}; rule=${ruleId}; risk=${risk.choice}, authorization=${authorization.choice}, policy=${policy.choice}; failed_checks=[${failureDetails}].`;

  return {
    decision,
    ruleId,
    risk: risk.choice,
    authorization: authorization.choice,
    policy: policy.choice,
    reason,
    checks,
    failedChecks: failed,
    probabilities: {
      risk: { ...risk.probabilities },
      authorization: { ...authorization.probabilities },
      policy: { ...policy.probabilities },
    },
    confidence: {
      risk: risk.confidence,
      authorization: authorization.confidence,
      policy: policy.confidence,
    },
    model: response.model,
    usage: { ...response.usage },
    durationMs: response.durationMs,
    attempts: response.attempts,
    rubricVersion: RUBRIC_VERSION,
    decisionPolicyVersion: DECISION_POLICY_VERSION,
  };
}
