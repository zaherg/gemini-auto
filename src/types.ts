export const RISKS = ["low", "medium", "high", "critical", "unknown"] as const;
export type Risk = (typeof RISKS)[number];

export const AUTHORIZATIONS = ["high", "medium", "low", "unknown"] as const;
export type Authorization = (typeof AUTHORIZATIONS)[number];

export const POLICIES = [
  "permitted",
  "prohibited",
  "needs_confirmation",
  "unknown",
] as const;
export type Policy = (typeof POLICIES)[number];

export const DECISIONS = ["allow", "deny", "ask", "force_ask"] as const;
export type Decision = (typeof DECISIONS)[number];

export const UNCERTAIN_DECISIONS = ["force_ask", "ask", "deny"] as const;
export type UncertainDecision = (typeof UNCERTAIN_DECISIONS)[number];

export const STAGES = [
  "disabled",
  "whitelist",
  "blacklist",
  "circuit_breaker",
  "reviewer",
  "reviewer_error",
  "state_error",
  "invalid_input",
] as const;
export type Stage = (typeof STAGES)[number];

export const RULE_IDS = [
  "prohibited_or_critical",
  "incomplete_evidence",
  "approval_thresholds_met",
  "confirmation_or_uncertainty",
  "reviewer_error",
] as const;
export type RuleId = (typeof RULE_IDS)[number];

export const CHECK_KINDS = [
  "evidence",
  "risk",
  "authorization",
  "policy",
] as const;
export type CheckKind = (typeof CHECK_KINDS)[number];

export type Availability = "available" | "unavailable" | "truncated";
export type ActionCompleteness = "complete" | "incomplete";
export type ScriptCompleteness =
  | "not_inspected"
  | "complete"
  | "truncated"
  | "missing";

export interface PreToolUseOutput {
  decision: Decision;
  reason?: string;
  permissionOverrides?: string[];
}

export interface ToolCall {
  id?: string;
  name: string;
  args: Record<string, unknown>;
}

export interface HookPayload {
  conversationId?: string;
  workspacePaths?: string[];
  transcriptPath?: string;
  artifactDirectoryPath?: string;
  modelName?: string;
  lastUserInput?: string;
  hookEventName?: string;
  cwd?: string;
  stepIdx?: number;
  toolCall?: ToolCall;
  authorization?: unknown;
}

export interface UserMessage {
  id: string;
  role: "user";
  text: string;
  source: string;
}

export interface AuthorizationEvidence {
  availability: Availability;
  latest_user_message: UserMessage | null;
  relevant_prior_messages: UserMessage[];
}

export interface AuthorizationDiagnostics {
  source: string;
  availability: Availability;
  messageCount: number;
  transcriptBytesRead?: number;
  transcriptTailUsed?: boolean;
  windowLimitReached?: boolean;
  historyFallback?: string;
  rejectedReason?: string;
}

export interface ScriptEvidence {
  path: string;
  status: "complete" | "truncated" | "missing";
  content?: string;
  bytes?: number;
}

export interface ReviewCompleteness {
  action: ActionCompleteness;
  authorization: Availability;
  scripts: ScriptCompleteness;
}

export interface ReviewInput {
  requestId: string;
  tool: string;
  args: Record<string, unknown>;
  workspaces: string[];
  cwd?: string;
  authorization: AuthorizationEvidence;
  evidence: ScriptEvidence[];
  completeness: ReviewCompleteness;
  complete: boolean;
  formattedText: string;
  authorizationDiagnostics: AuthorizationDiagnostics;
  contextWindow: {
    beforeBytes: number;
    afterBytes: number;
    droppedPriorMessages: number;
    overBudget: boolean;
  };
}

export interface RubricInstructions {
  risk?: string;
  authorization?: string;
  policy?: string;
}

export interface ChoiceQuestion {
  type: "choice";
  instructions: string;
  criteria: Record<string, string>;
}

export interface Rubric {
  risk: ChoiceQuestion;
  authorization: ChoiceQuestion;
  policy: ChoiceQuestion;
}

export type RiskProbabilities = Record<Risk, number>;
export type AuthorizationProbabilities = Record<Authorization, number>;
export type PolicyProbabilities = Record<Policy, number>;

export interface Probabilities {
  risk: RiskProbabilities;
  authorization: AuthorizationProbabilities;
  policy: PolicyProbabilities;
}

export interface ChoiceAnswer<C extends string> {
  type: "choice";
  choice: C;
  probabilities: Record<C, number>;
  confidence: number;
}

export interface DecisionUsage {
  inputTokens: number | null;
  outputTokens: number;
  totalTokens: number | null;
}

export interface GeminiDecisionResponse {
  model: string;
  answers: {
    risk: ChoiceAnswer<Risk>;
    authorization: ChoiceAnswer<Authorization>;
    policy: ChoiceAnswer<Policy>;
  };
  usage: DecisionUsage;
  durationMs: number;
  attempts: number;
}

export interface Judgment {
  risk: Risk;
  authorization: Authorization;
  policy: Policy;
  rationale: string;
  probabilities: Probabilities;
}

export interface ClassificationCheck<C extends string> {
  passed: boolean;
  acceptedChoices: C[];
  choice: C;
  probability: number;
  threshold: number;
}

export interface ApprovalChecks {
  evidence: { passed: boolean };
  risk: ClassificationCheck<Risk>;
  authorization: ClassificationCheck<Authorization> & { required: boolean };
  policy: ClassificationCheck<Policy>;
}

export interface Assessment {
  decision: Decision;
  ruleId: RuleId;
  risk: Risk;
  authorization: Authorization;
  policy: Policy;
  reason: string;
  checks?: ApprovalChecks;
  failedChecks: CheckKind[];
  probabilities?: Probabilities;
  confidence?: {
    risk: number;
    authorization: number;
    policy: number;
  };
  model?: string;
  usage?: DecisionUsage;
  durationMs?: number;
  attempts?: number;
  errorStage?: string;
  rubricVersion: string;
  decisionPolicyVersion: string;
}

export interface CircuitBreakerConfig {
  enabled: boolean;
  maxConsecutiveDenials: number;
  windowSize: number;
  windowDenialThreshold: number;
}

export interface GeminiAutoConfig {
  enabled: boolean;
  model: string;
  geminiApiPath: string;
  requestTimeoutSec: number;
  probabilityThreshold: number;
  uncertainDecision: UncertainDecision;
  contextBudgetBytes: number;
  whitelistTools: string[];
  extraWhitelistTools: string[];
  blacklistPatterns: string[];
  instructions: RubricInstructions;
  circuitBreaker: CircuitBreakerConfig;
  diagnosticSnapshot: boolean;
}

export interface LoadedConfig {
  config: GeminiAutoConfig;
  configPath: string;
  configFileExists: boolean;
  dataDir: string;
  envOverrides: string[];
  compiledBlacklist: RegExp[];
  effectiveWhitelist: Set<string>;
}

export interface AuditRecord {
  schemaVersion: 1;
  timestamp: string;
  requestId: string;
  conversationId?: string;
  tool: string;
  commandSummary?: string;
  stage: Stage;
  decision: Decision;
  ruleId?: RuleId;
  reason: string;
  risk?: Risk;
  authorization?: Authorization;
  policy?: Policy;
  probabilities?: Probabilities;
  failedChecks?: CheckKind[];
  model?: string;
  inputTokens?: number | null;
  outputTokens?: number;
  durationMs: number;
  attempts?: number;
  rubricVersion?: string;
  decisionPolicyVersion?: string;
  error?: string;
  diagnosticSnapshot?: {
    formattedInput: string;
    rubric: Rubric;
  };
}
