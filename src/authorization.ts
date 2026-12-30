import { createHash } from "node:crypto";
import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import {
  isPlainObject,
  type AuthorizationDiagnostics,
  type AuthorizationEvidence,
  type AutonomousMode,
  type HookPayload,
  type UserMessage,
} from "./types.js";

const INITIAL_TAIL_BYTES = 256 * 1024;
const MAX_TAIL_BYTES = 4 * 1024 * 1024;
const USER_MESSAGE_LIMIT = 5;

const ALLOWED_AUTH_KEYS = new Set([
  "availability",
  "latest_user_message",
  "relevant_prior_messages",
]);
const ALLOWED_MESSAGE_KEYS = new Set(["id", "role", "text", "source"]);

function unavailableResult(
  source: string,
  rejectedReason: string,
  extra: Partial<AuthorizationDiagnostics> = {},
): { auth: AuthorizationEvidence; diagnostics: AuthorizationDiagnostics } {
  return {
    auth: {
      availability: "unavailable",
      latest_user_message: null,
      relevant_prior_messages: [],
    },
    diagnostics: {
      source,
      availability: "unavailable",
      messageCount: 0,
      rejectedReason,
      ...extra,
    },
  };
}

function parseUserMessage(raw: unknown): UserMessage | null {
  if (!isPlainObject(raw)) return null;
  if (Object.keys(raw).some((k) => !ALLOWED_MESSAGE_KEYS.has(k))) return null;
  if (
    typeof raw.id !== "string" ||
    raw.id.length === 0 ||
    raw.role !== "user" ||
    typeof raw.text !== "string" ||
    raw.text.trim().length === 0 ||
    typeof raw.source !== "string" ||
    raw.source.length === 0
  ) {
    return null;
  }
  return { id: raw.id, role: "user", text: raw.text, source: raw.source };
}

export function validateAuthorization(raw: unknown): AuthorizationEvidence {
  const empty: AuthorizationEvidence = {
    availability: "unavailable",
    latest_user_message: null,
    relevant_prior_messages: [],
  };
  if (!isPlainObject(raw)) return empty;
  if (Object.keys(raw).some((k) => !ALLOWED_AUTH_KEYS.has(k))) return empty;
  if (
    raw.availability !== "available" &&
    raw.availability !== "unavailable" &&
    raw.availability !== "truncated"
  ) {
    return empty;
  }
  const latest =
    raw.latest_user_message === null
      ? null
      : parseUserMessage(raw.latest_user_message);
  if (raw.availability === "available" && latest === null) return empty;
  if (!Array.isArray(raw.relevant_prior_messages)) return empty;
  const prior: UserMessage[] = [];
  for (const item of raw.relevant_prior_messages) {
    const parsed = parseUserMessage(item);
    if (!parsed) return empty;
    prior.push(parsed);
  }
  if (latest === null && prior.length > 0) return empty;
  return {
    availability: raw.availability,
    latest_user_message: latest,
    relevant_prior_messages: prior,
  };
}

export function stripUserRequestWrapper(raw: string): string {
  const startNewline = "<USER_REQUEST>\n";
  if (raw.startsWith(startNewline)) {
    const endIdx = raw.indexOf("\n</USER_REQUEST>");
    if (endIdx !== -1) {
      return raw.slice(startNewline.length, endIdx).trim();
    }
  }
  const openTag = "<USER_REQUEST>";
  const closeTag = "</USER_REQUEST>";
  const startIdx = raw.indexOf(openTag);
  if (startIdx !== -1) {
    const endIdx = raw.indexOf(closeTag, startIdx + openTag.length);
    if (endIdx !== -1) {
      return raw.slice(startIdx + openTag.length, endIdx).trim();
    }
  }
  return raw.trim();
}

function lastUserInputEvidence(raw: unknown): {
  auth: AuthorizationEvidence;
  diagnostics: AuthorizationDiagnostics;
} | null {
  if (typeof raw !== "string") return null;
  const text = stripUserRequestWrapper(raw);
  if (text.length === 0) return null;
  const hash = createHash("sha256").update(text).digest("hex").slice(0, 16);
  return {
    auth: {
      availability: "available",
      latest_user_message: {
        id: `lastUserInput:${hash}`,
        role: "user",
        text,
        source: "agy_last_user_input",
      },
      relevant_prior_messages: [],
    },
    diagnostics: {
      source: "agy_last_user_input",
      availability: "available",
      messageCount: 1,
    },
  };
}

interface TailRead {
  text: string;
  bytesRead: number;
  tailUsed: boolean;
  fileSize: number;
}

function readTailUtf8(filePath: string, maxBytes: number): TailRead | null {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, "r");
    const stat = fstatSync(fd);
    if (!stat.isFile()) return null;
    const length = stat.size;
    const offset = Math.max(0, length - maxBytes);
    const toRead = length - offset;
    const buffer = Buffer.allocUnsafe(toRead);
    let total = 0;
    while (total < toRead) {
      const n = readSync(fd, buffer, total, toRead - total, offset + total);
      if (n === 0) break;
      total += n;
    }
    let slice = buffer.subarray(0, total);
    if (offset > 0) {
      const nlIndex = slice.indexOf(0x0a);
      if (nlIndex === -1) return null;
      slice = slice.subarray(nlIndex + 1);
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return {
      text: decoder.decode(slice),
      bytesRead: total,
      tailUsed: offset > 0,
      fileSize: length,
    };
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

type ParsedLine =
  | { kind: "skip" }
  | { kind: "message"; step: number; message: UserMessage }
  | { kind: "invalid"; reason: string };

function parseTranscriptLine(
  line: string,
  currentStep: number | null,
  previousStep: number | null,
  conversationId: string,
  messageSource: string,
): ParsedLine {
  const trimmed = line.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return { kind: "invalid", reason: "malformed_transcript" };
  }
  // Skip JSON.parse for non-user records while keeping line-framing checks above.
  if (
    !trimmed.includes('"USER_INPUT"') ||
    !trimmed.includes('"USER_EXPLICIT"')
  ) {
    return { kind: "skip" };
  }
  let entry: unknown;
  try {
    entry = JSON.parse(trimmed);
  } catch {
    return { kind: "invalid", reason: "malformed_transcript" };
  }
  if (!isPlainObject(entry)) {
    return { kind: "invalid", reason: "malformed_transcript" };
  }
  const step = entry.step_index;
  if (typeof step !== "number" || !Number.isInteger(step) || step < 0) {
    return { kind: "invalid", reason: "malformed_transcript" };
  }
  if (
    (currentStep !== null && step >= currentStep) ||
    entry.type !== "USER_INPUT" ||
    entry.source !== "USER_EXPLICIT"
  ) {
    return { kind: "skip" };
  }
  if (
    entry.status !== "DONE" ||
    (previousStep !== null && step >= previousStep) ||
    typeof entry.content !== "string"
  ) {
    return { kind: "invalid", reason: "invalid_user_entry" };
  }
  const text = stripUserRequestWrapper(entry.content);
  if (text.length === 0) {
    return { kind: "invalid", reason: "empty_user_entry" };
  }
  return {
    kind: "message",
    step,
    message: {
      id: `${conversationId}:${step}`,
      role: "user",
      text,
      source: messageSource,
    },
  };
}

function scanTranscriptTail(
  tail: TailRead,
  currentStep: number | null,
  conversationId: string,
  messageSource: string,
): {
  messages: UserMessage[];
  windowLimitReached: boolean;
  historyFallback?: string;
  errorReason?: string;
} {
  const messages: UserMessage[] = [];
  let previousStep: number | null = null;
  let windowLimitReached = false;
  let historyFallback: string | undefined;

  const lines = tail.text
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    if (messages.length >= USER_MESSAGE_LIMIT) {
      windowLimitReached = true;
      break;
    }
    const parsed = parseTranscriptLine(
      lines[i],
      currentStep,
      previousStep,
      conversationId,
      messageSource,
    );
    if (parsed.kind === "skip") continue;
    if (parsed.kind === "invalid") {
      if (messages.length > 0) {
        messages.splice(1);
        historyFallback = "latest_only";
        break;
      }
      return {
        messages: [],
        windowLimitReached: false,
        errorReason: parsed.reason,
      };
    }
    previousStep = parsed.step;
    messages.push(parsed.message);
  }
  return { messages, windowLimitReached, historyFallback };
}

type TranscriptScanResult =
  | {
      kind: "error";
      reason: string;
      bytesRead?: number;
      tailUsed?: boolean;
    }
  | {
      kind: "ok";
      messages: UserMessage[];
      bytesRead: number;
      tailUsed: boolean;
      windowLimitReached: boolean;
      historyFallback?: string;
    };

function readAndScanTranscript(
  realTranscript: string,
  conversationId: string,
  currentStep: number | null,
  messageSource: string,
): TranscriptScanResult {
  let tail = readTailUtf8(realTranscript, INITIAL_TAIL_BYTES);
  if (!tail) {
    return { kind: "error", reason: "transcript_read_failed" };
  }

  let scan = scanTranscriptTail(
    tail,
    currentStep,
    conversationId,
    messageSource,
  );
  // Expand to 4 MiB only when the initial 256 KiB tail did not fill the 5-message window.
  if (
    !scan.errorReason &&
    scan.messages.length < USER_MESSAGE_LIMIT &&
    tail.tailUsed &&
    !scan.historyFallback
  ) {
    const expanded = readTailUtf8(realTranscript, MAX_TAIL_BYTES);
    if (expanded) {
      tail = expanded;
      scan = scanTranscriptTail(
        tail,
        currentStep,
        conversationId,
        messageSource,
      );
    }
  }

  if (scan.errorReason) {
    return {
      kind: "error",
      reason: scan.errorReason,
      bytesRead: tail.bytesRead,
      tailUsed: tail.tailUsed,
    };
  }

  return {
    kind: "ok",
    messages: scan.messages,
    bytesRead: tail.bytesRead,
    tailUsed: tail.tailUsed,
    windowLimitReached: scan.windowLimitReached,
    historyFallback: scan.historyFallback,
  };
}

type RootLookupResult =
  | { kind: "not_applicable" }
  | {
      kind: "found";
      auth: AuthorizationEvidence;
      diagnostics: AuthorizationDiagnostics;
    }
  | {
      kind: "empty";
      reason: string;
      bytesRead?: number;
      tailUsed?: boolean;
    }
  | {
      kind: "rejected";
      reason: string;
      rootConversationId?: string;
      bytesRead?: number;
      tailUsed?: boolean;
    };

function isValidSingleSegmentId(id: string): boolean {
  return (
    id !== "." &&
    id !== ".." &&
    !id.includes("/") &&
    !id.includes("\\") &&
    !id.includes("\0") &&
    basename(id) === id
  );
}

function collectFromRootConversation(
  artifactDir: string,
  conversationId: string,
  rootConversationId: unknown,
): RootLookupResult {
  if (
    rootConversationId === undefined ||
    rootConversationId === null ||
    rootConversationId === ""
  ) {
    return { kind: "not_applicable" };
  }
  if (typeof rootConversationId !== "string") {
    return { kind: "rejected", reason: "invalid_root_conversation_id" };
  }
  if (rootConversationId === conversationId) {
    return { kind: "not_applicable" };
  }
  if (!isValidSingleSegmentId(rootConversationId)) {
    return {
      kind: "rejected",
      reason: "invalid_root_conversation_id",
      rootConversationId,
    };
  }

  let realParent: string;
  try {
    realParent = realpathSync(dirname(artifactDir));
  } catch {
    return {
      kind: "rejected",
      reason: "canonicalize_failed",
      rootConversationId,
    };
  }

  let artifactExists = false;
  try {
    lstatSync(artifactDir);
    artifactExists = true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      return {
        kind: "rejected",
        reason: "canonicalize_failed",
        rootConversationId,
      };
    }
  }
  if (artifactExists) {
    let realArtifact: string;
    try {
      realArtifact = realpathSync(artifactDir);
    } catch {
      return {
        kind: "rejected",
        reason: "foreign_root_path",
        rootConversationId,
      };
    }
    if (
      dirname(realArtifact) !== realParent ||
      basename(realArtifact) !== conversationId
    ) {
      return {
        kind: "rejected",
        reason: "foreign_root_path",
        rootConversationId,
      };
    }
  }

  const siblingPath = join(realParent, rootConversationId);
  try {
    lstatSync(siblingPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { kind: "empty", reason: "root_no_user_messages" };
    }
    return {
      kind: "rejected",
      reason: "canonicalize_failed",
      rootConversationId,
    };
  }
  let realSibling: string;
  try {
    realSibling = realpathSync(siblingPath);
  } catch {
    return {
      kind: "rejected",
      reason: "foreign_root_path",
      rootConversationId,
    };
  }
  if (
    dirname(realSibling) !== realParent ||
    basename(realSibling) !== rootConversationId
  ) {
    return {
      kind: "rejected",
      reason: "foreign_root_path",
      rootConversationId,
    };
  }

  const logsPath = join(realSibling, ".system_generated", "logs");
  try {
    lstatSync(logsPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { kind: "empty", reason: "root_no_user_messages" };
    }
    return {
      kind: "rejected",
      reason: "canonicalize_failed",
      rootConversationId,
    };
  }
  let realLogs: string;
  try {
    realLogs = realpathSync(logsPath);
  } catch {
    return {
      kind: "rejected",
      reason: "foreign_root_path",
      rootConversationId,
    };
  }
  if (realLogs !== logsPath) {
    return {
      kind: "rejected",
      reason: "foreign_root_path",
      rootConversationId,
    };
  }

  let realRootTranscript: string | null = null;
  for (const name of ["transcript_full.jsonl", "transcript.jsonl"] as const) {
    const candidatePath = join(realLogs, name);
    let candidateExists = false;
    try {
      lstatSync(candidatePath);
      candidateExists = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        return {
          kind: "rejected",
          reason: "transcript_stat_failed",
          rootConversationId,
        };
      }
    }
    if (!candidateExists) continue;
    let realCandidate: string;
    try {
      realCandidate = realpathSync(candidatePath);
    } catch {
      return {
        kind: "rejected",
        reason: "foreign_root_path",
        rootConversationId,
      };
    }
    if (realCandidate !== candidatePath) {
      return {
        kind: "rejected",
        reason: "foreign_root_path",
        rootConversationId,
      };
    }
    realRootTranscript = realCandidate;
    break;
  }

  if (realRootTranscript === null) {
    return { kind: "empty", reason: "root_no_user_messages" };
  }

  // Pass null for currentStep because rootConversationId uses its own step counter.
  const scan = readAndScanTranscript(
    realRootTranscript,
    rootConversationId,
    null,
    "agy_root_transcript",
  );
  if (scan.kind === "error") {
    return {
      kind: "rejected",
      reason: scan.reason,
      rootConversationId,
      bytesRead: scan.bytesRead,
      tailUsed: scan.tailUsed,
    };
  }

  if (scan.messages.length === 0) {
    return {
      kind: "empty",
      reason: "root_no_user_messages",
      bytesRead: scan.bytesRead,
      tailUsed: scan.tailUsed,
    };
  }

  scan.messages.reverse();
  const latest = scan.messages.pop() ?? null;
  return {
    kind: "found",
    auth: {
      availability: "available",
      latest_user_message: latest,
      relevant_prior_messages: scan.messages,
    },
    diagnostics: {
      source: "agy_root_transcript",
      availability: "available",
      messageCount: (latest ? 1 : 0) + scan.messages.length,
      rootConversationId,
      transcriptBytesRead: scan.bytesRead,
      transcriptTailUsed: scan.tailUsed,
      windowLimitReached: scan.windowLimitReached,
      historyFallback: scan.historyFallback,
    },
  };
}

export function collectAuthorization(
  payload: HookPayload,
  options: {
    allowPayloadAuthorization?: boolean;
    autonomousMode?: AutonomousMode;
  } = {},
): {
  auth: AuthorizationEvidence;
  diagnostics: AuthorizationDiagnostics;
} {
  const autonomousMode: AutonomousMode = options.autonomousMode ?? "inherit";

  if (
    options.allowPayloadAuthorization === true &&
    payload.authorization !== undefined &&
    payload.authorization !== null
  ) {
    const auth = validateAuthorization(payload.authorization);
    const count =
      (auth.latest_user_message ? 1 : 0) + auth.relevant_prior_messages.length;
    return {
      auth,
      diagnostics: {
        source: "payload",
        availability: auth.availability,
        messageCount: count,
      },
    };
  }

  const transcriptPath = payload.transcriptPath;
  if (typeof transcriptPath === "string" && transcriptPath.length > 0) {
    const conversationId = payload.conversationId;
    const artifactDir = payload.artifactDirectoryPath;
    const currentStep =
      typeof payload.stepIdx === "number" && Number.isFinite(payload.stepIdx)
        ? payload.stepIdx
        : null;

    if (
      typeof conversationId !== "string" ||
      conversationId.length === 0 ||
      typeof artifactDir !== "string" ||
      artifactDir.length === 0 ||
      basename(artifactDir) !== conversationId
    ) {
      return unavailableResult("agy_transcript", "conversation_mismatch");
    }

    const tryRootFallback = (): {
      auth: AuthorizationEvidence;
      diagnostics: AuthorizationDiagnostics;
    } | null => {
      if (autonomousMode === "off") return null;
      const rootRes = collectFromRootConversation(
        artifactDir,
        conversationId,
        payload.rootConversationId,
      );
      if (rootRes.kind === "found") {
        return { auth: rootRes.auth, diagnostics: rootRes.diagnostics };
      }
      if (rootRes.kind === "rejected") {
        return unavailableResult("agy_root_transcript", rootRes.reason, {
          rootConversationId: rootRes.rootConversationId,
          transcriptBytesRead: rootRes.bytesRead,
          transcriptTailUsed: rootRes.tailUsed,
        });
      }
      if (rootRes.kind === "empty") {
        return (
          lastUserInputEvidence(payload.lastUserInput) ??
          unavailableResult("agy_root_transcript", rootRes.reason, {
            benignAbsence: true,
            rootConversationId:
              typeof payload.rootConversationId === "string"
                ? payload.rootConversationId
                : undefined,
            transcriptBytesRead: rootRes.bytesRead,
            transcriptTailUsed: rootRes.tailUsed,
          })
        );
      }
      return null;
    };

    let transcriptPresent = false;
    try {
      lstatSync(transcriptPath);
      transcriptPresent = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        return unavailableResult("agy_transcript", "transcript_stat_failed");
      }
    }
    if (!transcriptPresent) {
      return (
        tryRootFallback() ??
        lastUserInputEvidence(payload.lastUserInput) ??
        unavailableResult("agy_transcript", "transcript_missing", {
          benignAbsence: true,
        })
      );
    }

    let realArtifact: string;
    let realTranscript: string;
    try {
      realArtifact = realpathSync(artifactDir);
      realTranscript = realpathSync(transcriptPath);
    } catch {
      return unavailableResult("agy_transcript", "canonicalize_failed");
    }

    const expectedFull = join(
      realArtifact,
      ".system_generated",
      "logs",
      "transcript_full.jsonl",
    );
    const expectedCompact = join(
      realArtifact,
      ".system_generated",
      "logs",
      "transcript.jsonl",
    );
    if (realTranscript !== expectedFull && realTranscript !== expectedCompact) {
      // Never fall back to rootConversationId or lastUserInput when transcriptPath points outside the owned conversation.
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }

    const scan = readAndScanTranscript(
      realTranscript,
      conversationId,
      currentStep,
      "agy_transcript",
    );
    if (scan.kind === "error") {
      return unavailableResult("agy_transcript", scan.reason, {
        transcriptBytesRead: scan.bytesRead,
        transcriptTailUsed: scan.tailUsed,
      });
    }

    if (scan.messages.length > 0) {
      scan.messages.reverse();
      const latest = scan.messages.pop() ?? null;
      return {
        auth: {
          availability: "available",
          latest_user_message: latest,
          relevant_prior_messages: scan.messages,
        },
        diagnostics: {
          source: "agy_transcript",
          availability: "available",
          messageCount: (latest ? 1 : 0) + scan.messages.length,
          transcriptBytesRead: scan.bytesRead,
          transcriptTailUsed: scan.tailUsed,
          windowLimitReached: scan.windowLimitReached,
          historyFallback: scan.historyFallback,
        },
      };
    }

    return (
      tryRootFallback() ??
      lastUserInputEvidence(payload.lastUserInput) ??
      unavailableResult("agy_transcript", "no_user_messages", {
        benignAbsence: true,
        transcriptBytesRead: scan.bytesRead,
        transcriptTailUsed: scan.tailUsed,
      })
    );
  }

  return (
    lastUserInputEvidence(payload.lastUserInput) ??
    unavailableResult("none", "missing_authorization", { benignAbsence: true })
  );
}

export function computeAuthorizationEpoch(
  auth: AuthorizationEvidence,
): string | null {
  if (
    auth.availability !== "available" ||
    auth.latest_user_message === null ||
    auth.latest_user_message.role !== "user" ||
    auth.latest_user_message.text.trim().length === 0
  ) {
    return null;
  }
  return createHash("sha256")
    .update(JSON.stringify(auth.latest_user_message))
    .digest("hex");
}
