import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  type Stats,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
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

interface ChunkRead {
  text: string;
  bytesRead: number;
  consumedStart: number;
  noNewlineInChunk: boolean;
}

function readChunk(
  fd: number,
  offset: number,
  length: number,
  trimFirstPartialLine: boolean,
): ChunkRead | null {
  try {
    const buffer = Buffer.allocUnsafe(length);
    let total = 0;
    while (total < length) {
      const n = readSync(fd, buffer, total, length - total, offset + total);
      if (n === 0) break;
      total += n;
    }
    let slice = buffer.subarray(0, total);
    let consumedStart = offset;
    if (trimFirstPartialLine) {
      const nlIndex = slice.indexOf(0x0a);
      if (nlIndex === -1) {
        return {
          text: "",
          bytesRead: total,
          consumedStart: offset + total,
          noNewlineInChunk: true,
        };
      }
      consumedStart = offset + nlIndex + 1;
      slice = slice.subarray(nlIndex + 1);
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return {
      text: decoder.decode(slice),
      bytesRead: total,
      consumedStart,
      noNewlineInChunk: false,
    };
  } catch {
    return null;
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

interface ScanState {
  messages: UserMessage[];
  previousStep: number | null;
  windowLimitReached: boolean;
  historyFallback?: string;
}

function scanChunkBackwards(
  text: string,
  currentStep: number | null,
  conversationId: string,
  messageSource: string,
  state: ScanState,
): string | undefined {
  let lineEnd = text.length;
  while (lineEnd > 0) {
    const nlIdx = text.lastIndexOf("\n", lineEnd - 1);
    const lineStart = nlIdx === -1 ? 0 : nlIdx + 1;
    const rawLine = text.slice(lineStart, lineEnd);
    lineEnd = nlIdx === -1 ? 0 : nlIdx;
    if (rawLine.trim().length === 0) continue;
    if (state.messages.length >= USER_MESSAGE_LIMIT) {
      state.windowLimitReached = true;
      return undefined;
    }
    const parsed = parseTranscriptLine(
      rawLine,
      currentStep,
      state.previousStep,
      conversationId,
      messageSource,
    );
    if (parsed.kind === "skip") continue;
    if (parsed.kind === "invalid") {
      if (state.messages.length > 0) {
        state.messages.splice(1);
        state.historyFallback = "latest_only";
        return undefined;
      }
      return parsed.reason;
    }
    state.previousStep = parsed.step;
    state.messages.push(parsed.message);
  }
  return undefined;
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
  let fd: number | undefined;
  try {
    fd = openSync(
      realTranscript,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      return { kind: "error", reason: "transcript_read_failed" };
    }
    const fileSize = stat.size;
    const offset1 = Math.max(0, fileSize - INITIAL_TAIL_BYTES);
    const chunk1 = readChunk(fd, offset1, fileSize - offset1, offset1 > 0);
    if (!chunk1) {
      return { kind: "error", reason: "transcript_read_failed" };
    }

    const state: ScanState = {
      messages: [],
      previousStep: null,
      windowLimitReached: false,
    };
    let bytesRead = chunk1.bytesRead;
    let tailUsed = offset1 > 0;
    let errorReason: string | undefined;

    if (!chunk1.noNewlineInChunk) {
      errorReason = scanChunkBackwards(
        chunk1.text,
        currentStep,
        conversationId,
        messageSource,
        state,
      );
    }

    // Read only the preceding [offset2, consumedStart) prefix on the same fd when expanding to 4 MiB.
    if (
      !errorReason &&
      state.messages.length < USER_MESSAGE_LIMIT &&
      offset1 > 0 &&
      !state.historyFallback
    ) {
      const offset2 = Math.max(0, fileSize - MAX_TAIL_BYTES);
      const end2 = chunk1.noNewlineInChunk ? fileSize : chunk1.consumedStart;
      tailUsed = offset2 > 0;
      if (end2 > offset2) {
        const chunk2 = readChunk(fd, offset2, end2 - offset2, offset2 > 0);
        if (!chunk2 || (offset2 > 0 && chunk2.noNewlineInChunk)) {
          return {
            kind: "error",
            reason: "transcript_read_failed",
            bytesRead: bytesRead + (chunk2?.bytesRead ?? 0),
            tailUsed,
          };
        }
        bytesRead += chunk2.bytesRead;
        errorReason = scanChunkBackwards(
          chunk2.text,
          currentStep,
          conversationId,
          messageSource,
          state,
        );
      }
    }

    if (errorReason) {
      return {
        kind: "error",
        reason: errorReason,
        bytesRead,
        tailUsed,
      };
    }

    return {
      kind: "ok",
      messages: state.messages,
      bytesRead,
      tailUsed,
      windowLimitReached: state.windowLimitReached,
      historyFallback: state.historyFallback,
    };
  } catch {
    return { kind: "error", reason: "transcript_read_failed" };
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

type SubpathCheck =
  | { kind: "missing" }
  | { kind: "ok"; realPath: string; stat: Stats }
  | { kind: "rejected"; reason: string }
  | { kind: "error"; reason: string };

function verifyNonSymlinkSubpath(
  parentReal: string,
  segment: string,
): SubpathCheck {
  const full = join(parentReal, segment);
  let stat: Stats;
  try {
    stat = lstatSync(full);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { kind: "missing" };
    }
    return { kind: "error", reason: "canonicalize_failed" };
  }
  if (stat.isSymbolicLink()) {
    return { kind: "rejected", reason: "foreign_path" };
  }
  let realPath: string;
  try {
    realPath = realpathSync(full);
  } catch {
    return { kind: "rejected", reason: "foreign_path" };
  }
  if (realPath !== full) {
    return { kind: "rejected", reason: "foreign_path" };
  }
  return { kind: "ok", realPath, stat };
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
    id.length > 0 &&
    id !== "." &&
    id !== ".." &&
    !id.includes("/") &&
    !id.includes("\\") &&
    !id.includes("\0") &&
    basename(id) === id
  );
}

function collectFromRootConversation(
  realParent: string,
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

  const sibling = verifyNonSymlinkSubpath(realParent, rootConversationId);
  if (sibling.kind === "missing") {
    return { kind: "empty", reason: "root_no_user_messages" };
  }
  if (sibling.kind !== "ok") {
    return {
      kind: "rejected",
      reason: sibling.kind === "rejected" ? "foreign_root_path" : sibling.reason,
      rootConversationId,
    };
  }

  const sysGen = verifyNonSymlinkSubpath(sibling.realPath, ".system_generated");
  if (sysGen.kind === "missing") {
    return { kind: "empty", reason: "root_no_user_messages" };
  }
  if (sysGen.kind !== "ok") {
    return {
      kind: "rejected",
      reason: sysGen.kind === "rejected" ? "foreign_root_path" : sysGen.reason,
      rootConversationId,
    };
  }

  const logs = verifyNonSymlinkSubpath(sysGen.realPath, "logs");
  if (logs.kind === "missing") {
    return { kind: "empty", reason: "root_no_user_messages" };
  }
  if (logs.kind !== "ok") {
    return {
      kind: "rejected",
      reason: logs.kind === "rejected" ? "foreign_root_path" : logs.reason,
      rootConversationId,
    };
  }

  let realRootTranscript: string | null = null;
  for (const name of ["transcript_full.jsonl", "transcript.jsonl"] as const) {
    const candidate = verifyNonSymlinkSubpath(logs.realPath, name);
    if (candidate.kind === "missing") continue;
    if (candidate.kind !== "ok") {
      return {
        kind: "rejected",
        reason:
          candidate.kind === "rejected"
            ? "foreign_root_path"
            : "transcript_stat_failed",
        rootConversationId,
      };
    }
    realRootTranscript = candidate.realPath;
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

  if (
    payload.transcriptPath !== undefined &&
    payload.transcriptPath !== null &&
    typeof payload.transcriptPath !== "string"
  ) {
    return unavailableResult("agy_transcript", "invalid_transcript_path");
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
      !isValidSingleSegmentId(conversationId) ||
      typeof artifactDir !== "string" ||
      artifactDir.length === 0 ||
      basename(artifactDir) !== conversationId
    ) {
      return unavailableResult("agy_transcript", "conversation_mismatch");
    }

    const expectedFullLexical = resolve(
      artifactDir,
      ".system_generated",
      "logs",
      "transcript_full.jsonl",
    );
    const expectedCompactLexical = resolve(
      artifactDir,
      ".system_generated",
      "logs",
      "transcript.jsonl",
    );
    const resolvedTranscript = resolve(transcriptPath);
    let transcriptFileName: "transcript_full.jsonl" | "transcript.jsonl";
    if (resolvedTranscript === expectedFullLexical) {
      transcriptFileName = "transcript_full.jsonl";
    } else if (resolvedTranscript === expectedCompactLexical) {
      transcriptFileName = "transcript.jsonl";
    } else {
      // Never fall back to rootConversationId, lastUserInput, or benignAbsence when transcriptPath is outside the owned conversation.
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }

    let realParent: string;
    try {
      realParent = realpathSync(dirname(artifactDir));
    } catch {
      return unavailableResult("agy_transcript", "canonicalize_failed");
    }

    const tryRootFallback = (): {
      auth: AuthorizationEvidence;
      diagnostics: AuthorizationDiagnostics;
    } | null => {
      if (autonomousMode === "off") return null;
      const rootRes = collectFromRootConversation(
        realParent,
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

    const artifactCheck = verifyNonSymlinkSubpath(realParent, conversationId);
    if (artifactCheck.kind === "rejected") {
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }
    if (artifactCheck.kind === "error") {
      return unavailableResult("agy_transcript", artifactCheck.reason);
    }
    if (artifactCheck.kind === "missing") {
      return (
        tryRootFallback() ??
        lastUserInputEvidence(payload.lastUserInput) ??
        unavailableResult("agy_transcript", "transcript_missing", {
          benignAbsence: true,
        })
      );
    }

    const sysGenCheck = verifyNonSymlinkSubpath(
      artifactCheck.realPath,
      ".system_generated",
    );
    if (sysGenCheck.kind === "rejected") {
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }
    if (sysGenCheck.kind === "error") {
      return unavailableResult("agy_transcript", sysGenCheck.reason);
    }
    if (sysGenCheck.kind === "missing") {
      return (
        tryRootFallback() ??
        lastUserInputEvidence(payload.lastUserInput) ??
        unavailableResult("agy_transcript", "transcript_missing", {
          benignAbsence: true,
        })
      );
    }

    const logsCheck = verifyNonSymlinkSubpath(sysGenCheck.realPath, "logs");
    if (logsCheck.kind === "rejected") {
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }
    if (logsCheck.kind === "error") {
      return unavailableResult("agy_transcript", logsCheck.reason);
    }
    if (logsCheck.kind === "missing") {
      return (
        tryRootFallback() ??
        lastUserInputEvidence(payload.lastUserInput) ??
        unavailableResult("agy_transcript", "transcript_missing", {
          benignAbsence: true,
        })
      );
    }

    const fileCheck = verifyNonSymlinkSubpath(
      logsCheck.realPath,
      transcriptFileName,
    );
    if (fileCheck.kind === "rejected") {
      return unavailableResult("agy_transcript", "foreign_transcript_path");
    }
    if (fileCheck.kind === "error") {
      return unavailableResult("agy_transcript", "transcript_stat_failed");
    }
    if (fileCheck.kind === "missing") {
      return (
        tryRootFallback() ??
        lastUserInputEvidence(payload.lastUserInput) ??
        unavailableResult("agy_transcript", "transcript_missing", {
          benignAbsence: true,
        })
      );
    }

    const scan = readAndScanTranscript(
      fileCheck.realPath,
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
