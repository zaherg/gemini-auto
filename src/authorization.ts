import { createHash } from "node:crypto";
import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import { basename, join } from "node:path";
import type {
  AuthorizationDiagnostics,
  AuthorizationEvidence,
  HookPayload,
  UserMessage,
} from "./types.js";

const TRANSCRIPT_BYTE_LIMIT = 4 * 1024 * 1024;
const USER_MESSAGE_LIMIT = 5;

function unavailable(): AuthorizationEvidence {
  return {
    availability: "unavailable",
    latest_user_message: null,
    relevant_prior_messages: [],
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseUserMessage(raw: unknown): UserMessage | null {
  if (!isPlainObject(raw)) return null;
  const keys = Object.keys(raw);
  const allowed = new Set(["id", "role", "text", "source"]);
  if (keys.some((k) => !allowed.has(k))) return null;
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
  return {
    id: raw.id,
    role: "user",
    text: raw.text,
    source: raw.source,
  };
}

export function validateAuthorization(raw: unknown): AuthorizationEvidence {
  if (!isPlainObject(raw)) return unavailable();
  const allowed = new Set([
    "availability",
    "latest_user_message",
    "relevant_prior_messages",
  ]);
  if (Object.keys(raw).some((k) => !allowed.has(k))) return unavailable();
  if (
    raw.availability !== "available" &&
    raw.availability !== "unavailable" &&
    raw.availability !== "truncated"
  ) {
    return unavailable();
  }
  const latest =
    raw.latest_user_message === null
      ? null
      : parseUserMessage(raw.latest_user_message);
  if (raw.availability === "available" && latest === null) {
    return unavailable();
  }
  if (!Array.isArray(raw.relevant_prior_messages)) return unavailable();
  const prior: UserMessage[] = [];
  for (const item of raw.relevant_prior_messages) {
    const parsed = parseUserMessage(item);
    if (!parsed) return unavailable();
    prior.push(parsed);
  }
  if (latest === null && prior.length > 0) return unavailable();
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

function readTailUtf8(filePath: string): {
  text: string;
  bytesRead: number;
  tailUsed: boolean;
} | null {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, "r");
    const stat = fstatSync(fd);
    if (!stat.isFile()) return null;
    const length = stat.size;
    const offset = Math.max(0, length - TRANSCRIPT_BYTE_LIMIT);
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
      // Discard the potentially partial first line before UTF-8 decoding.
      slice = slice.subarray(nlIndex + 1);
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return {
      text: decoder.decode(slice),
      bytesRead: total,
      tailUsed: offset > 0,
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

export function collectAuthorization(payload: HookPayload): {
  auth: AuthorizationEvidence;
  diagnostics: AuthorizationDiagnostics;
} {
  if (payload.authorization !== undefined && payload.authorization !== null) {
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
      return {
        auth: unavailable(),
        diagnostics: {
          source: "agy_transcript",
          availability: "unavailable",
          messageCount: 0,
          rejectedReason: "conversation_mismatch",
        },
      };
    }

    let transcriptPresent = false;
    try {
      lstatSync(transcriptPath);
      transcriptPresent = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            rejectedReason: "transcript_stat_failed",
          },
        };
      }
    }
    if (!transcriptPresent) {
      const fallback = lastUserInputEvidence(payload.lastUserInput);
      if (fallback) return fallback;
      return {
        auth: unavailable(),
        diagnostics: {
          source: "agy_transcript",
          availability: "unavailable",
          messageCount: 0,
          rejectedReason: "transcript_missing",
        },
      };
    }

    let realArtifact: string;
    let realTranscript: string;
    try {
      realArtifact = realpathSync(artifactDir);
      realTranscript = realpathSync(transcriptPath);
    } catch {
      return {
        auth: unavailable(),
        diagnostics: {
          source: "agy_transcript",
          availability: "unavailable",
          messageCount: 0,
          rejectedReason: "canonicalize_failed",
        },
      };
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
      // Never fall back to lastUserInput when transcriptPath points outside the owned conversation.
      return {
        auth: unavailable(),
        diagnostics: {
          source: "agy_transcript",
          availability: "unavailable",
          messageCount: 0,
          rejectedReason: "foreign_transcript_path",
        },
      };
    }

    const tail = readTailUtf8(realTranscript);
    if (!tail) {
      return {
        auth: unavailable(),
        diagnostics: {
          source: "agy_transcript",
          availability: "unavailable",
          messageCount: 0,
          rejectedReason: "transcript_read_failed",
        },
      };
    }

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
      let entry: unknown;
      try {
        entry = JSON.parse(lines[i]);
      } catch {
        if (messages.length > 0) {
          messages.splice(1);
          historyFallback = "latest_only";
          break;
        }
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            transcriptBytesRead: tail.bytesRead,
            transcriptTailUsed: tail.tailUsed,
            rejectedReason: "malformed_transcript",
          },
        };
      }

      if (!isPlainObject(entry)) {
        if (messages.length > 0) {
          messages.splice(1);
          historyFallback = "latest_only";
          break;
        }
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            rejectedReason: "malformed_transcript",
          },
        };
      }

      const step = entry.step_index;
      if (typeof step !== "number" || !Number.isInteger(step) || step < 0) {
        if (messages.length > 0) {
          messages.splice(1);
          historyFallback = "latest_only";
          break;
        }
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            rejectedReason: "malformed_transcript",
          },
        };
      }

      if (
        (currentStep !== null && step >= currentStep) ||
        entry.type !== "USER_INPUT" ||
        entry.source !== "USER_EXPLICIT"
      ) {
        continue;
      }

      if (
        entry.status !== "DONE" ||
        (previousStep !== null && step >= previousStep) ||
        typeof entry.content !== "string"
      ) {
        if (messages.length > 0) {
          messages.splice(1);
          historyFallback = "latest_only";
          break;
        }
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            rejectedReason: "invalid_user_entry",
          },
        };
      }

      const text = stripUserRequestWrapper(entry.content);
      if (text.length === 0) {
        if (messages.length > 0) {
          messages.splice(1);
          historyFallback = "latest_only";
          break;
        }
        return {
          auth: unavailable(),
          diagnostics: {
            source: "agy_transcript",
            availability: "unavailable",
            messageCount: 0,
            rejectedReason: "empty_user_entry",
          },
        };
      }

      previousStep = step;
      messages.push({
        id: `${conversationId}:${step}`,
        role: "user",
        text,
        source: "agy_transcript",
      });
    }

    if (messages.length > 0) {
      messages.reverse();
      const latest = messages.pop() ?? null;
      return {
        auth: {
          availability: "available",
          latest_user_message: latest,
          relevant_prior_messages: messages,
        },
        diagnostics: {
          source: "agy_transcript",
          availability: "available",
          messageCount: (latest ? 1 : 0) + messages.length,
          transcriptBytesRead: tail.bytesRead,
          transcriptTailUsed: tail.tailUsed,
          windowLimitReached,
          historyFallback,
        },
      };
    }

    const fallback = lastUserInputEvidence(payload.lastUserInput);
    if (fallback) return fallback;

    return {
      auth: unavailable(),
      diagnostics: {
        source: "agy_transcript",
        availability: "unavailable",
        messageCount: 0,
        transcriptBytesRead: tail.bytesRead,
        transcriptTailUsed: tail.tailUsed,
        rejectedReason: "no_user_messages",
      },
    };
  }

  const fallback = lastUserInputEvidence(payload.lastUserInput);
  if (fallback) return fallback;

  return {
    auth: unavailable(),
    diagnostics: {
      source: "none",
      availability: "unavailable",
      messageCount: 0,
      rejectedReason: "missing_authorization",
    },
  };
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
