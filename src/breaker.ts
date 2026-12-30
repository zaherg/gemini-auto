import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { sleep, type CircuitBreakerConfig, type Decision } from "./types.js";

const LOCK_TIMEOUT_MS = 1000;
const LOCK_POLL_MS = 15;
const STALE_LOCK_MS = 5000;
const MIN_HISTORY_KEEP = 20;

export interface BreakerState {
  consecutiveDenials: number;
  history: Array<"allow" | "deny">;
  authorizationEpoch?: string;
}

function defaultState(): BreakerState {
  return { consecutiveDenials: 0, history: [] };
}

function stateFilePath(dataDir: string, conversationId: string): string {
  const hash = createHash("sha256").update(conversationId).digest("hex");
  return join(dataDir, "state", `cb_${hash}.json`);
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

interface LockInspection {
  stale: boolean;
  ino?: number;
  mtimeMs?: number;
}

function inspectLock(lockPath: string): LockInspection {
  try {
    const stat = statSync(lockPath);
    const raw = readFileSync(lockPath, "utf8");
    if (raw.trim().length > 0) {
      const parsed = JSON.parse(raw) as { pid?: unknown; createdAt?: unknown };
      const old =
        typeof parsed.createdAt === "number" &&
        Date.now() - parsed.createdAt > STALE_LOCK_MS;
      const dead =
        typeof parsed.pid === "number" && !isProcessAlive(parsed.pid);
      return {
        stale: old || dead,
        ino: stat.ino,
        mtimeMs: stat.mtimeMs,
      };
    }
    return {
      stale: Date.now() - stat.mtimeMs > STALE_LOCK_MS,
      ino: stat.ino,
      mtimeMs: stat.mtimeMs,
    };
  } catch {
    try {
      const stat = statSync(lockPath);
      return {
        stale: Date.now() - stat.mtimeMs > STALE_LOCK_MS,
        ino: stat.ino,
        mtimeMs: stat.mtimeMs,
      };
    } catch {
      return { stale: false };
    }
  }
}

function loadState(filePath: string): BreakerState {
  let text: string;
  try {
    text = readFileSync(filePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return defaultState();
    }
    throw err;
  }
  const raw = JSON.parse(text) as unknown;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Corrupted circuit breaker state");
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.consecutiveDenials !== "number" ||
    !Number.isInteger(obj.consecutiveDenials) ||
    obj.consecutiveDenials < 0
  ) {
    throw new Error("Corrupted circuit breaker state");
  }
  if (
    !Array.isArray(obj.history) ||
    obj.history.some((item) => item !== "allow" && item !== "deny")
  ) {
    throw new Error("Corrupted circuit breaker state");
  }
  if (
    obj.authorizationEpoch !== undefined &&
    (typeof obj.authorizationEpoch !== "string" ||
      obj.authorizationEpoch.length === 0)
  ) {
    throw new Error("Corrupted circuit breaker state");
  }
  return {
    consecutiveDenials: obj.consecutiveDenials,
    history: obj.history as Array<"allow" | "deny">,
    authorizationEpoch: obj.authorizationEpoch as string | undefined,
  };
}

function saveStateAtomic(filePath: string, state: BreakerState): void {
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(state), {
    encoding: "utf8",
    mode: 0o600,
  });
  renameSync(tmpPath, filePath);
}

export function observeUserEpoch(
  state: BreakerState,
  epoch: string | null,
): boolean {
  if (epoch === null || state.authorizationEpoch === epoch) {
    return false;
  }
  const hadDenials =
    state.consecutiveDenials > 0 || state.history.includes("deny");
  state.consecutiveDenials = 0;
  state.history = [];
  state.authorizationEpoch = epoch;
  return hadDenials;
}

export function recordDecision(
  state: BreakerState,
  decision: Decision,
  windowSize: number,
): void {
  const maxKeep = Math.max(MIN_HISTORY_KEEP, windowSize);
  if (decision === "deny") {
    state.consecutiveDenials += 1;
    state.history.push("deny");
  } else if (decision === "allow") {
    state.consecutiveDenials = 0;
    state.history.push("allow");
  } else {
    // ask and force_ask do not trip or reset the breaker.
    return;
  }
  if (state.history.length > maxKeep) {
    state.history.splice(0, state.history.length - maxKeep);
  }
}

export function checkTripped(
  state: BreakerState,
  cfg: CircuitBreakerConfig,
): string | null {
  if (!cfg.enabled) return null;
  if (state.consecutiveDenials >= cfg.maxConsecutiveDenials) {
    return `Circuit breaker tripped: ${state.consecutiveDenials} consecutive denials reached threshold (${cfg.maxConsecutiveDenials}). Further reviewed actions are denied until a new user message.`;
  }
  if (state.history.length >= cfg.windowSize) {
    const window = state.history.slice(-cfg.windowSize);
    const denials = window.filter((entry) => entry === "deny").length;
    if (
      denials >= cfg.windowDenialThreshold &&
      window[window.length - 1] === "deny"
    ) {
      return `Circuit breaker tripped: ${denials}/${cfg.windowSize} denials in recent window. Further reviewed actions are denied until a new user message.`;
    }
  }
  return null;
}

export async function withBreakerLock<T>(
  dataDir: string,
  conversationId: string,
  fn: (state: BreakerState) => T | Promise<T>,
): Promise<T> {
  const stateDir = join(dataDir, "state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const filePath = stateFilePath(dataDir, conversationId);
  const lockPath = `${filePath}.lock`;
  const token = randomBytes(8).toString("hex");
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let acquired = false;

  while (!acquired) {
    let fd: number | undefined;
    try {
      fd = openSync(lockPath, "wx", 0o600);
      writeFileSync(
        fd,
        JSON.stringify({ pid: process.pid, createdAt: Date.now(), token }),
        "utf8",
      );
      closeSync(fd);
      fd = undefined;
      acquired = true;
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
        throw err;
      }
      if (Date.now() >= deadline) {
        throw new Error("Timed out acquiring circuit breaker lock");
      }
      const info = inspectLock(lockPath);
      if (info.stale && info.ino !== undefined && info.mtimeMs !== undefined) {
        await sleep(LOCK_POLL_MS);
        try {
          const current = statSync(lockPath);
          if (current.ino === info.ino && current.mtimeMs === info.mtimeMs) {
            unlinkSync(lockPath);
          }
        } catch {
          // Another process may have removed or replaced it.
        }
        continue;
      }
      await sleep(LOCK_POLL_MS);
    }
  }

  try {
    const state = loadState(filePath);
    const before = JSON.stringify(state);
    const result = await fn(state);
    if (JSON.stringify(state) !== before) {
      saveStateAtomic(filePath, state);
    }
    return result;
  } finally {
    try {
      const current = readFileSync(lockPath, "utf8");
      if (current.includes(token)) {
        unlinkSync(lockPath);
      }
    } catch {
      // Ignore missing or concurrently replaced lock.
    }
  }
}
