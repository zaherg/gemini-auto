import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  checkTripped,
  observeUserEpoch,
  recordDecision,
  withBreakerLock,
} from "../src/breaker.js";

const TEST_ROOT = join(import.meta.dir, "..", ".test-tmp");
const CFG = {
  enabled: true,
  maxConsecutiveDenials: 3,
  windowSize: 5,
  windowDenialThreshold: 4,
};

let dir: string;

beforeEach(() => {
  mkdirSync(TEST_ROOT, { recursive: true });
  dir = mkdtempSync(join(TEST_ROOT, "breaker-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("breaker", () => {
  test("trips after 3 consecutive denials and resets only on a new user epoch", async () => {
    await withBreakerLock(dir, "c1", (state) => {
      observeUserEpoch(state, "epoch-1");
      recordDecision(state, "deny", CFG.windowSize);
      recordDecision(state, "deny", CFG.windowSize);
      expect(checkTripped(state, CFG)).toBeNull();
      recordDecision(state, "deny", CFG.windowSize);
      expect(checkTripped(state, CFG)).toContain("3 consecutive denials");
    });

    await withBreakerLock(dir, "c1", (state) => {
      expect(observeUserEpoch(state, "epoch-1")).toBe(false);
      expect(checkTripped(state, CFG)).not.toBeNull();
      // ask and force_ask never reset or trip.
      recordDecision(state, "force_ask", CFG.windowSize);
      recordDecision(state, "ask", CFG.windowSize);
      expect(checkTripped(state, CFG)).not.toBeNull();
      expect(observeUserEpoch(state, "epoch-2")).toBe(true);
      expect(checkTripped(state, CFG)).toBeNull();
    });
  });

  test("trips on 4 denials in rolling window of 5 ending in deny", async () => {
    await withBreakerLock(dir, "c2", (state) => {
      recordDecision(state, "deny", CFG.windowSize);
      recordDecision(state, "deny", CFG.windowSize);
      recordDecision(state, "allow", CFG.windowSize);
      recordDecision(state, "deny", CFG.windowSize);
      expect(checkTripped(state, CFG)).toBeNull();
      recordDecision(state, "deny", CFG.windowSize);
      expect(checkTripped(state, CFG)).toContain("4/5 denials");
    });
  });

  test("recovers stale lock files left by dead processes", async () => {
    const stateDir = join(dir, "state");
    mkdirSync(stateDir, { recursive: true });
    const hash = createHash("sha256").update("c3").digest("hex");
    const lockPath = join(stateDir, `cb_${hash}.json.lock`);
    writeFileSync(
      lockPath,
      JSON.stringify({ pid: 99999999, createdAt: Date.now() - 10_000, token: "old" }),
      "utf8",
    );

    const ran = await withBreakerLock(dir, "c3", (state) => {
      recordDecision(state, "deny", CFG.windowSize);
      return state.consecutiveDenials;
    });
    expect(ran).toBe(1);
  });

  test("throws on corrupted state file and skips rewriting unchanged state", async () => {
    const stateDir = join(dir, "state");
    mkdirSync(stateDir, { recursive: true });
    const hashCorrupt = createHash("sha256").update("c-bad").digest("hex");
    writeFileSync(join(stateDir, `cb_${hashCorrupt}.json`), "{broken", "utf8");
    await expect(
      withBreakerLock(dir, "c-bad", () => "ok"),
    ).rejects.toThrow();

    await withBreakerLock(dir, "c-unchanged", (state) => {
      observeUserEpoch(state, "e1");
    });
    const hashUnchanged = createHash("sha256").update("c-unchanged").digest("hex");
    const stateFile = join(stateDir, `cb_${hashUnchanged}.json`);
    const beforeStat = statSync(stateFile);
    await withBreakerLock(dir, "c-unchanged", (state) => {
      expect(checkTripped(state, CFG)).toBeNull();
    });
    const afterStat = statSync(stateFile);
    expect(afterStat.ino).toBe(beforeStat.ino);
    expect(afterStat.mtimeMs).toBe(beforeStat.mtimeMs);
  });
});
