import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { AuditRecord, Decision } from "./types.js";

function utcDateKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export function auditLogPath(dataDir: string, date: Date = new Date()): string {
  return join(dataDir, "logs", `${utcDateKey(date)}.jsonl`);
}

export function appendAuditRecord(dataDir: string, record: AuditRecord): void {
  try {
    const dir = join(dataDir, "logs");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const filePath = join(dir, `${record.timestamp.slice(0, 10)}.jsonl`);
    appendFileSync(filePath, `${JSON.stringify(record)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  } catch {
    // Audit logging is best-effort and must never crash the hook.
  }
}

export interface ReadLogsOptions {
  days?: number;
  limit?: number;
  decision?: Decision;
  requestId?: string;
  now?: Date;
}

function forEachAuditRecord(
  dataDir: string,
  options: {
    days: number;
    now: Date;
    requestId?: string;
    decision?: Decision;
  },
  onRecord: (record: AuditRecord) => boolean | void,
): void {
  for (let offset = 0; offset < options.days; offset += 1) {
    const day = new Date(options.now.getTime() - offset * 86_400_000);
    const filePath = auditLogPath(dataDir, day);
    let content: string;
    try {
      content = readFileSync(filePath, "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i].trim();
      if (!line) continue;
      if (options.requestId && !line.includes(options.requestId)) continue;
      if (options.decision && !line.includes(options.decision)) continue;
      let record: AuditRecord;
      try {
        record = JSON.parse(line) as AuditRecord;
      } catch {
        continue;
      }
      if (options.requestId && record.requestId !== options.requestId) {
        continue;
      }
      if (options.decision && record.decision !== options.decision) {
        continue;
      }
      if (onRecord(record) === false) {
        return;
      }
    }
  }
}

export function readAuditRecords(
  dataDir: string,
  options: ReadLogsOptions = {},
): AuditRecord[] {
  const results: AuditRecord[] = [];
  forEachAuditRecord(
    dataDir,
    {
      days: options.days ?? 30,
      now: options.now ?? new Date(),
      requestId: options.requestId,
      decision: options.decision,
    },
    (record) => {
      results.push(record);
      if (options.limit !== undefined && results.length >= options.limit) {
        return false;
      }
    },
  );
  return results;
}

export interface StatsBucket {
  period: string;
  windowMs: number;
  total: number;
  reviewed: number;
  allow: number;
  ask: number;
  forceAsk: number;
  deny: number;
  inputTokens: number;
  outputTokens: number;
  totalMs: number;
  avgMs: number;
}

const BUCKET_DEFS = [
  { period: "5m", windowMs: 5 * 60_000 },
  { period: "24h", windowMs: 24 * 60 * 60_000 },
  { period: "7d", windowMs: 7 * 24 * 60 * 60_000 },
  { period: "30d", windowMs: 30 * 24 * 60 * 60_000 },
] as const;

function createEmptyBuckets(): StatsBucket[] {
  return BUCKET_DEFS.map(({ period, windowMs }) => ({
    period,
    windowMs,
    total: 0,
    reviewed: 0,
    allow: 0,
    ask: 0,
    forceAsk: 0,
    deny: 0,
    inputTokens: 0,
    outputTokens: 0,
    totalMs: 0,
    avgMs: 0,
  }));
}

function accumulateRecord(
  buckets: StatsBucket[],
  cutoffs: number[],
  maxTs: number,
  record: AuditRecord,
): void {
  const ts = Date.parse(record.timestamp);
  if (!Number.isFinite(ts) || ts > maxTs) return;
  for (let i = 0; i < buckets.length; i += 1) {
    if (ts < cutoffs[i]) continue;
    const bucket = buckets[i];
    bucket.total += 1;
    if (record.decision === "allow") bucket.allow += 1;
    else if (record.decision === "ask") bucket.ask += 1;
    else if (record.decision === "force_ask") bucket.forceAsk += 1;
    else if (record.decision === "deny") bucket.deny += 1;

    if (record.stage === "reviewer") {
      bucket.reviewed += 1;
      if (typeof record.inputTokens === "number") {
        bucket.inputTokens += record.inputTokens;
      }
      if (typeof record.outputTokens === "number") {
        bucket.outputTokens += record.outputTokens;
      }
    }
    if (typeof record.durationMs === "number" && Number.isFinite(record.durationMs)) {
      bucket.totalMs += record.durationMs;
    }
  }
}

function finalizeBuckets(buckets: StatsBucket[]): StatsBucket[] {
  for (const bucket of buckets) {
    bucket.avgMs = bucket.total > 0 ? bucket.totalMs / bucket.total : 0;
  }
  return buckets;
}

export function aggregateStats(
  records: AuditRecord[],
  now: Date = new Date(),
): StatsBucket[] {
  const nowMs = now.getTime();
  const maxTs = nowMs + 60_000;
  const buckets = createEmptyBuckets();
  const cutoffs = BUCKET_DEFS.map(({ windowMs }) => nowMs - windowMs);
  for (const record of records) {
    accumulateRecord(buckets, cutoffs, maxTs, record);
  }
  return finalizeBuckets(buckets);
}

export function loadStats(dataDir: string, now: Date = new Date()): StatsBucket[] {
  const nowMs = now.getTime();
  const maxTs = nowMs + 60_000;
  const buckets = createEmptyBuckets();
  const cutoffs = BUCKET_DEFS.map(({ windowMs }) => nowMs - windowMs);
  forEachAuditRecord(dataDir, { days: 30, now }, (record) => {
    accumulateRecord(buckets, cutoffs, maxTs, record);
  });
  return finalizeBuckets(buckets);
}
