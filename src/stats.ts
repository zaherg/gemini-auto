import { readAuditRecords } from "./audit.js";
import type { AuditRecord } from "./types.js";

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

export function aggregateStats(
  records: AuditRecord[],
  now: Date = new Date(),
): StatsBucket[] {
  const nowMs = now.getTime();
  return BUCKET_DEFS.map(({ period, windowMs }) => {
    const bucket: StatsBucket = {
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
    };
    const cutoff = nowMs - windowMs;
    for (const record of records) {
      const ts = Date.parse(record.timestamp);
      if (!Number.isFinite(ts) || ts < cutoff || ts > nowMs + 60_000) {
        continue;
      }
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
    bucket.avgMs = bucket.total > 0 ? bucket.totalMs / bucket.total : 0;
    return bucket;
  });
}

export function loadStats(dataDir: string, now: Date = new Date()): StatsBucket[] {
  const records = readAuditRecords(dataDir, { days: 30, now });
  return aggregateStats(records, now);
}
