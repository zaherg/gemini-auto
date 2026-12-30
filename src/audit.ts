import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
} from "node:fs";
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

export function readAuditRecords(
  dataDir: string,
  options: ReadLogsOptions = {},
): AuditRecord[] {
  const days = options.days ?? 30;
  const now = options.now ?? new Date();
  const results: AuditRecord[] = [];

  for (let offset = 0; offset < days; offset += 1) {
    const day = new Date(now.getTime() - offset * 86_400_000);
    const filePath = auditLogPath(dataDir, day);
    if (!existsSync(filePath)) continue;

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
      results.push(record);
      if (options.limit !== undefined && results.length >= options.limit) {
        return results;
      }
    }
  }

  return results;
}
