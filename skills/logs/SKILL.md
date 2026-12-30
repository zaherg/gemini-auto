---
name: logs
description: "Inspect recent gemini-auto PreToolUse approval decisions and audit records. Use when the user invokes /gemini-auto:logs or asks why gemini-auto allowed, asked, or denied a tool call."
---

# Gemini Auto-Approve logs

Read local daily UTC JSONL audit logs without calling the Gemini API.

1. Run `~/.gemini/config/plugins/gemini-auto/scripts/run-js.sh ~/.gemini/config/plugins/gemini-auto/dist/cli.js logs --limit 20` (or `./scripts/run-js.sh ./dist/cli.js logs --limit 20` from the plugin repository).
2. Add `--decision deny`, `--decision force_ask`, or `--decision ask` when filtering by outcome.
3. Run `logs --show <requestId> --json` to inspect the full record for one decision, including probabilities, failed checks, stage, rule ID, and latency.
4. Summarize the matching records clearly and do not print raw secrets.
