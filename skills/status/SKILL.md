---
name: status
description: "Check gemini-auto readiness, gemini-api authentication, effective configuration, and hook conflicts. Use when the user invokes /gemini-auto:status or asks to check gemini-auto status."
---

# Gemini Auto-Approve status

Run the local diagnostic check without making a model decision request.

1. Run `~/.gemini/config/plugins/gemini-auto/scripts/run-js.sh ~/.gemini/config/plugins/gemini-auto/dist/cli.js doctor --json` (or `./scripts/run-js.sh ./dist/cli.js doctor --json` from the plugin repository).
2. Report the `geminiApi` path, version, and auth source without printing raw API keys or tokens.
3. Report the effective configuration path, `enabled`, `model`, `probabilityThreshold`, `uncertainDecision`, `autonomousMode`, `requestTimeoutSec`, and `circuitBreaker` settings.
4. Report every warning or error verbatim, including any enabled `any-auto` hook conflict detected in `~/.gemini/config/hooks.json`.
5. If usage statistics are requested, run the same CLI with `stats --json`.
