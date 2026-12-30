# gemini-auto

`gemini-auto` is an auto-approval plugin for Google Antigravity.
It reviews `PreToolUse` tool calls through the local `gemini-api` CLI using Google's Gemini Decisions API (`gemini-decision-2`).

This project is inspired by [any-auto](https://github.com/jjyr/any-auto) by `jjyr`, which designed the multi-stage approval pipeline, transcript authorization checks, probability-gated decision policy, and per-conversation circuit breaker.
`gemini-auto` focuses on Antigravity only, removes the background daemon and multi-provider adapters, and runs with zero runtime npm dependencies.

## How it works

Each `PreToolUse` hook call passes through four stages in order:

1. **Whitelist check.** Known read-only and workflow tools are approved locally without calling the model.
2. **Blacklist check.** Commands are split across shell operators and substitutions, and destructive patterns such as wiping `/`, deleting `.git`, or running `mkfs` are denied immediately.
3. **Authorization and circuit breaker.** Trusted user messages are read from the conversation transcript. By default (`autonomousMode` set to `inherit`), subagents and `/swarm` workers with no direct user messages inherit trusted user messages from the sibling `rootConversationId` transcript before falling back to `lastUserInput`. Set `autonomousMode` to `routine` to let standalone workers proceed on low-risk and medium-risk local actions without a user transcript. A per-conversation circuit breaker denies further reviewed actions after repeated denials until a new user message arrives.
4. **Gemini decision review.** Remaining tool calls are sent to `gemini-api decide` with a three-question rubric covering risk, authorization, and policy. Clear low-risk or authorized actions are allowed, prohibited or critical actions are denied, and uncertain cases return `force_ask` so you can confirm manually.

## Requirements

Install these tools before you install the plugin:

- Antigravity CLI, Antigravity App, or Antigravity IDE.
- Bun or Node.js 20 or newer.
- The `gemini-api` CLI, authenticated with `gemini-api auth login`, `GEMINI_API_KEY`, or `~/.config/gemini-api/config.yaml`.

## Install

The `main` branch includes prebuilt bundles under `dist/`, so you do not need to clone or build the repository.

Before you enable `gemini-auto`, disable or remove any `"any-auto"` entry in `~/.gemini/config/hooks.json` so tool calls do not run through both hooks.

1. Install the plugin from GitHub:

```sh
agy plugin install https://github.com/zaherg/gemini-auto
```

2. Restart Antigravity.
3. Run `/gemini-auto:status` in Antigravity, or run `doctor` from a terminal:

```sh
~/.gemini/config/plugins/gemini-auto/scripts/run-js.sh ~/.gemini/config/plugins/gemini-auto/dist/cli.js doctor --json
```

The command prints JSON with `"ok": true`, the detected `gemini-api` path and auth source, and any active hook conflict warning.

## Run commands

Antigravity exposes two plugin skills:

- `/gemini-auto:status` checks `gemini-api` readiness, configuration, and hook conflicts without calling the model.
- `/gemini-auto:logs` inspects recent local approval decisions.

You can also run the bundled CLI directly from the plugin directory:

```sh
./scripts/run-js.sh ./dist/cli.js doctor --json
./scripts/run-js.sh ./dist/cli.js config --init
./scripts/run-js.sh ./dist/cli.js config --json
./scripts/run-js.sh ./dist/cli.js logs --limit 20
./scripts/run-js.sh ./dist/cli.js logs --show <requestId>
./scripts/run-js.sh ./dist/cli.js stats
./scripts/run-js.sh ./dist/cli.js eval ./evals/scenarios.jsonl --live
```

The `eval` command runs JSONL fixture suites without changing circuit breaker state or audit logs.
It accepts the same JSONL structure used by [any-auto](https://github.com/jjyr/any-auto) suites.

## Configure

`gemini-auto` works without a configuration file.
To customize settings, create `~/.config/gemini-auto/config.json` (or set `GEMINI_AUTO_CONFIG` or `XDG_CONFIG_HOME`).
Runtime state and daily UTC JSONL logs are stored under `GEMINI_AUTO_DATA_DIR`, `PLUGIN_DATA`, `XDG_DATA_HOME`, or `~/.local/share/gemini-auto`.

Unknown configuration keys fail closed with a configuration error.

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Set to `false` to return `ask` instead of auto-approving. |
| `model` | `gemini-decision-2` | Decision model passed to `gemini-api decide`. |
| `geminiApiPath` | `""` | Explicit path to `gemini-api`. Leave empty to search `PATH` and standard bin directories. |
| `requestTimeoutSec` | `20` | Timeout in seconds, integer from `1` to `28`. |
| `probabilityThreshold` | `0.55` | Minimum calibrated probability required for approval, from `0` to `1`. |
| `uncertainDecision` | `force_ask` | Outcome for incomplete evidence, threshold misses, or reviewer errors (`force_ask`, `ask`, or `deny`). |
| `autonomousMode` | `inherit` | Handling when a worker has no direct user messages. `off` checks only the current conversation and `lastUserInput`. `inherit` reads trusted user messages from the verified sibling `rootConversationId` transcript first. `routine` also allows low-risk and medium-risk local actions without a user transcript while blocking high-risk auto-approval. |
| `contextBudgetBytes` | `24576` | Maximum formatted review input size in bytes, at least `1024`. Oldest prior user messages drop first. |
| `whitelistTools` | Built-in list | Replaces the default read-only and workflow tool allowlist. |
| `extraWhitelistTools` | `[]` | Appends additional whitelisted tool names. |
| `blacklistPatterns` | `[]` | Appends extra regular expressions checked against raw and split shell commands. |
| `instructions` | `{}` | Optional `risk`, `authorization`, and `policy` instruction overrides, up to 4096 UTF-8 bytes each. |
| `circuitBreaker` | `enabled: true, 3 consecutive, 4 of 5 window` | Denies reviewed calls after repeated hard denials until a new user message arrives. |
| `diagnosticSnapshot` | `false` | Set to `true` to store formatted input and rubric text in audit logs. |

Example `~/.config/gemini-auto/config.json`:

```json
{
	"model": "gemini-decision-2",
	"probabilityThreshold": 0.55,
	"uncertainDecision": "force_ask",
	"autonomousMode": "inherit",
	"extraWhitelistTools": [],
	"blacklistPatterns": []
}
```

Environment variables override values from `config.json`:

- `GEMINI_AUTO_ENABLED`
- `GEMINI_AUTO_MODEL`
- `GEMINI_AUTO_CLI_PATH`
- `GEMINI_AUTO_TIMEOUT`
- `GEMINI_AUTO_THRESHOLD`
- `GEMINI_AUTO_UNCERTAIN_DECISION`
- `GEMINI_AUTO_AUTONOMOUS_MODE`

## Develop from source

Source builds use Bun (`1.5.0`, pinned in `.bun-version`).

1. Install development dependencies and build `dist/`:

```sh
bun install
bun run build
```

2. Run the typecheck, test suite, strict plugin validator, and local installer dry run:

```sh
bun run typecheck
bun test
agy plugin validate . --strict --json
./scripts/install-local.sh --dry-run
```

3. Run the live evaluation suite against `gemini-decision-2`:

```sh
bun run eval:live
```

4. Install from your local checkout:

```sh
agy plugin install .
```

To copy files into `~/.gemini/config/plugins/gemini-auto` without invoking `agy`, run `./scripts/install-local.sh`.

## Credits and license

`gemini-auto` is inspired by [any-auto](https://github.com/jjyr/any-auto).
The overall design, safety rules, transcript authorization boundary, probability decision policy, circuit breaker, and evaluation fixture format build on its ideas for a lightweight Antigravity and `gemini-api` workflow.

Released under the [MIT License](LICENSE).
