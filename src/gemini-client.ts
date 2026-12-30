import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { redactSecrets } from "./config.js";
import { validateDistribution } from "./policy.js";
import {
  AUTHORIZATIONS,
  POLICIES,
  RISKS,
  type Authorization,
  type ChoiceAnswer,
  type DecisionUsage,
  type GeminiDecisionResponse,
  type Policy,
  type Risk,
  type Rubric,
} from "./types.js";

const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const RETRY_DELAY_MS = 350;
const MIN_REMAINING_FOR_RETRY_MS = 2000;

export interface CommandRunResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  spawnError?: string;
}

export type CommandRunner = (
  binary: string,
  args: string[],
  stdin: string,
  timeoutMs: number,
) => Promise<CommandRunResult>;

function isExecutableFile(filePath: string): boolean {
  try {
    accessSync(filePath, constants.X_OK);
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

export function resolveGeminiApiBinary(
  configuredPath: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const trimmed = configuredPath.trim();
  if (trimmed.length > 0) {
    if (!isExecutableFile(trimmed)) {
      throw new Error(`Configured geminiApiPath is not executable: ${trimmed}`);
    }
    return trimmed;
  }

  const pathEnv = env.PATH ?? "";
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, "gemini-api");
    if (isExecutableFile(candidate)) return candidate;
  }

  const home = homedir();
  const fallbacks = [
    join(home, ".local", "bin", "gemini-api"),
    "/opt/homebrew/bin/gemini-api",
    "/usr/local/bin/gemini-api",
  ];
  for (const candidate of fallbacks) {
    if (isExecutableFile(candidate)) return candidate;
  }

  throw new Error(
    "gemini-api binary not found in PATH or standard directories (~/.local/bin, /opt/homebrew/bin, /usr/local/bin)",
  );
}

export function defaultCommandRunner(
  binary: string,
  args: string[],
  stdin: string,
  timeoutMs: number,
): Promise<CommandRunResult> {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;
    let timedOut = false;
    let forceKillTimer: ReturnType<typeof setTimeout> | undefined;

    const useProcessGroup = process.platform !== "win32";
    const child = spawn(binary, args, {
      stdio: ["pipe", "pipe", "pipe"],
      detached: useProcessGroup,
    });

    const killChild = (signal: NodeJS.Signals): void => {
      if (useProcessGroup && child.pid !== undefined) {
        try {
          process.kill(-child.pid, signal);
          return;
        } catch {
          // Fall back to direct child kill.
        }
      }
      try {
        child.kill(signal);
      } catch {
        // Process already exited.
      }
    };

    const finish = (result: CommandRunResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      resolve(result);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killChild("SIGTERM");
      forceKillTimer = setTimeout(() => {
        killChild("SIGKILL");
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
        child.unref();
        finish({
          exitCode: null,
          stdout,
          stderr,
          timedOut: true,
        });
      }, 500);
    }, Math.max(50, timeoutMs));

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdoutBytes += Buffer.byteLength(chunk, "utf8");
      if (stdoutBytes > MAX_OUTPUT_BYTES) {
        killChild("SIGKILL");
        finish({
          exitCode: 1,
          stdout: "",
          stderr: "gemini-api stdout exceeded 4 MiB limit",
          timedOut: false,
        });
        return;
      }
      stdout += chunk;
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      stderrBytes += Buffer.byteLength(chunk, "utf8");
      if (stderrBytes <= MAX_OUTPUT_BYTES) {
        stderr += chunk;
      }
    });

    child.on("error", (err) => {
      finish({
        exitCode: null,
        stdout,
        stderr,
        timedOut: false,
        spawnError: redactSecrets(err.message),
      });
    });

    child.on("close", (code) => {
      finish({
        exitCode: code,
        stdout,
        stderr,
        timedOut,
      });
    });

    child.stdin.on("error", () => {
      // Child may exit early before consuming stdin.
    });
    child.stdin.end(stdin, "utf8");
  });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseChoiceAnswer<C extends string>(
  raw: unknown,
  label: string,
  allowedChoices: readonly C[],
): ChoiceAnswer<C> {
  if (!isPlainObject(raw)) {
    throw new Error(`Missing or invalid '${label}' answer`);
  }
  if (raw.type !== "choice") {
    throw new Error(`Answer '${label}' must have type 'choice'`);
  }
  if (
    typeof raw.choice !== "string" ||
    !(allowedChoices as readonly string[]).includes(raw.choice)
  ) {
    throw new Error(`Invalid '${label}' choice value`);
  }
  if (
    typeof raw.confidence !== "number" ||
    !Number.isFinite(raw.confidence) ||
    raw.confidence < 0 ||
    raw.confidence > 1
  ) {
    throw new Error(`Invalid '${label}' confidence value`);
  }
  if (!isPlainObject(raw.probabilities)) {
    throw new Error(`Missing '${label}' probabilities map`);
  }
  const choice = raw.choice as C;
  const distErr = validateDistribution(
    label,
    allowedChoices,
    choice,
    raw.probabilities,
  );
  if (distErr) {
    throw new Error(distErr);
  }
  const probabilities = {} as Record<C, number>;
  for (const key of allowedChoices) {
    probabilities[key] = raw.probabilities[key] as number;
  }
  return {
    type: "choice",
    choice,
    probabilities,
    confidence: raw.confidence,
  };
}

function parseUsage(raw: unknown): DecisionUsage {
  if (!isPlainObject(raw)) {
    return { inputTokens: null, outputTokens: 0, totalTokens: null };
  }
  const totalTokens =
    typeof raw.total_tokens === "number" && Number.isFinite(raw.total_tokens)
      ? raw.total_tokens
      : null;
  const inputTokens =
    typeof raw.total_input_tokens === "number" &&
    Number.isFinite(raw.total_input_tokens)
      ? raw.total_input_tokens
      : totalTokens;
  const outputTokens =
    typeof raw.total_output_tokens === "number" &&
    Number.isFinite(raw.total_output_tokens)
      ? raw.total_output_tokens
      : 0;
  return { inputTokens, outputTokens, totalTokens };
}

export function parseDecisionOutput(
  stdout: string,
  model: string,
  durationMs: number,
  attempts: number,
): GeminiDecisionResponse {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error("gemini-api decide returned invalid JSON");
  }
  if (!isPlainObject(parsed) || !isPlainObject(parsed.answers)) {
    throw new Error("gemini-api decide response missing 'answers' object");
  }
  const answers = parsed.answers;
  return {
    model,
    answers: {
      risk: parseChoiceAnswer<Risk>(answers.risk, "risk", RISKS),
      authorization: parseChoiceAnswer<Authorization>(
        answers.authorization,
        "authorization",
        AUTHORIZATIONS,
      ),
      policy: parseChoiceAnswer<Policy>(answers.policy, "policy", POLICIES),
    },
    usage: parseUsage(parsed.usage),
    durationMs,
    attempts,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runGeminiDecision(
  inputText: string,
  rubric: Rubric,
  options: {
    model: string;
    geminiApiPath: string;
    requestTimeoutSec: number;
    runner?: CommandRunner;
    env?: NodeJS.ProcessEnv;
  },
): Promise<GeminiDecisionResponse> {
  const binary = resolveGeminiApiBinary(options.geminiApiPath, options.env);
  const runner = options.runner ?? defaultCommandRunner;
  const body = JSON.stringify({
    model: options.model,
    input: inputText,
    questions: rubric,
  });

  const startedAt = Date.now();
  const deadlineAt = startedAt + options.requestTimeoutSec * 1000;
  const args = ["decide", "--body", "@-", "-o", "json"];

  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const remainingMs = deadlineAt - Date.now();
    if (remainingMs <= 0) {
      throw new Error("gemini-api decide deadline exceeded");
    }

    const result = await runner(binary, args, body, remainingMs);
    if (result.spawnError) {
      throw new Error(`Failed to execute gemini-api: ${redactSecrets(result.spawnError)}`);
    }
    if (result.timedOut) {
      throw new Error(
        `gemini-api decide timed out after ${options.requestTimeoutSec}s`,
      );
    }

    if (result.exitCode === 0) {
      return parseDecisionOutput(
        result.stdout,
        options.model,
        Date.now() - startedAt,
        attempt,
      );
    }

    const stderrSnippet = redactSecrets(result.stderr.trim()).slice(0, 300);
    if (result.exitCode === 2) {
      throw new Error(
        `gemini-api decide usage error (exit 2)${stderrSnippet ? `: ${stderrSnippet}` : ""}`,
      );
    }
    if (result.exitCode === 3) {
      throw new Error(
        `gemini-api decide authentication error (exit 3)${stderrSnippet ? `: ${stderrSnippet}` : ""}`,
      );
    }

    const remainingAfter = deadlineAt - Date.now();
    if (
      result.exitCode === 1 &&
      attempt === 1 &&
      remainingAfter > MIN_REMAINING_FOR_RETRY_MS
    ) {
      await sleep(RETRY_DELAY_MS);
      continue;
    }

    throw new Error(
      `gemini-api decide failed (exit ${String(result.exitCode)})${stderrSnippet ? `: ${stderrSnippet}` : ""}`,
    );
  }

  throw new Error("gemini-api decide exhausted retries");
}
