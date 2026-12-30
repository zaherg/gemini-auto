import { evaluatePreToolUse } from "../src/pipeline.js";

const MAX_STDIN_BYTES = 8 * 1024 * 1024;

class StdinLimitError extends Error {
  constructor() {
    super("PreToolUse stdin payload exceeded 8 MiB limit.");
  }
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      process.stdin.pause();
      process.stdin.destroy();
      reject(err);
    };

    process.stdin.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      totalBytes += buf.length;
      if (totalBytes > MAX_STDIN_BYTES) {
        fail(new StdinLimitError());
        return;
      }
      chunks.push(buf);
    });
    process.stdin.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    process.stdin.on("error", (err) => {
      fail(err instanceof Error ? err : new Error(String(err)));
    });
  });
}

async function main(): Promise<void> {
  try {
    const raw = await readStdin();
    const output = await evaluatePreToolUse(raw);
    process.stdout.write(`${JSON.stringify(output)}\n`);
  } catch (err) {
    const detail =
      err instanceof StdinLimitError
        ? err.message
        : "Unexpected internal hook error.";
    process.stdout.write(
      `${JSON.stringify({
        decision: "deny",
        reason: `[gemini-auto: DENIED] ${detail}`,
      })}\n`,
    );
  }
  process.exitCode = 0;
}

void main();
