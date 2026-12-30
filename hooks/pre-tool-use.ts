import { evaluatePreToolUse } from "../src/pipeline.js";

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on("data", (chunk: Buffer | string) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    });
    process.stdin.on("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    process.stdin.on("error", reject);
  });
}

async function main(): Promise<void> {
  try {
    const raw = await readStdin();
    const output = await evaluatePreToolUse(raw);
    process.stdout.write(`${JSON.stringify(output)}\n`);
  } catch {
    process.stdout.write(
      `${JSON.stringify({
        decision: "deny",
        reason: "[gemini-auto: DENIED] Unexpected internal hook error.",
      })}\n`,
    );
  }
  process.exitCode = 0;
}

void main();
