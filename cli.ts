#!/usr/bin/env node
import { runCli } from "./src/cli.js";
import { redactSecrets } from "./src/config.js";

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    const msg = redactSecrets(err instanceof Error ? err.message : String(err));
    process.stderr.write(`gemini-auto: ${msg}\n`);
    process.exitCode = 1;
  });
