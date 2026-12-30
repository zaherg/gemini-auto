import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ENTRYPOINTS = ["hooks/pre-tool-use.ts", "cli.ts"] as const;

const EXPECTED_OUTPUTS = [
  "dist/hooks/pre-tool-use.js",
  "dist/cli.js",
] as const;

function collectJsTargetsFromString(text: string): string[] {
  const matches = text.match(/(?:\.?\/)?dist\/[A-Za-z0-9_./-]+\.js/g) ?? [];
  return matches.map((m) => m.replace(/^\.\//, ""));
}

function collectStringsRecursive(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStringsRecursive(item, out);
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value)) collectStringsRecursive(v, out);
  }
  return out;
}

async function main(): Promise<void> {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const distDir = join(repoRoot, "dist");

  for (const rel of ENTRYPOINTS) {
    const abs = join(repoRoot, rel);
    if (!existsSync(abs)) {
      throw new Error(`Missing build entrypoint: ${abs}`);
    }
  }

  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });

  const buildResult = await Bun.build({
    entrypoints: ENTRYPOINTS.map((rel) => join(repoRoot, rel)),
    root: repoRoot,
    outdir: distDir,
    target: "node",
    format: "esm",
    splitting: false,
    minify: true,
    sourcemap: "none",
  });

  if (!buildResult.success) {
    for (const log of buildResult.logs) {
      console.error(log);
    }
    throw new Error("Bun.build failed");
  }

  // Ensure Node executes dist/*.js as ESM even when installed without root package.json.
  writeFileSync(
    join(distDir, "package.json"),
    `${JSON.stringify({ type: "module" })}\n`,
    "utf8",
  );

  for (const rel of EXPECTED_OUTPUTS) {
    const abs = join(repoRoot, rel);
    if (!existsSync(abs)) {
      throw new Error(`Expected build output missing: ${rel}`);
    }
  }

  const hooksManifest = JSON.parse(
    readFileSync(join(repoRoot, "hooks.json"), "utf8"),
  ) as unknown;

  const referencedTargets = new Set<string>();
  for (const str of collectStringsRecursive(hooksManifest)) {
    for (const target of collectJsTargetsFromString(str)) {
      referencedTargets.add(target);
    }
  }

  for (const rel of referencedTargets) {
    const abs = join(repoRoot, rel);
    if (!existsSync(abs)) {
      throw new Error(
        `Manifest references ${rel}, which does not exist in dist/`,
      );
    }
  }

  for (const rel of EXPECTED_OUTPUTS) {
    const sizeKb = (statSync(join(repoRoot, rel)).size / 1024).toFixed(1);
    console.log(`built ${rel} (${sizeKb} KB)`);
  }
  console.log(`verified ${referencedTargets.size} manifest JS target(s)`);
}

main().catch((err) => {
  console.error(
    `build failed: ${err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
});
