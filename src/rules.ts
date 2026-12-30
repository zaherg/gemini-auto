import { posix } from "node:path";
import {
  extractCommands,
  stripCommandWrappers,
  tokenizeSimple,
} from "./shell-parser.js";

export const DEFAULT_WHITELIST_TOOLS = [
  "read_file",
  "view_file",
  "grep_search",
  "find_by_name",
  "list_dir",
  "read_url_content",
  "search_web",
  "read_browser_page",
  "list_resources",
  "read_resource",
  "update_steps",
  "enter_plan_mode",
  "exit_plan_mode",
  "ask_question",
  "send_message",
] as const;

const SYSTEM_DIRS = [
  "/etc",
  "/private/etc",
  "/usr",
  "/var",
  "/private/var",
  "/bin",
  "/System",
  "/boot",
  "/sbin",
] as const;

const HOME_ROOTS = new Set([
  "~",
  "~/*",
  "$HOME",
  "$HOME/*",
  "${HOME}",
  "${HOME}/*",
]);

const ROOT_WILDCARD_RE = /^\/(?:[*?]|\.\*$|\?+\*?$)/;
const USER_HOME_ROOT_RE = /^\/(?:Users|home)(?:\/[^/]+(?:\/\*)?)?$/;

const BUILTIN_BLACKLIST_PATTERNS: readonly RegExp[] = [
  /\bmkfs(?:\.[a-z0-9]+)?\b/,
  /\bfdisk\b/,
  /\bdd\b[^\n;&|]*\bif=/,
  /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
  /(?:^|[;&|\n`$()])[ \t]*chmod[ \t]+(?:(?:-[rwxRWX0-7a-zA-Z]+|--[a-zA-Z-]+)[ \t]+)*0*777[ \t]+\//,
];

function normalizeRmTarget(raw: string): string {
  const normalized = posix.normalize(raw);
  if (normalized === "/") return "/";
  return normalized.replace(/\/+$/, "");
}

function isDangerousRmTarget(raw: string): string | null {
  const norm = normalizeRmTarget(raw);
  if (norm === "/" || ROOT_WILDCARD_RE.test(norm)) {
    return "root filesystem";
  }
  if (HOME_ROOTS.has(norm)) {
    return "home directory root";
  }
  for (const sysDir of SYSTEM_DIRS) {
    if (norm === sysDir || norm.startsWith(`${sysDir}/`)) {
      return `system directory '${sysDir}'`;
    }
  }
  if (USER_HOME_ROOT_RE.test(norm)) {
    return `user home root '${norm}'`;
  }
  if (
    norm === ".git" ||
    norm.startsWith(".git/") ||
    norm.endsWith("/.git") ||
    norm.includes("/.git/")
  ) {
    return "git metadata directory";
  }
  return null;
}

function checkRmBlacklist(command: string): string | null {
  const tokens = tokenizeSimple(command);
  const i = stripCommandWrappers(tokens);

  if (i >= tokens.length) return null;
  const cmdBase = tokens[i].split("/").pop() ?? tokens[i];
  if (cmdBase !== "rm") return null;

  let recursive = false;
  let endOfFlags = false;
  const operands: string[] = [];

  for (let j = i + 1; j < tokens.length; j += 1) {
    const tok = tokens[j];
    if (!endOfFlags && tok === "--") {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && tok.startsWith("-") && tok.length > 1) {
      if (tok === "--recursive") {
        recursive = true;
      } else if (!tok.startsWith("--") && /[rR]/.test(tok.slice(1))) {
        recursive = true;
      }
      continue;
    }
    operands.push(tok);
  }

  if (!recursive) return null;

  for (const operand of operands) {
    const hit = isDangerousRmTarget(operand);
    if (hit !== null) {
      return `Blocked by hard blacklist: recursive rm targeting ${hit}`;
    }
  }
  return null;
}

export function isWhitelistedTool(
  tool: string,
  whitelist: ReadonlySet<string>,
): boolean {
  return whitelist.has(tool);
}

export function checkHardBlacklist(
  command: string,
  extraPatterns: readonly RegExp[] = [],
): string | null {
  if (command.trim().length === 0) return null;
  const candidates = new Set([command, ...extractCommands(command)]);
  const allPatterns = [...BUILTIN_BLACKLIST_PATTERNS, ...extraPatterns];

  for (const candidate of candidates) {
    const rmHit = checkRmBlacklist(candidate);
    if (rmHit !== null) {
      return rmHit;
    }
    for (const pattern of allPatterns) {
      if (pattern.test(candidate)) {
        return `Blocked by hard blacklist: matched pattern '${pattern.source}'`;
      }
    }
  }
  return null;
}
