const ENV_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)\s*/;
const SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash"]);
const WRAPPER_PREFIXES = new Set([
  "sudo",
  "command",
  "env",
  "doas",
  "nohup",
  "time",
  "nice",
  "exec",
  "builtin",
  "stdbuf",
]);
const WRAPPER_ARG_FLAGS: Record<string, ReadonlySet<string>> = {
  sudo: new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T"]),
  env: new Set(["-u", "-C", "-S", "--unset", "--chdir", "--split-string"]),
  doas: new Set(["-u", "-C"]),
  nice: new Set(["-n", "--adjustment"]),
  exec: new Set(["-a"]),
  time: new Set(["-f", "-o"]),
  stdbuf: new Set(["-i", "-o", "-e"]),
};
const ENV_TOKEN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const STANDALONE_REDIR_RE = /^(?:\d*[<>]{1,2}|&>>?)$/;
const ATTACHED_REDIR_RE = /^(?:\d*[<>]{1,2}|&>>?)\S/;
const WORD_START_BOUNDARY_RE = /[\s;&|()`{}]/;
const BRACE_OPEN_PREV_RE = /[\s;&|({]/;

function normalizeShellSource(src: string): string {
  let out = "";
  let inSingle = false;
  let inDouble = false;
  let inComment = false;
  let escaped = false;
  let atWordStart = true;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inComment) {
      if (ch === "\r" && src[i + 1] === "\n") {
        out += "\n";
        i += 1;
        inComment = false;
        atWordStart = true;
      } else if (ch === "\n") {
        out += "\n";
        inComment = false;
        atWordStart = true;
      }
      continue;
    }
    if (escaped) {
      out += ch;
      escaped = false;
      atWordStart = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      // POSIX removes unquoted/double-quoted backslash-newline continuations, never inside comments or single quotes.
      if (src[i + 1] === "\n") {
        i += 1;
        continue;
      }
      if (src[i + 1] === "\r" && src[i + 2] === "\n") {
        i += 2;
        continue;
      }
      escaped = true;
      out += ch;
      atWordStart = false;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
      atWordStart = false;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
      atWordStart = false;
      continue;
    }
    if (!inSingle && !inDouble && ch === "#" && atWordStart) {
      inComment = true;
      continue;
    }
    out += ch;
    atWordStart = !inSingle && !inDouble && WORD_START_BOUNDARY_RE.test(ch);
  }
  return out;
}

function buildDelimiterMatches(src: string): Map<number, number> {
  const matches = new Map<number, number>();
  const frames: Array<{
    kind: "root" | "cmdsub" | "paren" | "brace";
    openIndex: number;
    quote: "none" | "single" | "double";
  }> = [{ kind: "root", openIndex: -1, quote: "none" }];
  let inBacktick = false;
  let backtickStart = -1;
  let escaped = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    const top = frames[frames.length - 1];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && top.quote !== "single") {
      escaped = true;
      continue;
    }
    if (inBacktick) {
      if (ch === "`") {
        matches.set(backtickStart, i);
        inBacktick = false;
        backtickStart = -1;
      }
      continue;
    }
    if (ch === "'" && top.quote !== "double") {
      top.quote = top.quote === "single" ? "none" : "single";
      continue;
    }
    if (ch === '"' && top.quote !== "single") {
      top.quote = top.quote === "double" ? "none" : "double";
      continue;
    }
    if (top.quote === "single") continue;

    if (ch === "`") {
      inBacktick = true;
      backtickStart = i;
      continue;
    }
    if (ch === "$" && src[i + 1] === "(") {
      frames.push({ kind: "cmdsub", openIndex: i, quote: "none" });
      i += 1;
      continue;
    }
    if (top.quote === "double") continue;

    if (ch === "(" && src[i - 1] !== "$") {
      frames.push({ kind: "paren", openIndex: i, quote: "none" });
      continue;
    }
    if (
      ch === "{" &&
      src[i - 1] !== "$" &&
      (i === 0 || BRACE_OPEN_PREV_RE.test(src[i - 1])) &&
      /\s/.test(src[i + 1] ?? "")
    ) {
      frames.push({ kind: "brace", openIndex: i, quote: "none" });
      continue;
    }
    if (ch === ")") {
      if (top.kind === "paren" || top.kind === "cmdsub") {
        frames.pop();
        matches.set(top.openIndex, i);
      }
      continue;
    }
    if (ch === "}") {
      if (top.kind === "brace") {
        frames.pop();
        matches.set(top.openIndex, i);
      }
    }
  }
  return matches;
}

function stripOuterWrappers(
  src: string,
  matches?: Map<number, number>,
): string {
  let lo = 0;
  let hi = src.length - 1;
  while (lo <= hi && /\s/.test(src[lo])) lo += 1;
  while (hi >= lo && /\s/.test(src[hi])) hi -= 1;
  if (lo >= hi || (src[lo] !== "(" && src[lo] !== "{")) {
    return src.slice(lo, hi + 1);
  }
  const map = matches ?? buildDelimiterMatches(src);
  while (lo < hi) {
    while (lo <= hi && /\s/.test(src[lo])) lo += 1;
    while (hi >= lo && /\s/.test(src[hi])) hi -= 1;
    if (lo >= hi) break;
    const ch = src[lo];
    if ((ch === "(" || ch === "{") && map.get(lo) === hi) {
      lo += 1;
      hi -= 1;
      continue;
    }
    break;
  }
  return src.slice(lo, hi + 1);
}

export function cleanCommand(command: string): string {
  let s = normalizeShellSource(command).trim();
  while (s.length > 0) {
    const prev = s;
    s = stripOuterWrappers(s);
    const match = ENV_ASSIGNMENT_RE.exec(s);
    if (match) {
      s = s.slice(match[0].length).trimStart();
    }
    if (s === prev) break;
  }
  return s.trim();
}

function flagTakesArg(wrapperBase: string, flag: string): boolean {
  const argFlags = WRAPPER_ARG_FLAGS[wrapperBase];
  if (!argFlags) return false;
  if (argFlags.has(flag)) return true;
  if (/^-[a-zA-Z]+$/.test(flag) && flag.length > 2) {
    return argFlags.has(`-${flag[flag.length - 1]}`);
  }
  return false;
}

export function stripCommandWrappers(tokens: string[]): number {
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    const base = tok.split("/").pop() ?? tok;
    if (tok === "!" || tok === "(" || tok === "{" || ENV_TOKEN_RE.test(tok)) {
      i += 1;
      continue;
    }
    if (STANDALONE_REDIR_RE.test(tok)) {
      i += 2;
      continue;
    }
    if (ATTACHED_REDIR_RE.test(tok)) {
      i += 1;
      continue;
    }
    if (WRAPPER_PREFIXES.has(base)) {
      i += 1;
      while (i < tokens.length) {
        const flag = tokens[i];
        if (flag === "--") {
          i += 1;
          break;
        }
        if (base === "env" && ENV_TOKEN_RE.test(flag)) {
          i += 1;
          continue;
        }
        if (!flag.startsWith("-")) break;
        i += 1;
        if (flagTakesArg(base, flag) && i < tokens.length) {
          i += 1;
        }
      }
      continue;
    }
    break;
  }
  return i;
}

function extractInlineShellCommand(segment: string): string | null {
  const tokens = tokenizeSimple(segment);
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    const base = tok.split("/").pop() ?? tok;
    if (tok === "!" || tok === "(" || tok === "{" || ENV_TOKEN_RE.test(tok)) {
      i += 1;
      continue;
    }
    if (STANDALONE_REDIR_RE.test(tok)) {
      i += 2;
      continue;
    }
    if (ATTACHED_REDIR_RE.test(tok)) {
      i += 1;
      continue;
    }
    if (WRAPPER_PREFIXES.has(base)) {
      i += 1;
      while (i < tokens.length) {
        const flag = tokens[i];
        if (flag === "--") {
          i += 1;
          break;
        }
        if (base === "env") {
          if (flag === "-S" || flag === "--split-string") {
            return i + 1 < tokens.length ? tokens[i + 1] : null;
          }
          if (flag.startsWith("--split-string=")) {
            return flag.slice("--split-string=".length) || null;
          }
          if (flag.startsWith("-S") && flag.length > 2) {
            return flag.slice(2);
          }
          if (ENV_TOKEN_RE.test(flag)) {
            i += 1;
            continue;
          }
        }
        if (!flag.startsWith("-")) break;
        i += 1;
        if (flagTakesArg(base, flag) && i < tokens.length) {
          i += 1;
        }
      }
      continue;
    }
    break;
  }
  if (i >= tokens.length) return null;
  const headBase = tokens[i].split("/").pop() ?? tokens[i];
  if (!SHELL_INTERPRETERS.has(headBase)) return null;
  for (let j = i + 1; j < tokens.length; j += 1) {
    const tok = tokens[j];
    if (tok === "--") break;
    if (tok === "-o" || tok === "+o") {
      j += 1;
      continue;
    }
    if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(tok)) {
      let k = j + 1;
      if (tokens[k] === "--") k += 1;
      return k < tokens.length ? tokens[k] : null;
    }
    if (!tok.startsWith("-") && !tok.startsWith("+")) break;
  }
  return null;
}

function extractInto(src: string, out: string[], depth = 0): void {
  if (depth > 8) return;
  const normalized = stripOuterWrappers(normalizeShellSource(src).trim());
  const matches = buildDelimiterMatches(normalized);

  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let segStart = 0;

  const nested: string[] = [];

  const pushSegment = (end: number): void => {
    const cleaned = cleanCommand(normalized.slice(segStart, end));
    if (cleaned.length > 0) {
      out.push(cleaned);
      const inline = extractInlineShellCommand(cleaned);
      if (inline && inline.trim().length > 0) {
        nested.push(inline);
      }
    }
  };

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle) continue;

    if (ch === "$" && normalized[i + 1] === "(") {
      const end = matches.get(i);
      if (end !== undefined) {
        const inner = normalized.slice(i + 2, end);
        if (inner.trim().length > 0) {
          nested.push(inner);
        }
        i = end;
        continue;
      }
    }

    if (ch === "`") {
      const end = matches.get(i);
      if (end !== undefined) {
        const inner = normalized.slice(i + 1, end).replace(/\\`/g, "`");
        if (inner.trim().length > 0) {
          nested.push(inner);
        }
        i = end;
        continue;
      }
    }

    if (inDouble) continue;

    if (ch === "(" && normalized[i - 1] !== "$") {
      const end = matches.get(i);
      if (end !== undefined) {
        const inner = normalized.slice(i + 1, end);
        if (inner.trim().length > 0) {
          nested.push(inner);
        }
        i = end;
        continue;
      }
    }

    if (
      ch === "{" &&
      normalized[i - 1] !== "$" &&
      (i === segStart || /\s/.test(normalized[i - 1] ?? "")) &&
      /\s/.test(normalized[i + 1] ?? "")
    ) {
      const end = matches.get(i);
      if (end !== undefined) {
        const inner = normalized.slice(i + 1, end);
        if (inner.trim().length > 0) {
          nested.push(inner);
        }
        i = end;
        continue;
      }
    }

    if (ch === ";" || ch === "\n") {
      pushSegment(i);
      segStart = i + 1;
      continue;
    }

    if (ch === "|") {
      pushSegment(i);
      if (normalized[i + 1] === "|") {
        i += 1;
      }
      segStart = i + 1;
      continue;
    }

    if (ch === "&") {
      const prev = normalized[i - 1];
      const next = normalized[i + 1];
      // Preserve fd redirections such as 2>&1, <&0, and &>/dev/null.
      if (prev === ">" || prev === "<" || next === ">") {
        continue;
      }
      pushSegment(i);
      if (next === "&") {
        i += 1;
      }
      segStart = i + 1;
    }
  }

  pushSegment(normalized.length);

  for (const inner of nested) {
    extractInto(inner, out, depth + 1);
  }
}

export function extractCommands(command: string): string[] {
  if (command.trim().length === 0) return [];
  const out: string[] = [];
  extractInto(command, out);
  if (out.length === 0) {
    const cleaned = cleanCommand(command);
    if (cleaned.length > 0) out.push(cleaned);
  }
  return out;
}

export function tokenizeSimple(command: string): string[] {
  const src = normalizeShellSource(command);
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

export function extractCommandLine(args: Record<string, unknown>): string {
  if (typeof args.CommandLine === "string") return args.CommandLine;
  if (typeof args.command === "string") return args.command;
  return "";
}

const FILE_EDIT_TOOLS = new Set([
  "write_file",
  "edit_file",
  "write_to_file",
  "replace_file_content",
]);

function isSafeOverrideValue(value: string): boolean {
  return (
    value.length > 0 &&
    !value.includes("\n") &&
    !value.includes("\r") &&
    !value.includes("(") &&
    !value.includes(")")
  );
}

export function buildPermissionOverrides(
  tool: string,
  args: Record<string, unknown>,
): string[] {
  if (tool === "run_command") {
    const raw = extractCommandLine(args).trim();
    if (!raw || raw.includes("(") || raw.includes(")")) return [];
    const extracted = extractCommands(raw);
    const list = extracted.length > 0 ? extracted : [raw];
    const overrides: string[] = [];
    for (const cmd of list) {
      const tokens = cmd.split(/\s+/).filter(Boolean);
      if (tokens[0] === "gh") {
        const prefix: string[] = [];
        for (const token of tokens.slice(0, 3)) {
          if (token.startsWith("-")) break;
          prefix.push(token);
        }
        const value = prefix.join(" ");
        if (value.length <= 80 && isSafeOverrideValue(value)) {
          overrides.push(`command(${value})`);
        }
      } else if (cmd.length <= 80 && isSafeOverrideValue(cmd)) {
        // Never truncate longer commands into broader prefix grants.
        overrides.push(`command(${cmd})`);
      }
    }
    return overrides;
  }

  if (FILE_EDIT_TOOLS.has(tool)) {
    const target =
      typeof args.Path === "string" && args.Path.length > 0
        ? args.Path
        : typeof args.TargetFile === "string" && args.TargetFile.length > 0
          ? args.TargetFile
          : typeof args.target_file === "string" && args.target_file.length > 0
            ? args.target_file
            : "";
    return isSafeOverrideValue(target) ? [`file(${target})`] : [];
  }

  return [];
}
