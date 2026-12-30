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
]);
const SUDO_ARG_FLAGS = new Set(["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"]);
const ENV_TOKEN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

function stripOuterWrapper(segment: string, open: string, close: string): string | null {
  if (!segment.startsWith(open) || !segment.endsWith(close)) {
    return null;
  }
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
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
    if (inSingle || inDouble) continue;
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0 && i < segment.length - 1) {
        return null;
      }
    }
  }
  if (depth !== 0) return null;
  return segment.slice(1, -1).trim();
}

export function cleanCommand(command: string): string {
  let s = command.replace(/\\\r\n/g, " ").replace(/\\\n/g, " ").trim();
  let changed = true;
  while (changed) {
    changed = false;
    const unwrappedParen = stripOuterWrapper(s, "(", ")");
    if (unwrappedParen !== null) {
      s = unwrappedParen;
      changed = true;
      continue;
    }
    const unwrappedBrace = stripOuterWrapper(s, "{", "}");
    if (unwrappedBrace !== null) {
      s = unwrappedBrace;
      changed = true;
      continue;
    }
    const match = ENV_ASSIGNMENT_RE.exec(s);
    if (match) {
      s = s.slice(match[0].length).trimStart();
      changed = true;
    }
  }
  return s.trim();
}

function findMatchingCommandSubEnd(src: string, startAfterOpen: number): number {
  const frames: Array<{ quote: "none" | "single" | "double"; parenDepth: number }> = [
    { quote: "none", parenDepth: 0 },
  ];
  let escaped = false;
  for (let i = startAfterOpen; i < src.length; i += 1) {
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
    if (ch === "'" && top.quote !== "double") {
      top.quote = top.quote === "single" ? "none" : "single";
      continue;
    }
    if (ch === '"' && top.quote !== "single") {
      top.quote = top.quote === "double" ? "none" : "double";
      continue;
    }
    if (top.quote === "single") continue;
    if (ch === "$" && src[i + 1] === "(") {
      frames.push({ quote: "none", parenDepth: 0 });
      i += 1;
      continue;
    }
    if (top.quote === "double") continue;
    if (ch === "(") {
      top.parenDepth += 1;
      continue;
    }
    if (ch === ")") {
      if (top.parenDepth > 0) {
        top.parenDepth -= 1;
      } else if (frames.length > 1) {
        frames.pop();
      } else {
        return i;
      }
    }
  }
  return -1;
}

function findMatchingGroupEnd(
  src: string,
  startAfterOpen: number,
  open: string,
  close: string,
): number {
  let depth = 1;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = startAfterOpen; i < src.length; i += 1) {
    const ch = src[i];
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
    if (inSingle || inDouble) continue;
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingBacktickEnd(src: string, startAfterOpen: number): number {
  let escaped = false;
  for (let i = startAfterOpen; i < src.length; i += 1) {
    const ch = src[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "`") {
      return i;
    }
  }
  return -1;
}

function extractInlineShellCommand(segment: string): string | null {
  const tokens = tokenizeSimple(segment);
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    const base = tok.split("/").pop() ?? tok;
    if (tok === "!" || ENV_TOKEN_RE.test(tok)) {
      i += 1;
      continue;
    }
    if (WRAPPER_PREFIXES.has(base)) {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        const flag = tokens[i];
        i += 1;
        if (flag === "--") break;
        if (base === "sudo" && SUDO_ARG_FLAGS.has(flag) && i < tokens.length) {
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
    if (/^-[a-zA-Z]*c$/.test(tok)) {
      return j + 1 < tokens.length ? tokens[j + 1] : null;
    }
    if (!tok.startsWith("-")) break;
  }
  return null;
}

function extractInto(src: string, out: string[], depth = 0): void {
  if (depth > 8) return;
  let normalized = src.replace(/\\\r\n/g, " ").replace(/\\\n/g, " ").trim();
  while (true) {
    const unwrappedParen = stripOuterWrapper(normalized, "(", ")");
    if (unwrappedParen !== null) {
      normalized = unwrappedParen;
      continue;
    }
    const unwrappedBrace = stripOuterWrapper(normalized, "{", "}");
    if (unwrappedBrace !== null) {
      normalized = unwrappedBrace;
      continue;
    }
    break;
  }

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
      const end = findMatchingCommandSubEnd(normalized, i + 2);
      if (end !== -1) {
        const inner = normalized.slice(i + 2, end);
        if (inner.trim().length > 0) {
          nested.push(inner);
        }
        i = end;
        continue;
      }
    }

    if (ch === "`") {
      const end = findMatchingBacktickEnd(normalized, i + 1);
      if (end !== -1) {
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
      const end = findMatchingGroupEnd(normalized, i + 1, "(", ")");
      if (end !== -1) {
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
      const end = findMatchingGroupEnd(normalized, i + 1, "{", "}");
      if (end !== -1) {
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
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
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
