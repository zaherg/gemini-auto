import { describe, expect, test } from "bun:test";
import {
  buildPermissionOverrides,
  cleanCommand,
  extractCommands,
} from "../src/shell-parser.js";

describe("extractCommands", () => {
  test("splits pipes, lists, semicolons, and newlines", () => {
    expect(extractCommands("ls -la | grep foo && pwd || echo fail; id\nwhoami")).toEqual([
      "ls -la",
      "grep foo",
      "pwd",
      "echo fail",
      "id",
      "whoami",
    ]);
  });

  test("preserves separators inside single and double quotes", () => {
    expect(extractCommands(`echo "a && b; c" 'd | e'`)).toEqual([
      `echo "a && b; c" 'd | e'`,
    ]);
  });

  test("preserves fd redirections without splitting on ampersand", () => {
    expect(extractCommands("bun test 2>&1")).toEqual(["bun test 2>&1"]);
    expect(extractCommands("cmd &>/dev/null && echo ok")).toEqual([
      "cmd &>/dev/null",
      "echo ok",
    ]);
  });

  test("extracts nested command substitutions and backticks", () => {
    expect(extractCommands("echo $(rm -rf /)")).toEqual([
      "echo $(rm -rf /)",
      "rm -rf /",
    ]);
    expect(extractCommands('echo "$(echo $(id))"')).toEqual([
      'echo "$(echo $(id))"',
      "echo $(id)",
      "id",
    ]);
    expect(extractCommands("echo `uname -a`")).toEqual([
      "echo `uname -a`",
      "uname -a",
    ]);
    // Single quotes prevent substitution.
    expect(extractCommands("echo '$(rm -rf /)'")).toEqual([
      "echo '$(rm -rf /)'",
    ]);
  });

  test("strips outer grouping wrappers and leading env assignments", () => {
    expect(cleanCommand('FOO=1 BAR="two words" (rm -rf .git)')).toBe(
      "rm -rf .git",
    );
    expect(cleanCommand('({ FOO=1 BAR="two" ls -la; })')).toBe("ls -la;");
    expect(extractCommands("A=1 B=2 rm -rf /")).toEqual(["rm -rf /"]);
    expect(extractCommands("echo a \\\n&& echo b")).toEqual([
      "echo a",
      "echo b",
    ]);
  });

  test("extracts nested double-quoted command substitutions", () => {
    expect(extractCommands('echo "$(echo "$(id)")"')).toEqual([
      'echo "$(echo "$(id)")"',
      'echo "$(id)"',
      "id",
    ]);
  });

  test("extracts commands from nested subshells inside command substitutions", () => {
    expect(extractCommands("echo $(echo $( (rm -rf /) ))")).toContain(
      "rm -rf /",
    );
  });

  test("extracts grouped subshells, brace groups, and inline shell commands", () => {
    expect(extractCommands("(rm -rf / && echo ok)")).toEqual([
      "rm -rf /",
      "echo ok",
    ]);
    expect(extractCommands("{ rm -rf /; }")).toEqual(["rm -rf /"]);
    expect(extractCommands("echo hi && (rm -rf / && echo done)")).toContain(
      "rm -rf /",
    );
    expect(extractCommands("bash -c 'rm -rf /'")).toContain("rm -rf /");
  });

  test("handles comments with quotes or trailing backslashes without desyncing", () => {
    expect(extractCommands("echo ok # '\nrm -rf /")).toEqual([
      "echo ok",
      "rm -rf /",
    ]);
    expect(extractCommands("echo ok # \\\nrm -rf /")).toEqual([
      "echo ok",
      "rm -rf /",
    ]);
    expect(extractCommands('echo $# "a # not comment"')).toEqual([
      'echo $# "a # not comment"',
    ]);
  });

  test("unwraps combined shell flags, -o/+o, --, and env -S inline commands", () => {
    expect(extractCommands("bash -ce 'rm -rf /'")).toContain("rm -rf /");
    expect(extractCommands("bash -o errexit -c 'rm -rf /'")).toContain("rm -rf /");
    expect(extractCommands("bash +e -c 'rm -rf /'")).toContain("rm -rf /");
    expect(extractCommands("bash -c -- 'rm -rf /'")).toContain("rm -rf /");
    expect(extractCommands('env -S "rm -rf /"')).toContain("rm -rf /");
  });

  test("stays linear on large unclosed delimiters and deep nested wrappers", () => {
    const start1 = performance.now();
    expect(extractCommands(`${"(".repeat(20000)}; mkfs`)).toContain("mkfs");
    expect(performance.now() - start1).toBeLessThan(200);

    const start2 = performance.now();
    expect(extractCommands(`${"(".repeat(10000)}mkfs${")".repeat(10000)}`)).toEqual([
      "mkfs",
    ]);
    expect(performance.now() - start2).toBeLessThan(200);
  });
});

describe("buildPermissionOverrides", () => {
  test("creates command overrides and shortens gh subcommands", () => {
    expect(
      buildPermissionOverrides("run_command", {
        CommandLine: "git status && bun test",
      }),
    ).toEqual(["command(git status)", "command(bun test)"]);

    expect(
      buildPermissionOverrides("run_command", {
        CommandLine: "gh pr view 42 --json title",
      }),
    ).toEqual(["command(gh pr view)"]);
  });

  test("skips overlong, newline, or paren overrides and creates safe file overrides", () => {
    const longCmd = `echo ${"a".repeat(120)}`;
    expect(
      buildPermissionOverrides("run_command", { CommandLine: longCmd }),
    ).toEqual([]);
    expect(
      buildPermissionOverrides("run_command", { CommandLine: "echo (hi)" }),
    ).toEqual([]);
    expect(
      buildPermissionOverrides("run_command", { CommandLine: "echo a\necho b" }),
    ).toEqual(["command(echo a)", "command(echo b)"]);

    expect(
      buildPermissionOverrides("write_file", { Path: "/tmp/example.txt" }),
    ).toEqual(["file(/tmp/example.txt)"]);
    expect(
      buildPermissionOverrides("write_file", { Path: "/tmp/bad(path).txt" }),
    ).toEqual([]);
    expect(
      buildPermissionOverrides("replace_file_content", {
        TargetFile: "/tmp/other.txt",
      }),
    ).toEqual(["file(/tmp/other.txt)"]);
    expect(buildPermissionOverrides("custom_tool", {})).toEqual([]);
  });
});
