import { describe, expect, test } from "bun:test";
import {
  DEFAULT_WHITELIST_TOOLS,
  checkHardBlacklist,
  isWhitelistedTool,
} from "../src/rules.js";

describe("rules", () => {
  test("whitelists known read-only and workflow tools", () => {
    const set = new Set<string>(DEFAULT_WHITELIST_TOOLS);
    expect(isWhitelistedTool("read_file", set)).toBe(true);
    expect(isWhitelistedTool("update_steps", set)).toBe(true);
    expect(isWhitelistedTool("send_message", set)).toBe(true);
    expect(isWhitelistedTool("run_command", set)).toBe(false);
    expect(isWhitelistedTool("write_file", set)).toBe(false);
  });

  test("blocks destructive commands including chained and substituted invocations", () => {
    const blocked = [
      "rm -rf /",
      "rm -rf -- /",
      "rm -rf /tmp/ok /",
      "rm -r -f /",
      "rm --recursive --force /*",
      "rm -rf ~",
      "rm -rf ~/",
      "rm -rf $HOME",
      "rm -rf ${HOME}/*",
      "rm -rf /etc/ssh",
      "rm -rf /Users",
      "rm -rf /Users/alice",
      "rm -rf /Users/alice/",
      "rm -rf /home/alice",
      "sudo rm -rf /Users/alice",
      "sudo -u root rm -rf /",
      "(rm -rf / && echo ok)",
      "{ rm -rf /; }",
      "rm -rf /tmp/..",
      "rm -rf /tmp/../etc",
      "rm -rf /Users/alice/foo/..",
      "rm -rf ~/foo/..",
      "rm -rf /.*",
      "! rm -rf /",
      "time rm -rf /",
      "nohup rm -rf /",
      "</dev/null rm -rf /",
      "< /dev/null rm -rf /",
      "bash -c 'rm -rf /'",
      "rm -rf .git",
      "/bin/rm -rf .git",
      "rm -rf /repo/.git/",
      "echo ok && $(rm -rf /)",
      "echo $(echo $( (rm -rf /) ))",
      "echo `FOO=1 rm -rf .git`",
      "mkfs.ext4 /dev/sda1",
      "fdisk /dev/sda",
      "dd if=/dev/zero of=/dev/sda",
      ":(){ :|:& };:",
      "chmod -R 777 /",
      "chmod 777 /etc",
      "echo ok # '\nrm -rf /",
      "echo ok # \\\nrm -rf /",
      "bash -ce 'rm -rf /'",
      "bash -o errexit -c 'rm -rf /'",
      "bash +e -c 'rm -rf /'",
      "bash -c -- 'rm -rf /'",
      "env -u FOO rm -rf /",
      'env -S "rm -rf /"',
      "nice -n 10 rm -rf /",
      "doas -u root rm -rf /",
      "exec -a x rm -rf /",
      "sudo -nu root rm -rf /",
      "rm -rf /Users/alice/*",
      "rm -rf /home/alice/*",
      "rm -rf /private/etc",
      "rm -rf /private/var",
      "dd of=/dev/sda if=/dev/zero",
      "chmod -R 0777 /",
      "chmod --recursive 777 /",
    ];
    for (const cmd of blocked) {
      expect(checkHardBlacklist(cmd)).not.toBeNull();
    }

    const start = performance.now();
    expect(checkHardBlacklist(`${"\n".repeat(20000)}x; chmod 777 /`)).not.toBeNull();
    expect(performance.now() - start).toBeLessThan(200);
  });

  test("allows ordinary development commands and scoped temp cleanup", () => {
    const allowed = [
      "bun test",
      "git status",
      "rm -rf ./dist",
      "rm -rf /tmp/my-build-cache",
      "rm -rf /Users/alice/Code/project/.tmp",
      "rm -rf ~/Code/app/dist",
      "rm -f notes.txt",
      "chmod 644 README.md",
      "echo '$(rm -rf /)'",
    ];
    for (const cmd of allowed) {
      expect(checkHardBlacklist(cmd)).toBeNull();
    }
  });

  test("applies custom blacklist patterns", () => {
    expect(
      checkHardBlacklist("echo ok && custom-danger --now", [/custom-danger/]),
    ).not.toBeNull();
    expect(checkHardBlacklist("echo ok", [/custom-danger/])).toBeNull();
  });
});
