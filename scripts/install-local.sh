#!/bin/sh
set -eu

DRY_RUN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: install-local.sh [--dry-run]

Install built gemini-auto plugin files into:
  ${AGY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/gemini-auto

Options:
  --dry-run   Verify build outputs and print planned operations without writing files.
  -h, --help  Show this help message.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

PLUGINS_DIR="${AGY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}"
TARGET_DIR="$PLUGINS_DIR/gemini-auto"
CONFIG_DIR="${AGY_CONFIG_DIR:-$HOME/.gemini/config}"
USER_HOOKS_FILE="$CONFIG_DIR/hooks.json"

for required_file in \
  "plugin.json" \
  "hooks.json" \
  "scripts/run-js.sh" \
  "dist/hooks/pre-tool-use.js" \
  "dist/cli.js" \
  "dist/package.json"
do
  if [ ! -f "$REPO_ROOT/$required_file" ]; then
    echo "Missing required file: $REPO_ROOT/$required_file" >&2
    echo "Run 'bun run build' before installing." >&2
    exit 1
  fi
done

copy_file() {
  src="$1"
  dst="$2"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] cp "%s" "%s"\n' "$src" "$dst"
  else
    cp "$src" "$dst"
  fi
}

copy_dir() {
  src="$1"
  dst="$2"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] rm -rf "%s" && cp -R "%s" "%s"\n' "$dst" "$src" "$dst"
  else
    rm -rf "$dst"
    cp -R "$src" "$dst"
  fi
}

if [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] mkdir -p "%s/scripts"\n' "$TARGET_DIR"
else
  mkdir -p "$TARGET_DIR/scripts"
fi

for f in "plugin.json" "hooks.json"; do
  copy_file "$REPO_ROOT/$f" "$TARGET_DIR/$f"
done

for f in "README.md" "LICENSE"; do
  if [ -f "$REPO_ROOT/$f" ]; then
    copy_file "$REPO_ROOT/$f" "$TARGET_DIR/$f"
  fi
done

copy_file "$REPO_ROOT/scripts/run-js.sh" "$TARGET_DIR/scripts/run-js.sh"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] chmod +x "%s/scripts/run-js.sh"\n' "$TARGET_DIR"
else
  chmod +x "$TARGET_DIR/scripts/run-js.sh"
fi

for d in "assets" "dist" "skills"; do
  if [ -d "$REPO_ROOT/$d" ]; then
    copy_dir "$REPO_ROOT/$d" "$TARGET_DIR/$d"
  fi
done

if [ -f "$USER_HOOKS_FILE" ]; then
  if grep -q '"any-auto"' "$USER_HOOKS_FILE" 2>/dev/null; then
    printf 'Warning: "any-auto" hook entry detected in %s.\n' "$USER_HOOKS_FILE" >&2
    printf 'Disable or remove the "any-auto" hook in %s to avoid double PreToolUse gating.\n' "$USER_HOOKS_FILE" >&2
  fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] No files were modified. Target directory: %s\n' "$TARGET_DIR"
else
  printf 'Installed gemini-auto plugin to %s\n' "$TARGET_DIR"
fi
