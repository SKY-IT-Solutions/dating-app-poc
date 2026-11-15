#!/usr/bin/env bash
#
# scripts/security/env-guard.sh
# -----------------------------
# Two responsibilities:
#   1. Secret guard  - never commit real .env* files. Only .env.example is allowed.
#   2. Example sync  - keep .env.example in sync with keys in your local .env files.
#
# Modes:
#   fix    (default, pre-commit) - blocks staged secrets, rewrites .env.example, git-adds it.
#   check  (CI, read-only)       - fails if any secret .env* is tracked in git.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

MODE="${1:-fix}"
EXAMPLE_FILE=".env.example"

SECRET_ENV_RE='(^|/)\.env(\.[A-Za-z0-9_.-]+)?$'
EXAMPLE_RE='(^|/)\.env\.example$'

extract_keys() {
  awk '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
      line = $0
      sub(/^[[:space:]]*export[[:space:]]+/, "", line)
      if (line ~ /^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=/) {
        key = line
        sub(/[[:space:]]*=.*$/, "", key)
        if (!(key in seen)) {
          seen[key] = 1
          print key "="
        }
      }
    }
  ' "$1"
}

if [ "$MODE" = "check" ]; then
  tracked_secrets="$(git ls-files | { grep -E "$SECRET_ENV_RE" || true; } | { grep -vE "$EXAMPLE_RE" || true; })"
  if [ -n "$tracked_secrets" ]; then
    echo ""
    echo "=========================================================="
    echo "  BLOCKED - secret env file(s) are committed to git"
    echo "=========================================================="
    echo "$tracked_secrets" | sed 's/^/   /'
    echo ""
    echo "These files contain secrets and must never be tracked."
    echo "Remove them from git and rotate any exposed secrets."
    echo "Document the keys in $EXAMPLE_FILE instead."
    exit 1
  fi

  echo "env-guard: no secret env files tracked ✓"
  exit 0
fi

staged="$(git diff --cached --name-only --diff-filter=ACMR || true)"
staged_secrets="$(printf '%s\n' "$staged" | { grep -E "$SECRET_ENV_RE" || true; } | { grep -vE "$EXAMPLE_RE" || true; })"
if [ -n "$staged_secrets" ]; then
  echo ""
  echo "=========================================================="
  echo "  BLOCKED - you are committing secret env file(s)"
  echo "=========================================================="
  printf '%s\n' "$staged_secrets" | sed 's/^/   /'
  echo ""
  echo "Real env files hold secrets and are git-ignored on purpose."
  echo "Un-stage them, then re-commit."
  exit 1
fi

sources=()
for f in .env .env.local; do
  [ -f "$f" ] && sources+=("$f")
done

[ ${#sources[@]} -eq 0 ] && exit 0

keys="$(for s in "${sources[@]}"; do extract_keys "$s"; done | awk '!seen[$0]++')"
[ -z "$keys" ] && exit 0

tmp="$(mktemp)"
{
  echo "# .env.example - required environment variables (values intentionally blank)."
  echo "# AUTO-GENERATED on commit by scripts/security/env-guard.sh from your local .env."
  echo "# Do not edit by hand: add the key to .env and it will appear here on next commit."
  echo "# Setup:  cp .env.example .env  then fill in real values (.env is git-ignored)."
  echo ""
  printf '%s\n' "$keys"
} > "$tmp"

if [ ! -f "$EXAMPLE_FILE" ] || ! cmp -s "$tmp" "$EXAMPLE_FILE"; then
  mv "$tmp" "$EXAMPLE_FILE"
  git add "$EXAMPLE_FILE"
  echo "env-guard: $EXAMPLE_FILE updated from local env and staged ✓"
else
  rm -f "$tmp"
fi

exit 0
