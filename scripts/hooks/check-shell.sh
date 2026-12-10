#!/usr/bin/env bash
# Deterministic pre_shell guardrail: blocks destructive git/filesystem commands.
set -euo pipefail

CMD="${HOOK_TARGET_CMD:-}"
if [ -z "$CMD" ]; then
  exit 0
fi

if printf '%s' "$CMD" | grep -Eq '(^|[[:space:];&|])(rm[[:space:]]+-rf[[:space:]]+/|git[[:space:]]+reset[[:space:]]+--hard|git[[:space:]]+push[[:space:]]+(--force|-f))'; then
  printf 'Blocked destructive shell command (%s). Use a safe scoped command or request explicit human approval.\n' "$CMD" >&2
  exit 2
fi

exit 0
