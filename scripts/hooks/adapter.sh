#!/usr/bin/env bash
# Universal thin hook adapter: translates uniform exit-0/exit-2 check scripts
# to Claude Code, Gemini CLI, Cursor, and Lefthook (Git) wire protocols.
# Usage: adapter.sh <claude|gemini|cursor|git> <pre_shell|post_edit|pre_stop|git_pre_commit> <check_script> [files...]
set -uo pipefail

HARNESS="${1:-}"
PHASE="${2:-}"
CHECK="${3:-}"
shift 3 || true

if [ "$HARNESS" = "git" ]; then
  exec "$CHECK" "$@"
fi

PAYLOAD="$(cat)"
if command -v jq >/dev/null 2>&1; then
  export HOOK_TARGET_CMD="$(printf '%s' "$PAYLOAD" | jq -r '.tool_input.command // .command // ""' 2>/dev/null || true)"
  export HOOK_TARGET_FILE="$(printf '%s' "$PAYLOAD" | jq -r '.tool_input.file_path // .tool_input.path // .file_path // ""' 2>/dev/null || true)"
else
  export HOOK_TARGET_CMD=""
  export HOOK_TARGET_FILE=""
fi

ERR_OUT="$("$CHECK" 2>&1 >/dev/null)"
CODE=$?

if [ "$CODE" -eq 0 ]; then
  if [ "$HARNESS" = "gemini" ]; then
    printf '{"decision":"allow"}\n'
  fi
  exit 0
fi

json_escape() {
  python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))'
}

REASON="$(printf '%s' "$ERR_OUT" | json_escape)"

case "$HARNESS:$PHASE" in
  claude:pre_shell)
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":%s}}\n' "$REASON"
    exit 0 ;;
  claude:*)
    printf '%s\n' "$ERR_OUT" >&2
    exit 2 ;;
  gemini:*)
    printf '{"decision":"deny","reason":%s}\n' "$REASON"
    exit 0 ;;
  cursor:pre_shell)
    printf '{"permission":"deny","user_message":%s,"agent_message":%s}\n' "$REASON" "$REASON"
    exit 0 ;;
  cursor:pre_stop)
    printf '{"followup_message":%s}\n' "$REASON"
    exit 0 ;;
  cursor:post_edit)
    exit 0 ;;
  *)
    printf '%s\n' "$ERR_OUT" >&2
    exit "$CODE" ;;
esac
