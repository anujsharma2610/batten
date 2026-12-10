---
id: hooks.fail-closed-dispatch
status: active
applies_to: ["src/batten/hooks.py", "hooks.yaml"]
verify:
  - tests/test_batten.py::test_hooks_compile_five_targets_validation_and_python_dispatcher
---

# Fail-Closed Stdlib Hook Dispatch

## Contract
`dispatch_hook` MUST run without Bash or `jq`, fail closed on malformed JSON payloads, block dangerous shell commands in `pre_shell`, and emit native exit-code/JSON contracts for Claude, Codex, Cursor, and Gemini.

## Why
Shell-based dispatchers that depend on `jq` silently allow commands when `jq` is absent or payloads are malformed.
