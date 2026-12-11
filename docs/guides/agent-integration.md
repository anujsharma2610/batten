# Agent & MCP Integration Guide

Batten is designed to be operated cleanly by autonomous coding agents — via **MCP (`batten mcp`)**, **machine-readable `--json` CLI output**, and the root **`llms.txt`** index.

## 1. Connecting the Zero-Dependency MCP Server (`batten mcp`)

`batten mcp` speaks newline-delimited JSON-RPC 2.0 over `stdio` using Python 3.9+ stdlib only (no Node, no HTTP daemon, no API keys).

### Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `batten_context` | Return active glob-scoped invariants for `paths[]`, `diff`, or `prime: true` snapshot |
| `batten_intent_list` | List all invariants under `batten/invariants/` and their lifecycle statuses |
| `batten_check` | Run full deterministic `run_check_suite` (`verify_invariants`, `diff`) with unified `findings[]` & `verifier_results[]` |
| `batten_audit` | Run static security & capability audit across skills, hooks, and instruction/rule docs |
| `batten_doctor` | Inspect Python/Git, `.batten/config.json`, `risk_tier_overrides`, hooks, scoped rules, invariants, and skills |
| `batten_status` | Return repository governance artifact inventory |
| `batten_lease` | *(Deprecated in v1.5.0, removed in v2.0.0)* `list`, `acquire`, or `release` atomic worktree resource leases |

### Client Setup Snippets

**Claude Code (`.mcp.json` or `~/.claude.json`):**
```json
{
  "mcpServers": {
    "batten": {
      "command": "batten",
      "args": ["mcp"]
    }
  }
}
```

**Cursor (`.cursor/mcp.json`):**
```json
{
  "mcpServers": {
    "batten": {
      "command": "batten",
      "args": ["mcp"]
    }
  }
}
```

**Vendored standalone bundle (zero-install repo):**
```json
{
  "mcpServers": {
    "batten": {
      "command": "python3",
      "args": ["./bin/batten", "mcp"]
    }
  }
}
```

## 2. Recommended Autonomous Agent Loop

1. **Orient at session start or after context compaction:**
   ```bash
   batten context --prime --json
   ```
2. **Load governing invariants before editing target files or directories:**
   ```bash
   batten context src/auth/ src/payments/stripe.ts --json
   ```
3. **Verify after edits (unified findings with `remediation` + per-verifier execution records):**
   ```bash
   batten check --verify-invariants --json
   ```
4. **Run security & workspace health checks before opening a PR:**
   ```bash
   batten audit --json
   batten doctor --json
   ```

## 3. Structured JSON Output Schemas

### `batten check --verify-invariants --json`
Emits one valid JSON object to `stdout` on both pass (exit `0`) and fail (exit `1`):

```json
{
  "ok": true,
  "error_count": 0,
  "warning_count": 1,
  "note_count": 0,
  "errors": [],
  "warnings": [
    "tests/test_auth.py: verifier-modified (verify_target) for invariant 'auth.rotate-token' — requires independent review"
  ],
  "notes": [],
  "findings": [
    {
      "code": "invariant.verifier_modified",
      "severity": "warning",
      "category": "check",
      "message": "tests/test_auth.py: verifier-modified (verify_target) for invariant 'auth.rotate-token' — requires independent review",
      "path": "tests/test_auth.py",
      "invariant_id": "auth.rotate-token",
      "remediation": "Have an independent reviewer inspect the verifier change; in CI, pass --ack-verifier-modified (or BATTEN_ACK_VERIFIER_MODIFIED=true) after human approval."
    }
  ],
  "invariants_checked": 4,
  "verifiers_run": 1,
  "verifier_results": [
    {
      "invariant_id": "auth.rotate-token",
      "target": "tests/test_auth.py::test_rotate",
      "status": "pass",
      "duration_ms": 142,
      "exit_code": 0
    }
  ],
  "verifier_modifications": [
    {
      "invariant_id": "auth.rotate-token",
      "path": "tests/test_auth.py",
      "kind": "verify_target"
    }
  ],
  "verifiers_skipped_reason": null
}
```

### Finding Codes (`findings[].code`)
- `invariant.verifier_failed` — bound `verify:` test or command failed/timed out
- `invariant.verifier_modified` — invariant contract, `verify:` file, `verify_deps:` file, `.batten/config.json`, or CI workflow/hook file changed in diff
- `invariant.contract` — rotted `applies_to`/`verify_deps` glob, broken `@batten` anchor, or `superseded_by` cycle
- `role.write_authority` — commit touched paths outside the author's configured role scope
- `rules.drift` — compiled scoped rule missing, drifted, or stale
- `verify.tests_not_weakened` — test skip/suppression added, strictness/coverage threshold lowered, or net assertion drop
- `skills.policy` — closed-inventory violation, SHA-256 mismatch, or invalid `SKILL.md`
- `context.drift` — `AGENTS.src.md` / `AGENTS.md` out of sync or over budget
- `config.invalid` — invalid `.batten/config.json`
- `git.diff` — invalid `--diff` ref or failed Git diff

### `batten audit --json`
Uses the same unified finding fields (`path`, `code`, `remediation`, `severity`, `message`) while preserving legacy `file` and `rule_id` keys for backwards compatibility:

```json
{
  "ok": true,
  "error_count": 0,
  "warning_count": 0,
  "findings": [],
  "errors": [],
  "warnings": []
}
```
