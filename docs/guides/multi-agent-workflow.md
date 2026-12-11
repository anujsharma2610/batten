# Multi-Agent & CI Workflow Guide

This guide shows how to run **Claude Code**, **OpenAI Codex**, **Gemini CLI**, **Cursor**, **GitHub Copilot**, **Windsurf**, and **Kiro** together on one repository — with role-scoped write authority, shared-checkout safety presets, and CI enforcement.

## 1. Where Batten Fits in Your Stack

Keep each layer focused on one job:

| Layer | Tool | Purpose |
| :--- | :--- | :--- |
| **Root map (<100 lines)** | `AGENTS.src.md` → `AGENTS.md` | Commands, folder map, and pointers (compiled by `batten compile`). |
| **Temporary feature plans** | OpenSpec / PR plan | Multi-file feature proposals and acceptance scenarios; archive once merged. |
| **Permanent repo laws** | `batten/invariants/` → native scoped rules | Architectural & safety contracts scoped by file globs, compiled to `.cursor/rules/`, `.claude/rules/`, `.github/instructions/`, and `.kiro/steering/`, and proven by bound tests. |
| **Repeatable workflows** | `skills/<name>/SKILL.md` | Step-by-step playbooks locked by SHA-256 in `.batten/skill-policy.json`. |
| **Hard guardrails & roles** | `hooks.yaml` + `.batten/config.json` | Deterministic `pre_shell`, `pre_write`, `post_edit`, and `pre_stop` hooks across 8 targets, `shell_guard` presets, and role write authority (`roles` + `builtin:role-guard`). |
| **Session handoff** | `.agent/CONTINUITY.md` | Short (<60-line) rolling ledger of current milestone, next steps, and blockers. |

## 2. Everyday Session Loop

### Orient before editing

```bash
# Compact session-start or post-compaction snapshot (invariants + .agent/CONTINUITY.md)
batten context --prime

# Load only the invariants governing the specific files you plan to touch
batten context src/api/orders.ts src/db/migrations/
```

If your agent supports MCP, connect `batten mcp` so it can call `batten_context`, `batten_check`, `batten_audit`, and `batten_doctor` natively (see [Agent & MCP Integration](agent-integration.md)).

### Isolate parallel agents with Git worktrees & `shell_guard` presets

Give each coding agent its own Git worktree whenever possible (`git worktree add ../wt-payments -b feat/payments`). When multiple agents share a checkout, simulator, or local database, enable Batten's built-in `shell_guard` presets in `.batten/config.json`:

```json
{
  "shell_guard": {
    "presets": ["shared-checkout", "ios-simulator", "local-db"]
  }
}
```

> Note: `batten lease` is deprecated in v1.5.0 (scheduled for removal in v2.0.0) in favor of Git worktrees and `shell_guard` presets.

### Enforce Role-Based Write Authority (`roles` + `builtin:role-guard`)

When specialized agents (such as a QA agent, docs agent, or UI agent) collaborate on the same repository, declare role boundaries once in `.batten/config.json`:

```json
{
  "roles": {
    "qa": {
      "authors": ["qa-bot@example.com"],
      "allow_write": ["docs/agents/**"],
      "deny_write": ["src/server/**"]
    }
  }
}
```

- **Local enforcement (`pre_write`):** Add `builtin:role-guard` to `hooks.yaml` (for `claude`, `codex`, `gemini`; `cursor` is rejected because it lacks a blocking `pre_write` hook) and launch the agent with `BATTEN_ROLE=qa` (or pass `--role qa` in `hooks.yaml`).
- **CI enforcement (`--diff`):** `batten check --diff` pins `roles` to the merge base and verifies every commit's author metadata against their allowed/denied paths using `--diff-merges=remerge` (allowing clean merges while blocking evil merges, conflict resolutions, and `git mv` renames out of protected paths). Note that Git commit author metadata is unverified unless commits are signed and enforced via branch protection, so pair diff-time `roles` with local `builtin:role-guard` for defense-in-depth.

### Verify before finishing

```bash
batten check --verify-invariants
batten audit
batten doctor
```

## 3. Rolling Out CI (Advisory → Enforcing)

### Stage 1: Advisory mode (first 3–5 PRs)

Run Batten in CI with `continue-on-error: true` while you add your initial invariants and lock existing skills (`fetch-depth: 0` ensures merge-base history is available for `--diff`):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- name: Batten checks (advisory)
  uses: anujsharma2610/batten@v1.5.0
  continue-on-error: true
  with:
    verify_invariants: "true"
```

### Stage 2: Enforcing mode

Remove `continue-on-error: true` once green. Every PR or push is now checked for:
- Valid, non-rotted `applies_to` & `verify_deps` globs and `@batten` anchors
- Compiled native path-scoped rules staying in sync with `batten/invariants/`
- Bound `verify:` tests executing cleanly (skipped or `@unittest.expectedFailure` tests fail closed)
- Base-pinned `roles` write-authority across every commit
- `verifier-modified` warnings (or blocking errors via `fail_on_verifier_modified: true`, acknowledgeable only by humans via `--ack-verifier-modified`)
- Closed skill inventory matching `.batten/skill-policy.json`
- Static security and prompt-injection scan across skills, hooks, and instruction/rule docs
- Test-weakening anti-patterns (TS/Jest/Vitest/Python skips, suppressions, strictness/coverage drops, and net assertion drops)

## 4. High-Risk PRs: Process-Isolated Signed Evidence

For sensitive paths (`auth`, `payments`, `migrations`, `infra/`, `.github/workflows/`, hooks, `batten/invariants/`, `.batten/config.json`, skill policy, or custom `risk_tier_overrides`), separate untrusted check execution from secret-holding signing:

```bash
# Step 1: Unprivileged job (NO signing secret in env)
batten evidence collect --base origin/main \
  --intent "PR-142" \
  --producer coding-agent \
  --verifier ci-runner \
  --cmd "checks=batten check --verify-invariants" \
  --cmd "audit=batten audit" \
  --out .batten/evidence/pr.json

# Step 2: Trusted signing step (ONLY this step has BATTEN_EVIDENCE_KEY)
batten evidence sign .batten/evidence/pr.json \
  --base origin/main \
  --signing-key-env BATTEN_EVIDENCE_KEY

# Step 3: Merge gate verification
batten evidence verify .batten/evidence/pr.json \
  --base origin/main \
  --require-signature --signing-key-env BATTEN_EVIDENCE_KEY \
  --require-check "checks=batten check --verify-invariants" \
  --require-check "audit=batten audit"
```

Render a clean Markdown summary for a PR comment:

```bash
batten evidence render .batten/evidence/pr.json
```

## 5. Pruning Obsolete Rules After Model Upgrades

Every rule in `AGENTS.src.md` can carry an HTML comment with `review_on: model_upgrade`. After a major model upgrade, run:

```bash
batten doctor --shed
# or standalone:
batten shed
```

Batten lists candidate workarounds to test-remove and flags any dead file paths still referenced in `AGENTS.src.md`.
