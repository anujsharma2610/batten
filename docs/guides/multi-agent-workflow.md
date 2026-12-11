# Multi-Agent & CI Workflow Guide

This guide shows how to run **Claude Code**, **OpenAI Codex**, **Gemini CLI**, **Cursor**, **GitHub Copilot**, **Windsurf**, and **Kiro** together on one repository — and how to roll Batten out from advisory mode to CI enforcement.

## 1. Where Batten Fits in Your Stack

Keep each layer focused on one job:

| Layer | Tool | Purpose |
| :--- | :--- | :--- |
| **Root map (<100 lines)** | `AGENTS.src.md` → `AGENTS.md` | Commands, folder map, and pointers (compiled by `batten compile`). |
| **Temporary feature plans** | OpenSpec / PR plan | Multi-file feature proposals and acceptance scenarios; archive once merged. |
| **Permanent repo laws** | `batten/invariants/` → native scoped rules | Architectural & safety contracts scoped by file globs, compiled to `.cursor/rules/`, `.claude/rules/`, `.github/instructions/`, and `.kiro/steering/`, and proven by bound tests. |
| **Repeatable workflows** | `skills/<name>/SKILL.md` | Step-by-step playbooks locked by SHA-256 in `.batten/skill-policy.json`. |
| **Hard guardrails** | `hooks.yaml` → `batten compile` | Deterministic `pre_shell`, `pre_write`, `post_edit`, and `pre_stop` hooks across 8 targets. |
| **Session handoff** | `.agent/CONTINUITY.md` | Short (<60-line) rolling ledger of current milestone, next steps, and blockers. |

## 2. Everyday Session Loop

### Orient before editing

```bash
# Compact session-start or post-compaction snapshot (invariants + .agent/CONTINUITY.md)
batten context --prime

# Load only the invariants governing the specific files you plan to touch
batten context src/api/orders.ts src/db/migrations/
```

If your agent supports MCP, connect `batten mcp` so it can call `batten_context`, `batten_check`, `batten_audit`, `batten_doctor`, and `batten_lease` natively (see [Agent & MCP Integration](agent-integration.md)).

### Isolate parallel agents with Git worktrees + leases

Never run two coding agents in the same working tree. Give each task a worktree and guard shared local resources (simulators, ports, test databases) with atomic leases:

```bash
git worktree add ../wt-payments -b feat/payments
batten lease acquire ios-sim-17-pro --owner ui-agent --ttl 1800
# ... work and verify ...
batten lease release ios-sim-17-pro --owner ui-agent
```

### Verify before finishing

```bash
batten check --verify-invariants
batten audit
batten doctor
```

## 3. Rolling Out CI (Advisory → Enforcing)

### Stage 1: Advisory mode (first 3–5 PRs)

Run Batten in CI with `continue-on-error: true` while you add your initial invariants and lock existing skills (`fetch-depth: 0` ensures `origin/main` is available for `--diff`):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- name: Batten checks (advisory)
  uses: anujsharma2610/batten@v1.4.0
  continue-on-error: true
  with:
    diff_base: origin/main
    verify_invariants: "true"
```

### Stage 2: Enforcing mode

Remove `continue-on-error: true` once green. Every PR is now checked for:
- Valid, non-rotted `applies_to` & `verify_deps` globs and `@batten` anchors
- Compiled native path-scoped rules staying in sync with `batten/invariants/`
- Bound `verify:` tests executing cleanly (skipped or `@unittest.expectedFailure` tests fail closed)
- `verifier-modified` warnings (or blocking errors via `fail_on_verifier_modified: true`) whenever an invariant or its verifier changes
- Closed skill inventory matching `.batten/skill-policy.json`
- Static security and prompt-injection scan across skills, hooks, and instruction/rule docs
- Test-skipping anti-patterns (`.skip`/`.only`/`@ts-ignore`) and net assertion drops in the PR diff (`--diff`)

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
batten shed
```

Batten lists candidate workarounds to test-remove and flags any dead file paths still referenced in `AGENTS.src.md`.
