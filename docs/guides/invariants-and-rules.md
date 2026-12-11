# Executable Invariants & Native Path-Scoped Rules

Batten turns permanent engineering rules into small, checkable Markdown contracts under `batten/invariants/` that are:
1. **Scoped to exact files** via strict POSIX globs (`applies_to:`)
2. **Delivered natively** to Cursor, Claude Code, GitHub Copilot, and Kiro via `batten compile --rules` (or on demand via `batten context` / `batten mcp`)
3. **Proven in CI** by executing bound tests/commands (`verify:`) and detecting verifier tampering (`verify_deps:` + `verifier-modified`)

## What Belongs Where

| Artifact | Best For | Enforced By |
| :--- | :--- | :--- |
| **`AGENTS.src.md`** (<100 lines) | Build/test commands, top-level directory map, universal project facts | `batten check` (size & sync) |
| **`batten/invariants/`** | Permanent architectural, security, migration, and contract laws | `batten check --verify-invariants` |
| **`skills/<name>/SKILL.md`** | Repeatable multi-step workflows and tool playbooks | `batten lock` + `batten audit` |
| **`hooks.yaml`** | Hard real-time blocks (`shell-guard`, `secret-guard`, `frozen-files`) | `batten hook` at tool-call time |

## Writing a Strong Invariant

Create one with the CLI (or write `batten/invariants/<domain>/<slug>.md` directly):

```bash
batten intent new db.additive-migrations \
  --applies "prisma/schema.prisma" \
  --applies "prisma/migrations/**" \
  --verify "cmd: python3 scripts/verify_migrations.py" \
  --verify-dep "scripts/verify_migrations.py" \
  --summary "Prisma migrations must stay additive; never edit historical SQL migrations." \
  --status active
```

Resulting file (`batten/invariants/db/additive-migrations.md`):

```markdown
---
id: db.additive-migrations
status: active
applies_to:
  - prisma/schema.prisma
  - prisma/migrations/**
verify:
  - cmd: python3 scripts/verify_migrations.py
verify_deps:
  - scripts/verify_migrations.py
---

# db.additive-migrations

## Contract
Prisma migrations must stay additive; never edit historical SQL migrations.

## Why
Editing applied migrations breaks production drift detection and staging rollouts.
```

### Frontmatter Field Reference

| Field | Required | Rules |
| :--- | :---: | :--- |
| `id` | Yes | Semantic `domain.slug` (`^[a-z0-9-]+(?:\.[a-z0-9-]+)+$`), unique across the repo. |
| `status` | Yes | `active`, `draft`, `superseded`, or `deprecated`. Active invariants must declare `verify:` and cannot contain bare `[inferred]` claims. |
| `applies_to` | Yes | Non-empty list of strict POSIX globs (`*` stays within one directory; `**` crosses directories). Every glob in an `active` invariant must match at least 1 file in the repo (catches rotted scopes). |
| `verify` | Active | Executable targets: `tests/file.py::test_fn` (exact AST unittest resolution; skipped or `@unittest.expectedFailure` tests fail closed) or `cmd: <shell command>`. |
| `verify_deps` | No | Repo-relative file paths or globs for helper scripts/fixtures used by `cmd:` verifiers. Every pattern must match at least 1 file. |
| `verify_cwd` | No | Repo-relative directory (no `..` or symlinks) in which bound verifiers execute — ideal for monorepos without `cd` shell interpolation. |
| `superseded_by` | Superseded | Replacement invariant ID (multi-node cycles are rejected). |

### Anchoring Code to Invariants (`@batten`)

Link critical functions or docs back to an invariant using a comment:

```python
# @batten db.additive-migrations#contract
```

```markdown
<!-- @batten db.additive-migrations#contract -->
```

`batten check` validates that every `@batten` target exists, points to an active (not superseded/deprecated) invariant, and that any `#heading` slug matches a real Markdown heading outside code fences.

## Verifier Anti-Tamper (`verify_deps` & `verifier-modified`)

When an AI agent or contributor edits an invariant's contract, its bound `verify:` test file, any file matching `verify_deps:`, `.batten/config.json`, `hooks.yaml`, compiled hook configs, `dist/batten`, or `.github/workflows/*` / `.github/actions/*/action.yml|yaml` in a diff:
1. Batten automatically selects and runs any affected invariant's verifier (even if no `applies_to:` source files changed).
2. Batten records the modification in `verifier_modifications` and emits a `verifier-modified` warning (`code: "invariant.verifier_modified"`) flagging it for independent human review.
3. For high-security repositories, promote `verifier-modified` to a blocking CI error in `.batten/config.json` (base-pinned in `--diff` mode so a PR cannot disable it):

```json
{
  "fail_on_verifier_modified": true
}
```

When `fail_on_verifier_modified: true` is active and a human reviewer approves an intentional verifier edit, pass `--ack-verifier-modified` (or `BATTEN_ACK_VERIFIER_MODIFIED=true` / `ack_verifier_modified: "true"` in `action.yml`) to downgrade `verifier-modified` errors to annotated warnings. Commit trailers are never trusted, and `--ack-verifier-modified` is ignored whenever the diff modifies `.github/workflows/**`, `.github/actions/**`, or `action.y*ml`. In CI, `ack_verifier_modified` is genuinely human-only when supplied from outside the repo (repository/environment variable, environment approval, or `workflow_dispatch` input) alongside `CODEOWNERS` / branch protection on workflow files.

## Compiling Native Path-Scoped Rules

Instead of duplicating rules across four different editor formats, keep `batten/invariants/` as the single source of truth and compile native path-scoped rules automatically.

### Enable in `.batten/config.json`

```json
{
  "rule_targets": ["cursor", "claude", "copilot", "kiro"]
}
```

Or run one-off compilation from the CLI:

```bash
batten compile --rules all
batten compile --rules cursor,claude
```

### Generated Output Formats

| Target | Output Path | Native Frontmatter |
| :--- | :--- | :--- |
| **Cursor** | `.cursor/rules/batten-<id>.mdc` | `description`, comma-separated `globs`, `alwaysApply: false` |
| **Claude Code** | `.claude/rules/batten-<id>.md` | `paths:` YAML list |
| **GitHub Copilot** | `.github/instructions/batten-<id>.instructions.md` | Comma-separated `applyTo:` string |
| **AWS Kiro** | `.kiro/steering/batten-<id>.md` | `inclusion: fileMatch`, comma-separated `fileMatchPattern:` |

### Ownership, Pruning, and Drift Checks
- Every compiled file contains `<!-- Generated by batten compile from batten/invariants/... — do not edit directly -->`.
- Batten **refuses to overwrite** any hand-authored rule file missing that marker.
- Marking an invariant `draft`, `superseded`, or `deprecated` (or deleting it) causes `batten compile` to prune its stale Batten-owned rule files automatically.
- Whenever `rule_targets` is set in `.batten/config.json`, both `batten check` and `batten doctor` fail if any compiled rule is missing, drifted, or stale.

## Superseding an Invariant

Never silently delete an invariant that code still references. Supersede it so agents get an exact migration hint:

```bash
batten intent new auth.token-v2 --applies "src/auth/**/*.py" --verify "tests/test_auth.py::test_v2" --status active
batten intent supersede auth.rotate-token --by auth.token-v2
```

Any remaining `# @batten auth.rotate-token` anchor immediately fails `batten check` with `Fix: migrate anchor to @batten auth.token-v2`.
