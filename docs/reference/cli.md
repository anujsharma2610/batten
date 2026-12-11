# CLI & Configuration Reference

All commands accept `--root <path>` before the subcommand (default: `.`) and `--version` / `-V`.

## Commands

### `batten init [--preset auto|python|node-ts|nestjs-prisma|expo-rn|go|rust] [--scope <dir>] [--with-copilot] [--with-junie] [--all-harnesses]`
Scaffolds `AGENTS.src.md`, `AGENTS.md`, `CLAUDE.md`, `.gemini/settings.json`, optional Copilot/Junie pointers, starter `hooks.yaml`, stack-tailored draft invariants, and `.batten/receipt.json`. Preserves existing files. `--scope` validates a repo-contained subpackage directory, prefixes `applies_to` globs, and sets `verify_cwd`.

### `batten compile [--hooks-out <dir>] [--rules [all|cursor,claude,copilot,kiro]]`
Compiles:
1. `AGENTS.src.md` → `AGENTS.md` (stripping non-fenced HTML comments)
2. `hooks.yaml` → native hook configs across up to 8 targets:
   - `.claude/settings.json` & `.gemini/settings.json` (per-entry merge via `_batten_managed_hooks`; preserves other settings and manual hooks)
   - `.codex/hooks.json`, `.cursor/hooks.json`, `.github/hooks/batten.json`, `.windsurf/hooks.json`, `.kiro/hooks/batten.json` (`_generated_by: "batten"`)
   - `lefthook.yml` (when any rule targets `git`)
3. Active `batten/invariants/*.md` → native path-scoped rules (when `--rules` is passed or `rule_targets` is configured in `.batten/config.json`):
   - `.cursor/rules/batten-<id>.mdc`
   - `.claude/rules/batten-<id>.md`
   - `.github/instructions/batten-<id>.instructions.md`
   - `.kiro/steering/batten-<id>.md`

Refuses to overwrite hand-authored hook or scoped-rule files and prunes stale Batten-owned files automatically.

### `batten check [--verify-invariants] [--diff <ref>] [--ack-verifier-modified] [--json] [--output-format text|github]`
Runs all deterministic checks in static-first order:
1. `.batten/config.json` strict schema validation (`max_active_skills`, `max_skill_meta_chars`, `rule_targets`, `tests_not_weakened_ignore`, `risk_tier_overrides`, `fail_on_verifier_modified`, `verifier_paths`, `shell_guard`, `roles`)
2. `AGENTS.md` sync & size budget
3. Strict 6-key `SKILL.md` validation and metadata budget
4. Closed-inventory `.batten/skill-policy.json` SHA-256 verification
5. Executable invariants (`batten/invariants/`), `superseded_by` cycles, per-glob rotted-scope detection (`applies_to` & `verify_deps`), `@batten` anchors, and bound verify symbol existence
6. Native compiled scoped-rule drift check (when `rule_targets` is configured)
7. Optional `DESIGN.md` and `llp/` checks if present
8. `--diff <ref>` fail-closed merge-base validation:
   - `tests-not-weakened` (TS/Jest/Vitest/Python skips, suppressions, strictness/threshold drops, and net assertion drops; auto-ignores `bin/batten`, `dist/batten`, and base-pinned `tests_not_weakened_ignore`)
   - Base-pinned `roles` write-authority enforcement across commits using `--diff-merges=remerge` (catches direct edits, `git mv` renames, conflict resolutions, and evil merges while allowing clean merges)
   - `verifier-modified` detection on invariant contracts, `verify:` targets, `verify_deps:`, `.batten/config.json`, `.batten/audit-baseline.json`, `hooks.yaml`, compiled hook configs, `dist/batten`, `.github/workflows/*` / `.github/actions/*/action.yml|yaml`, local actions referenced as `uses: ./<dir>` (kind `local_action`; everything under the referenced dir), and `verifier_paths` globs (kind `verifier_path`; base-pinned, unioned with head)
   - `test_changes`: every changed test file with assertion-line counts before/after, reported even when no `tests-not-weakened` rule fires (`--json` key, `ℹ` text lines, `::notice` annotations, and a `$GITHUB_STEP_SUMMARY` table in `--output-format github`)
9. `--verify-invariants`: executes bound `verify:` tests/commands serially with `BATTEN_CHANGESET_FILE`, `BATTEN_BASE_REF` (merge base), `BATTEN_MERGE_BASE`, and `BATTEN_HEAD_SHA`; reports per-verifier `verifier_results` and unified `findings` (`path`, `code`, `remediation`)

Pass `--ack-verifier-modified` (or set `BATTEN_ACK_VERIFIER_MODIFIED=true` in CI) after independent human review to downgrade `verifier-modified` errors to annotated warnings when `fail_on_verifier_modified: true` is active. Commit trailers are never trusted, and `--ack-verifier-modified` is ignored whenever the diff modifies `.github/workflows/**`, `.github/actions/**`, `action.y*ml`, or a local `uses: ./<dir>` action. In CI, supply `ack_verifier_modified` from outside the repo (repository/environment variable, environment approval, or `workflow_dispatch` input) alongside `CODEOWNERS` / branch protection on workflow files.

`--json` and `--output-format` are mutually exclusive (exit code `2` if combined).

### `batten doctor [--shed] [--json]`
Inspects Python 3.9+, Git, `.batten/config.json`, `risk_tier_overrides` (prefix/token validation: error on malformed patterns, warning on 0-match patterns), `AGENTS.md` sync, compiled hook configs (including Kiro schema validation), invariants, compiled scoped rules, skill policy, harness pointers, and active leases. Advisory `ci_gate` warns when no workflow runs `batten check --diff`, the Batten action is referenced by a mutable ref instead of a full commit SHA, or `fail_on_verifier_modified` is off; advisory `sandbox` warns when `builtin:shell-guard` is configured but no repo-level Claude Code `sandbox.enabled` / Codex `sandbox_mode` is found. Pass `--shed` to include `AGENTS.src.md` model-upgrade rule-shedding and dead-path diagnostics.

### `batten mcp`
Runs the zero-dependency stdio JSON-RPC 2.0 MCP server exposing `batten_context`, `batten_intent_list`, `batten_check`, `batten_audit`, `batten_doctor`, `batten_status`, and `batten_lease` *(deprecated in v1.5.0)*.

### `batten skills report [--json]`
Read-only inventory of all discovered skills (`skills/`, `.agents/skills/`, `src/skills/`) showing per-skill metadata size, Git tracked vs. untracked status, external `skills-lock.json` match, and Batten lock status against configured budgets.

### `batten audit [--sarif] [--json] [--output-format text|github] [--write-baseline | --no-baseline]`
Scans skills, `hooks.yaml`, `scripts/hooks/`, native hook configs across all harnesses, `AGENTS*.md`, `batten/invariants/**/*.md`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.cursor/rules/*.mdc`, `.claude/rules/*.md`, `.windsurf/rules/*.md`, `.kiro/steering/*.md`, and `.junie/guidelines.md` for `BATTEN-SEC-001` through `BATTEN-SEC-010`, `BATTEN-LOCK-001`, `BATTEN-AUDIT-UNINSPECTED`, and `BATTEN-SKILL-COLLISION`. Emits unified findings (`path`, `code`, `remediation`, plus legacy `file` and `rule_id` in `--json`).

`--write-baseline` accepts all current findings into `.batten/audit-baseline.json` (fingerprinted by rule, path, and message without line numbers, with per-fingerprint counts), so later runs fail only on *new* findings while moved lines stay accepted. `--json` adds `baselined_count` and `stale_baseline_entries`; `--no-baseline` reports everything. A malformed or symlinked baseline fails closed (`BATTEN-BASELINE-001`, nothing suppressed), and edits to the baseline are flagged as `verifier-modified` by `check --diff`.

### `batten context [paths...] [--diff <ref>] [--prime] [--json]`
Returns active invariants whose `applies_to` globs, `verify_deps`, invariant file paths, bound test files, or `@batten` anchors match the target files or directories (or Git diff when no paths are passed). `--prime` adds repository status and `.agent/CONTINUITY.md`.

### `batten intent list|new|supersede`
- `batten intent list [--json]`
- `batten intent new <domain.slug> --applies <glob> [--verify <target>] [--verify-dep <glob>] [--verify-cwd <dir>] [--summary <text>] [--status draft|active]`
- `batten intent supersede <old.id> --by <new.id>`

### `batten lock [--source <label>] [--out <path>]`
Hashes all discovered skills (`skills/`, `.agents/skills/`, `src/skills/`) into `.batten/skill-policy.json`. Rejects symlinks, symlinked ancestors, invalid frontmatter, and budget overflows; never overwrites an existing policy on error.

### `batten hook --adapter <claude|codex|cursor|gemini|copilot|windsurf|kiro> <pre_shell|pre_write|post_edit|pre_stop|git_pre_commit> [-- <cmd...>]`
Fail-closed stdlib Python hook dispatcher supporting:
- `builtin:shell-guard` (recursive quote-aware parser + Git exec/metadata-path hardening + `.batten/config.json` `shell_guard` presets & custom `deny` rules)
- `builtin:secret-guard`
- `builtin:frozen-files <globs...>`
- `builtin:role-guard [--role <name>]` (reads `--role` or `BATTEN_ROLE` against `.batten/config.json` `roles`; supports Claude `Edit`/`Write`/`MultiEdit`/`NotebookEdit`, Gemini, and Codex `apply_patch`; rejected on `cursor`)
- `builtin:context-inject`
- Custom verifier commands

### `batten evidence collect|sign|verify|render`
- `collect [--base <ref>] [--intent <id>] [--producer <name>] [--verifier <name>] [--cmd name=command ...] [--gap <text> ...] [--out <path>] [--allow-dirty] [--signing-key-env <ENV>]`
- `sign <bundle> [--base <ref>] [--skip-diff] [--signing-key-env BATTEN_EVIDENCE_KEY]`
- `verify <bundle> [--base <ref>] [--skip-diff] [--expected-verifier <name>] [--require-check name[=cmd] ...] [--require-signature] [--signing-key-env <ENV>]`
- `render <bundle>`

### `batten pack [--out dist]` · `batten bundle [--out dist/batten]`
Compile portable skill packs + RFC 8615 `.well-known/agent-skills/index.json` (`.tar.gz` for resource-bearing skills) or build a byte-reproducible standalone Python 3 executable (`dist/batten`).

### `batten status [--json]` · `batten shed [--json]` · `batten run <stage> -- <cmd...>`
Governance inventory, model-upgrade rule shedding, and success-is-silent command wrapper.

### Deprecated Commands (v1.5.0 → removal in v2.0.0)
- `batten lease acquire|release|list` (and MCP `batten_lease`) — emits a deprecation notice to `stderr`. Prefer Git worktrees + `shell_guard` presets (`shared-checkout`, `ios-simulator`, `local-db`).
- `batten handoff init|validate` — emits a deprecation notice to `stderr`.
- `batten eval-gate <report>` — emits a deprecation notice to `stderr`.

## Configuration & File Schemas

### Repository Config (`.batten/config.json`)

All keys are optional; unknown keys or wrong types fail closed in `check`, `doctor`, `compile`, and `hook`.

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `max_active_skills` | positive `int` | `25` | Maximum discovered skills allowed before `check` / `lock` fail |
| `max_skill_meta_chars` | positive `int` | `8000` | Maximum combined `SKILL.md` name + description character budget |
| `rule_targets` | `list[str]` | `[]` | Native scoped rule targets (`cursor`, `claude`, `copilot`, `kiro`) compiled by `compile` and drift-checked by `check` & `doctor` |
| `tests_not_weakened_ignore` | `list[str]` | `[]` | Extra POSIX globs ignored by `tests-not-weakened` (in addition to `bin/batten` and `dist/batten`) |
| `risk_tier_overrides` | `dict[str, list[str]]` | `{}` | Optional `critical`, `high`, and `low` path/prefix/token overrides for `classify_risk_tier()` |
| `fail_on_verifier_modified` | `bool` | `false` | Promote `verifier-modified` warnings to blocking `check` errors (base-pinned in `--diff` mode) |
| `verifier_paths` | `list[str]` | `[]` | Extra POSIX globs (e.g. CI helper scripts) treated as verifiers: changes emit `verifier-modified` (kind `verifier_path`). Base-pinned in `--diff` mode and unioned with head, so a PR can add but not remove protection |
| `shell_guard` | `object` | `{}` | Repo-specific `presets` (`shared-checkout`, `ios-simulator`, `local-db`) and custom `deny` rules (`id`, `reason`, optional `remediation`, exactly one of `argv` or `script`, optional `any_args` / `unless_args`) |
| `roles` | `dict[str, object]` | `{}` | Role write-authority map: `<role>: { authors: [...], allow_write: [...], deny_write: [...] }` enforced in `check --diff` (base-pinned) and `builtin:role-guard` |

```json
{
  "max_active_skills": 45,
  "max_skill_meta_chars": 14000,
  "rule_targets": ["cursor", "claude", "copilot", "kiro"],
  "tests_not_weakened_ignore": ["vendor/**"],
  "risk_tier_overrides": {
    "critical": ["src/ledger/"],
    "high": ["src/billing-core/"],
    "low": ["generated/"]
  },
  "fail_on_verifier_modified": false,
  "shell_guard": {
    "presets": ["shared-checkout", "ios-simulator", "local-db"],
    "deny": [
      {
        "id": "no-db-reset",
        "script": "db:dev:reset",
        "reason": "Reseeds shared dev database",
        "remediation": "Coordinate before resetting"
      }
    ]
  },
  "roles": {
    "qa": {
      "authors": ["qa-bot@example.com"],
      "allow_write": ["docs/agents/**"],
      "deny_write": ["src/**"]
    }
  }
}
```

### Invariant (`batten/invariants/<domain>/<slug>.md`)

```markdown
---
id: db.additive-migrations
status: active
applies_to:
  - prisma/models/*.prisma
  - prisma/migrations/**
verify:
  - cmd: python3 scripts/verify_migrations.py
verify_deps:
  - scripts/verify_migrations.py
verify_cwd: "services/api"
---

# db.additive-migrations

## Contract
Schema changes must be additive with hand-written migrations; never edit historical migrations.
```

## Integrations

### `pre-commit` (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/anujsharma2610/batten
    rev: v1.5.0
    hooks:
      - id: batten-check
      - id: batten-audit
```

### GitHub Actions (`action.yml`)

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: anujsharma2610/batten@v1.5.0
  with:
    verify_invariants: "true"
    run_audit: "true"
    output_format: "github"
    # diff_base is auto-resolved from PR base or push before SHA when omitted
    # ack_verifier_modified: "false"  # supply from outside the repo (vars/env/workflow_dispatch); ignored if workflow files change
```
