# CLI & Configuration Reference

All commands accept `--root <path>` before the subcommand (default: `.`).

## Commands

### `batten init`
Scaffolds `AGENTS.src.md`, `AGENTS.md`, `CLAUDE.md`, `.gemini/settings.json`, and `.batten/receipt.json`. Preserves existing files.

### `batten compile [--hooks-out <dir>]`
Compiles `AGENTS.src.md` → `AGENTS.md` (stripping non-fenced HTML comments) and `hooks.yaml` → native hook configs:
- `.claude/settings.json` (per-entry merge via `_batten_managed_hooks`)
- `.gemini/settings.json` (per-entry merge via `_batten_managed_hooks`, preserves `context` and other keys)
- `.codex/hooks.json` (`_generated_by: "batten"`)
- `.cursor/hooks.json` (`_generated_by: "batten"`)
- `lefthook.yml` (when any rule targets `git`)

Refuses to overwrite hand-authored hook files or wholly hand-authored `"hooks"` tables. Removes only Batten-owned entries when `hooks.yaml` is emptied or deleted.

### `batten check [--verify-invariants] [--diff <ref>] [--json] [--output-format text|github]`
Runs all deterministic checks in static-first order:
1. `AGENTS.md` sync & size budget
2. Strict 6-key `SKILL.md` validation and metadata budget (configurable via `.batten/config.json`)
3. Closed-inventory `.batten/skill-policy.json` SHA-256 verification
4. Executable invariants (`batten/invariants/`), `superseded_by` cycles, per-glob rotted-scope detection, `@batten` anchors, and bound verify symbol existence
5. Optional `DESIGN.md` and `llp/` checks if present
6. `--diff <ref>` fail-closed merge-base validation and tests-not-weakened check
7. `--verify-invariants`: executes bound `verify:` tests/commands serially with `BATTEN_CHANGESET_FILE`, `BATTEN_BASE_REF` (merge base), `BATTEN_MERGE_BASE`, and `BATTEN_HEAD_SHA` whenever diff/changeset resolution succeeds (skipped only on invalid `--diff` refs, reported via `verifiers_skipped_reason`; fails closed on skipped or `@unittest.expectedFailure` tests and non-executable plain-file bindings)

`--json` and `--output-format github` are mutually exclusive (exit code `2` if combined).

### `batten skills report [--json]`
Read-only inventory of all discovered skills (`skills/`, `.agents/skills/`, `src/skills/`) showing per-skill metadata size, Git tracked vs. untracked status, external `skills-lock.json` match, and Batten lock status against configured budgets.

### `batten audit [--sarif] [--json] [--output-format text|github]`
Scans skills, `hooks.yaml`, `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `lefthook.yml`, `scripts/hooks/`, `AGENTS*.md`, and `batten/invariants/**/*.md` for:
- `BATTEN-SEC-001`: remote pipe-to-shell (`curl ... | bash`)
- `BATTEN-SEC-002`: sensitive credential path access (`~/.ssh`, `.aws/credentials`, `.env`)
- `BATTEN-SEC-003`: secret env var references
- `BATTEN-SEC-004`: prompt injection phrases
- `BATTEN-SEC-005`: zero-width / bidi Unicode characters
- `BATTEN-SEC-006`: symlinks inside skill trees
- `BATTEN-SEC-007` / `008`: undeclared `scripts/` or shell capabilities
- `BATTEN-SEC-009`: >1 MB Markdown padding
- `BATTEN-SKILL-COLLISION` (advisory warning): high trigger-description overlap across co-installed skills

### `batten context [paths...] [--diff <ref>] [--prime] [--json]`
Returns active invariants whose `applies_to` globs, invariant file paths, bound test files, or `@batten` anchors match the target files (or Git diff when no paths are passed). `--prime` adds repository status and `.agent/CONTINUITY.md`.

### `batten intent list|new|supersede`
- `batten intent list [--json]`
- `batten intent new <domain.slug> --applies <glob> [--verify <target>] [--summary <text>] [--status draft|active]`
- `batten intent supersede <old.id> --by <new.id>`

### `batten lock [--source <label>] [--out <path>]`
Hashes all discovered skills (`skills/`, `.agents/skills/`, `src/skills/`) into `.batten/skill-policy.json`. Rejects symlinks, symlinked ancestors, and duplicate names; never overwrites an existing policy on error.

### `batten hook --adapter <claude|codex|cursor|gemini> <pre_shell|post_edit|pre_stop|git_pre_commit> [-- <cmd...>]`
Fail-closed stdlib Python hook dispatcher. Denies malformed JSON, empty/`{}` `pre_shell` payloads, dangerous shell patterns, and verifier execution failures/timeouts using each harness's native deny format.

### `batten evidence collect|sign|verify|render`
- `collect [--base <ref>] [--intent <id>] [--producer <name>] [--verifier <name>] [--cmd name=command ...] [--gap <text> ...] [--out <path>] [--allow-dirty] [--signing-key-env <ENV>]`: Runs checks with signing keys scrubbed from child environments, detects mid-run repo/working-tree mutations, and writes a tri-state (`pass` / `needs_review` / `blocked`) bundle.
- `sign <bundle> [--base <ref>] [--skip-diff] [--signing-key-env BATTEN_EVIDENCE_KEY]`: Verifies live state and signs an existing bundle with HMAC-SHA256 in an isolated process.
- `verify <bundle> [--base <ref>] [--skip-diff] [--expected-verifier <name>] [--require-check name[=cmd] ...] [--require-signature] [--signing-key-env <ENV>]`: Recomputes live `commit_sha`, `diff_sha256`, and `risk_tier`, enforces `producer != verifier` on `high`/`critical` risk tiers, and verifies HMAC-SHA256 signature + `signature_alg`.
- `render <bundle>`: Prints a PR-ready Markdown table.

### `batten pack [--out dist]`
Validates all skills and non-overlap before writing, stages skill trees, and generates `plugin.json`, `mcp.json` (`stdio` / `streamable-http` / `sse` only), `.claude-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `gemini-extension.json`, and RFC 8615 `.well-known/agent-skills/index.json` (`skill-md` for single-file skills; deterministic `.tar.gz` `archive` for resource-bearing skills).

### `batten bundle [--out dist/batten]`
Builds a byte-reproducible, single-file Python 3 executable of Batten.

### `batten status [--json]` · `batten shed [--json]` · `batten lease acquire|release|list` · `batten run <stage> -- <cmd...>` · `batten eval-gate <report>` · `batten handoff init|validate`
Governance inventory, model-upgrade rule shedding, atomic (`O_CREAT|O_EXCL`) worktree resource leases, success-is-silent command wrapper, evaluator circuit breaker, and handoff validator.

## File Formats

### Repository Config (`.batten/config.json`)

Optional numeric budget overrides (unknown keys, booleans, and non-positive integers are rejected):

```json
{
  "max_active_skills": 25,
  "max_skill_meta_chars": 8000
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
  - tests/test_migrations.py::test_additive_only
---

# db.additive-migrations

## Contract
Schema changes must be additive with hand-written migrations; never edit historical migrations.
```

### `hooks.yaml`

```yaml
version: 1
hooks:
  - id: block-dangerous-shell
    phase: pre_shell
    command: builtin:shell-guard
    fail_closed: true
    targets: [claude, codex, gemini, cursor]
```

## Integrations

### `pre-commit` (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/anujsharma2610/batten
    rev: v1.0.0
    hooks:
      - id: batten-check
      - id: batten-audit
```

### GitHub Actions (`action.yml`)

```yaml
- uses: anujsharma2610/batten@v1.0.0
  with:
    diff_base: origin/main
    run_audit: "true"
```
