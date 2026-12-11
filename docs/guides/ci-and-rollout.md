# CI & Rollout Guide

Batten rolls out cleanly in two phases: **contract-drift enforcement** on backend/library repositories first, followed by **skill inventory onboarding** on skill-heavy repos.

## 1. Required CI Gate (`batten check --verify-invariants`)

Use `--diff <base_ref>` in pull requests so Batten verifies only the invariants touched by the PR while still running all static integrity checks (including compiled scoped-rule drift):

```bash
batten check --diff origin/main --verify-invariants
```

For GitHub Actions (`fetch-depth: 0` ensures merge-base history is present):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- name: Batten check (required)
  uses: anujsharma2610/batten@v1.4.0
  with:
    diff_base: origin/main
    verify_invariants: "true"
    run_audit: "false"

- name: Batten audit (advisory -> required)
  uses: anujsharma2610/batten@v1.4.0
  continue-on-error: true
  with:
    verify_invariants: "false"
    run_audit: "true"
```

For machine-readable CI pipelines, pass `--json` (exit code `0` on pass, `1` on failure):

```bash
batten check --diff origin/main --verify-invariants --json
batten audit --json
```

### Fail-Closed Diff Guarantees
- `--diff <ref>` must resolve to a valid commit with a common merge base with `HEAD`. Shallow clones without merge-base history fail closed (`verifiers_skipped_reason` populated) rather than silently skipping checks.
- Both `check_tests_not_weakened` and invariant verifier selection evaluate the exact same committed `merge_base..HEAD` range.
- `tests-not-weakened` automatically ignores vendored Batten bundles (`bin/batten`, `dist/batten`) and any additional globs configured in `tests_not_weakened_ignore` in `.batten/config.json`.
- Edits to an invariant contract, bound `verify:` target, or `verify_deps:` file emit `verifier-modified` warnings (or blocking errors when `"fail_on_verifier_modified": true` is set in `.batten/config.json`).

## 2. Writing Diff-Scoped Verifiers with `BATTEN_CHANGESET_FILE`

Every bound invariant verifier (`cmd:` or `tests/file.py::test_name`) automatically receives:
- `BATTEN_CHANGESET_FILE`: path to a temporary JSON manifest describing the exact changeset (cleaned up automatically when the check finishes).
- `BATTEN_BASE_REF` and `BATTEN_MERGE_BASE`: resolved merge-base commit SHA (`merge_base_sha`, safe even when `main` advances ahead of a PR branch).
- `BATTEN_HEAD_SHA`: resolved `HEAD` commit SHA.

Example manifest (`schema_version: 1`):

```json
{
  "schema_version": 1,
  "mode": "diff",
  "base_ref": "origin/main",
  "base_sha": "f9e8d7...",
  "merge_base_sha": "a1b2c3...",
  "head_sha": "d4e5f6...",
  "added": ["prisma/migrations/20261212_add_col/migration.sql"],
  "modified": ["prisma/schema.prisma"],
  "deleted": [],
  "renamed": [],
  "all_changed": [
    "prisma/migrations/20261212_add_col/migration.sql",
    "prisma/schema.prisma"
  ]
}
```

Use `BATTEN_CHANGESET_FILE` inside migration or contract verifiers so historical files never block new PRs while edits or deletions to immutable files are caught immediately.

## 3. Onboarding Skill-Heavy Repositories

1. Run the read-only inventory to see tracked vs. untracked skills, metadata size offenders, and lock status:
   ```bash
   batten skills report
   batten skills report --json
   ```
2. Clean up untracked local skills or trim oversized descriptions.
3. If your team intentionally maintains more than 25 skills or 8,000 metadata characters, declare explicit budgets (plus any `rule_targets` or `tests_not_weakened_ignore`) in `.batten/config.json`:
   ```json
   {
     "max_active_skills": 45,
     "max_skill_meta_chars": 14000,
     "rule_targets": ["cursor", "claude", "copilot", "kiro"],
     "tests_not_weakened_ignore": ["vendor/**"]
   }
   ```
4. Generate and commit `.batten/skill-policy.json` and compiled rules/hooks:
   ```bash
   batten lock && batten compile
   ```
5. Verify all gates before enabling branch protection:
   ```bash
   batten check --verify-invariants
   batten audit
   batten doctor
   ```
