# CI & Rollout Guide

Batten rolls out cleanly in two phases: **contract-drift enforcement** on backend/library repositories first, followed by **skill inventory onboarding** on skill-heavy repos.

## 1. Required CI Gate (`batten check --verify-invariants`)

Use `--diff <base_ref>` in pull requests (and pushes) so Batten verifies only the invariants touched by the change while running all static integrity checks, role write-authority checks, `tests-not-weakened`, and `verifier-modified` detection:

```bash
batten check --diff origin/main --verify-invariants
```

For GitHub Actions (`fetch-depth: 0` ensures merge-base history is present):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- name: Batten check (required)
  uses: anujsharma2610/batten@v1.5.0
  with:
    verify_invariants: "true"
    run_audit: "false"

- name: Batten audit (advisory -> required)
  uses: anujsharma2610/batten@v1.5.0
  continue-on-error: true
  with:
    verify_invariants: "false"
    run_audit: "true"
```

### Automatic `diff_base` Resolution in `action.yml`
When `diff_base` is omitted in `action.yml`:
- **`pull_request` events:** automatically uses `github.event.pull_request.base.sha`.
- **`push` events:** automatically uses `github.event.before`. On a new feature branch where `before` is all zeros, falls back to `origin/<default_branch>`. On the default branch, fails closed if `before` is empty/all-zeros so direct-to-main pushes never silently skip anti-tamper checks. On tag pushes, falls back to `origin/<default_branch>` or `HEAD~1`.
- **Other events (`workflow_dispatch`, etc.):** runs full-repo checks and emits a `::notice::` unless `diff_base` is passed explicitly.

For machine-readable CI pipelines, pass `--json` (exit code `0` on pass, `1` on failure):

```bash
batten check --diff origin/main --verify-invariants --json
batten audit --json
```

### Fail-Closed Diff & Anti-Tamper Guarantees
- `--diff <ref>` must resolve to a valid commit with a common merge base with `HEAD`. Shallow clones without merge-base history fail closed (`verifiers_skipped_reason` populated) rather than silently skipping checks.
- Both `check_tests_not_weakened` and invariant verifier selection evaluate the exact same committed `merge_base..HEAD` range.
- `tests-not-weakened` blocks TypeScript (`@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `eslint-disable`, `tsconfig*.json` strictness drops), Jest/Vitest (`.skip`/`.only`/`xit`, `--passWithNoTests`, single/multi-line `testPathIgnorePatterns`, `coverageThreshold` drops, `vitest.config.*` `passWithNoTests`/`exclude`), and Python (`@pytest.mark.skip`, `pytest.skip(`, `@unittest.skip`, `@unittest.skipUnless`) weakenings plus net assertion drops. Conditional `@pytest.mark.skipif` / `@unittest.skipIf` emit advisory warnings. It auto-ignores `bin/batten`, `dist/batten`, and base-pinned `tests_not_weakened_ignore`.
- **Base-pinned `roles` & `fail_on_verifier_modified`:** Both `.batten/config.json` `roles` and `fail_on_verifier_modified: true` are loaded from the merge base so a PR cannot widen its own role permissions or disable tamper protection. Role checks match Git commit author metadata (which is unverified unless commits are signed and enforced via branch protection) using `--diff-merges=remerge` so clean merges pass while evil merges, conflict resolutions, and `git mv` renames out of protected paths fail; pair with local `builtin:role-guard` for defense-in-depth.
- **Human-only acknowledgement (`--ack-verifier-modified`):** Edits to invariant contracts, `verify:` targets, `verify_deps:`, `.batten/config.json`, `hooks.yaml`, compiled hook configs, `dist/batten`, or `.github/workflows/*` / `.github/actions/*/action.yml|yaml` emit `verifier-modified` findings. When `fail_on_verifier_modified: true` is active, passing `--ack-verifier-modified` (or `BATTEN_ACK_VERIFIER_MODIFIED=true` / `ack_verifier_modified: "true"` in `action.yml`) downgrades non-workflow `verifier-modified` errors to annotated warnings; commit trailers are never trusted, and `--ack-verifier-modified` is **ignored whenever the diff modifies `.github/workflows/**`, `.github/actions/**`, or `action.y*ml`**. To keep `ack_verifier_modified` genuinely human-only in CI, supply it from outside the repo (GitHub Actions repository/environment variable, environment approval, or `workflow_dispatch` input) and require human review on workflow changes (`CODEOWNERS` / branch protection / rulesets).
- **Protected local actions & verifier scripts:** Local actions referenced as `uses: ./<dir>` from workflows (or from other local actions) are treated like workflow files — every file under the referenced directory is `verifier-modified` (kind `local_action`) and the ack is ignored. Declare other CI helpers (for example `scripts/check-*.sh`) in base-pinned `verifier_paths`; those honor the out-of-repo ack.
- **Test-change report:** Every changed test file is listed with assertion counts before/after in the job summary and as `::notice` annotations, so reviewers see semantic test edits (loosened expectations, edited expected values) that no syntactic rule can detect.
- **Make it a required status check:** The gate only enforces what branch protection requires. Mark the Batten job as a required status check, pin the action to a full commit SHA, and protect `.github/`, `batten/`, `.batten/`, and `hooks.yaml` with `CODEOWNERS`. `batten doctor` reports `ci_gate` warnings for an unpinned action, a missing `--diff` gate, or `fail_on_verifier_modified` being off.
- **Audit baseline for existing repos:** Run `batten audit --write-baseline` once, review and commit `.batten/audit-baseline.json`, then run `batten audit` as a blocking step: it fails only on new findings.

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
