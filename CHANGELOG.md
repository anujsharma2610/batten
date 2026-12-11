# Changelog

All notable changes to Batten are documented in this file.

## [Unreleased] - v1.6.0

Hardens the merge gate: CI is the enforcement boundary, local hooks are guidance, and the OS sandbox is the security boundary.

### Added
- **Local-action and verifier-path protection:** `check --diff` flags edits under any local action referenced as `uses: ./<dir>` from workflows or other local actions (kind `local_action`, ack ignored like workflow edits), and a new base-pinned `.batten/config.json` `verifier_paths` glob list (kind `verifier_path`, ack honored) for CI helper scripts.
- **Test-change report:** `check --diff` returns `test_changes` (each changed test file with status and assertion counts before/after), printed as `ℹ` lines, `::notice` annotations, and a `$GITHUB_STEP_SUMMARY` reviewer table (verifiers modified grouped by path, test files changed, errors), so semantic test edits surface even when no `tests-not-weakened` rule fires.
- **Audit baseline:** `batten audit --write-baseline` / `--no-baseline` and `.batten/audit-baseline.json` (line-independent fingerprints with per-fingerprint counts) so CI fails only on new findings. Malformed or symlinked baselines fail closed (`BATTEN-BASELINE-001`); baseline edits are `verifier-modified`.
- **`doctor` gate-setup advisories:** `ci_gate` warns when no workflow runs `batten check --diff`, the Batten action is not pinned to a full commit SHA, or `fail_on_verifier_modified` is off; `sandbox` warns when `builtin:shell-guard` is configured without a repo-level harness sandbox.
- **Red-team regression corpus:** `tests/fixtures/shell_guard_redteam_corpus.json` (123 cases from the v1.5.0 adversarial passes) drives a table-driven shell-guard test.

## [1.5.0] - 2026-12-11

Hardened `shell-guard` with `git -c`/`GIT_*` command-execution checks and repo-configurable presets/deny rules, added diff-time + local role write-authority enforcement (`roles` + `builtin:role-guard`), expanded TS/Jest/Python test-weakening checks, added push-mode `diff_base` defaults and human-only `--ack-verifier-modified` in CI, unified the finding schema with `remediation`, restored Python 3.9 compatibility for macOS system Python, and deprecated `lease`, `handoff`, and `eval-gate`.

### Added
- **Repo-configurable `shell_guard` presets & custom `deny` rules (`.batten/config.json`):** Added built-in presets (`shared-checkout`, `ios-simulator`, `local-db`) and declarative custom `deny` rules (`id`, `reason`, `remediation`, `argv`/`script`, `any_args`, `unless_args`) evaluated inside the recursive AST walker (covering `npm run`/`yarn`/`pnpm`, `bash -c`, and unknown wrappers like `caffeinate`) with fail-closed config loading in `dispatch_hook`.
- **Class-level Git command-execution & metadata-path hardening (`src/batten/hooks.py`):** Blocks `git -c`, `--config-env`, `--exec-path`, `git init|clone --template`, `git init|clone --separate-git-dir`, `ext::` remote helpers, `git config` writes (`--global`/`set`/`add`/`replace-all`) on listed command-executing/hook/include keys (`core.hooksPath`, `init.templateDir`, `pager.<cmd>`, `interactive.diffFilter`, `core.alternateRefsCommand`, `gpg.ssh.defaultKeyCommand`, `submodule.*.update '!…'`, etc.), and executable `GIT_*`/`XDG_CONFIG_HOME` environment variables across assignments (`=`/`+=`), `export`/`declare`/`typeset`/`local`/`readonly`, `set -a`/`-o allexport`, `builtin`, `printf -v`, and `read`, while allowing benign pager/editor values (`cat`, `true`, `less`, `less -R/-FRX`, `:`), read-only inspection (`unset`, `printenv`, `echo`, `grep`/`rg`), and harmless prose/search patterns mentioning variable names (`git commit -m 'GIT_DIR=foo is bad'`, `rg 'GIT_DIR=' src`). Blocks writes to `.git` (worktree pointers), `.git/{config,hooks,info}`, `~/.gitconfig`, `~/.config/git/*`, and `$XDG_CONFIG_HOME/git/*` via redirects (including `>|` noclobber and normalized `//`/`/./` paths) and any non-read-only command (`cp` destination-only, `sed -i`, `mv`, `ln`, `tee`, `ditto`, `perl`, `curl`, `rsync`, `tar`, `python3`, etc.) while allowing read-only inspection (`cat`, `grep`, `sed -n`, `cp .git/config /tmp/backup`, `echo hi > .gitignore`).
- **Role-based write-authority enforcement (`roles` + `builtin:role-guard`):** Added strict `.batten/config.json` `roles` (`authors`, `allow_write`, `deny_write`) schema validation, base-pinned diff-time enforcement in `batten check --diff` (using `--diff-merges=remerge` so clean merges pass while evil merges, conflict resolutions, and `git mv` renames out of protected paths fail), and a local `builtin:role-guard` `pre_write` hook supporting `--role`/`BATTEN_ROLE` across Claude (`Edit`/`Write`/`MultiEdit`/`NotebookEdit`), Gemini, and Codex (`apply_patch` via `tool_input.command`/`input`), hardened against `..` traversal, symlink escapes, case-insensitive macOS paths, and subdirectory invocations. Explicitly rejects `builtin:role-guard` on `cursor` in `hooks.yaml`.
- **Expanded TypeScript, Jest, Vitest, and Python test-weakening checks (`src/batten/verify.py`):** Blocks `@ts-expect-error`, `eslint-disable-next-line`/`-line`, `--passWithNoTests`, single- and multi-line `testPathIgnorePatterns` additions, `coverageThreshold` reductions/deletions, `vitest.config.*` `passWithNoTests`/`exclude` weakenings, `tsconfig*.json` strictness regressions (`strict: false`, `noImplicitAny: false`, `skipLibCheck: true`, or removing `strict`), `pytest.skip(`, `@unittest.skip`, and `@unittest.skipUnless`; emits advisory warnings for `@pytest.mark.skipif` and `@unittest.skipIf`.
- **Human-only `--ack-verifier-modified` / `BATTEN_ACK_VERIFIER_MODIFIED` & protected workflow/hook files:** Flags edits to `.github/workflows/*`, `.github/actions/*/action.yml|yaml`, `hooks.yaml`, compiled hook configs, and `dist/batten` as `verifier-modified`. Adds `--ack-verifier-modified` / `BATTEN_ACK_VERIFIER_MODIFIED` (wired in `action.yml` as `ack_verifier_modified`) to downgrade non-workflow `verifier-modified` errors to annotated warnings; commit trailers are never trusted, and `--ack-verifier-modified` is ignored whenever `.github/workflows/**`, `.github/actions/**`, or `action.y*ml` are modified in the diff so an agent cannot self-acknowledge in a single push.
- **CI push-mode `diff_base` auto-resolution (`action.yml`):** Automatically resolves `diff_base` from `github.event.pull_request.base.sha` on PRs and `github.event.before` on `push` events (failing closed on all-zero/empty SHAs on the default branch, falling back to `origin/<default_branch>` on new feature branches, and handling tag pushes cleanly).
- **Doctor `risk_tier_overrides` validation & `--shed` flag (`src/batten/doctor.py`):** Validates `risk_tier_overrides` patterns using the same prefix/token matcher as runtime (error on malformed patterns, warning on 0-match patterns) and moves harness-shedding diagnostics out of default `batten check` into `batten doctor --shed`.

### Changed
- **Unified finding schema (`src/batten/findings.py`, `src/batten/audit.py`):** Standardized findings across `check` and `audit` to include `path`, `code`, and `remediation` (preserving legacy `file` and `rule_id` keys in `audit --json` for backwards compatibility).
- **Python 3.9 compatibility (`src/batten/rules.py`, `src/batten/bundle.py`, `src/batten/doctor.py`, `action.yml`):** Replaced `Path.write_text(..., newline="\n")` with `open(..., newline="\n")` and lowered the runtime/doctor/CI gate to Python 3.9+ so macOS `/usr/bin/python3` (3.9.6) runs `check`, `doctor`, `compile`, and `bundle` cleanly.

### Deprecated
- **`batten lease`, `batten handoff`, and `batten eval-gate`:** Marked deprecated in v1.5.0 with stderr-only notices (and `[DEPRECATED in v1.5.0]` prefix on MCP `batten_lease`) ahead of removal in v2.0.0.

## [1.4.0] - 2026-12-11

Structured typed findings & per-verifier telemetry, `verify_deps` & verifier anti-tamper detection, native path-scoped rule compilation for Cursor/Claude/Copilot/Kiro, a recursive quote-aware `shell-guard` parser, and a full human + AI-agent documentation overhaul.

### Added
- **Typed findings & per-verifier execution records (`src/batten/findings.py`):** `batten check --json` now emits structured `findings` (`code`, `severity`, `category`, `message`, optional `path`/`line`/`invariant_id`), `warnings` / `warning_count`, `verifier_results` (`invariant_id`, `target`, `status`, `exit_code`, `duration_ms`, `excerpt`, `cwd`), and `verifier_modifications`.
- **Verifier dependency tracking & anti-tamper (`verify_deps`, `verifier-modified`):** Invariants support an optional `verify_deps` frontmatter list (and `batten intent new --verify-dep --verify-cwd`). Editing an invariant contract, its `verify` target, or any `verify_deps` path in a diff automatically triggers the verifier and emits a `verifier-modified` warning (or a blocking error when `fail_on_verifier_modified: true` is set in `.batten/config.json`).
- **Native path-scoped rule compilation (`batten compile --rules` / `src/batten/rules.py`):** Compiles active `batten/invariants/*.md` into native path-scoped rules for Cursor (`.cursor/rules/batten-*.mdc` with comma-separated `globs`), Claude Code (`.claude/rules/batten-*.md`), GitHub Copilot (`.github/instructions/batten-*.instructions.md`), and Kiro (`.kiro/steering/batten-*.md`) with strict ownership markers, stale-file pruning, and drift checks in `batten check` and `batten doctor`.
- **Expanded `.batten/config.json` schema:** Added strict validation and runtime support (including explicit `batten doctor` config checks) for `rule_targets`, `tests_not_weakened_ignore`, `risk_tier_overrides` (`critical`, `high`, `low`), and `fail_on_verifier_modified`.
- **Human & AI-agent documentation overhaul:** Added root `llms.txt` agent quick reference plus `docs/guides/invariants-and-rules.md`, `docs/guides/hooks-and-security.md`, and `docs/guides/agent-integration.md`, and refreshed `README.md`, `docs/getting-started.md`, `docs/guides/ci-and-rollout.md`, `docs/guides/multi-agent-workflow.md`, `docs/reference/cli.md`, and `docs/explanation/architecture.md`.

### Changed
- **Recursive quote-aware `shell-guard` parser (`src/batten/hooks.py`):** Replaced regex backstops with a quote-aware command splitter, substitution extractor, and recursive AST checker that catches `bash -c` / `sh -c` / `eval` with split flags or `.` targets, `env -u`, `xargs -n`/`-I`, `timeout`, `find ... -delete`, `bash <(curl ...)`, `git checkout -- .`, `git restore .`, `git branch -D` / `-d -f`, and `git push --mirror`, while allowing safe macOS temp subpaths (`/var/folders/<subpath>`, `$TMPDIR/<subpath>`) and fixing over-blocks on `git commit -m 'undo reset --hard'` and `git -C push-repo checkout -f main`.
- **Expanded `batten audit` coverage:** Now scans `.cursor/rules/*.mdc` and `.claude/rules/*.md` and upgrades `BATTEN-SEC-001` to detect `wget ... | sh`, `curl ... | sudo bash`, and `bash <(curl/wget ...)`.
- **Default vendored bundle exclusion in `tests-not-weakened`:** Automatically ignores `bin/batten` and `dist/batten` (plus any globs in `tests_not_weakened_ignore`) so upgrading a vendored Batten bundle never self-flags suppression patterns inside its own source.
- **Tightened `classify_risk_tier()` (`src/batten/evidence.py`):** Restricted adjacent-token joining to within a single delimiter-free word (fixing `docs/i-am-here.md` → `low` while preserving `KeyStore.java` → `critical`), elevated `batten/invariants/` and `.batten/config.json` to `high` risk, and applied configured `risk_tier_overrides` (`critical`, `high`, and `low`).
- **Fixed invariant YAML scalar unquoting (`src/batten/intent.py`):** `_parse_intent_frontmatter()` now strips only matched outer quotes so unquoted `cmd:` verifiers ending in `"` are preserved intact.

## [1.3.0] - 2026-12-12

Hardened CI diff verification, exposed `BATTEN_CHANGESET_FILE` to bound verifiers, accelerated invariant discovery on large repos, added `.batten/config.json` budget overrides, `batten skills report`, and standardized `--json` output.

### Added
- **Diff changeset contract (`BATTEN_CHANGESET_FILE`, `BATTEN_BASE_REF`, `BATTEN_MERGE_BASE`, `BATTEN_HEAD_SHA`):** Bound invariant verifiers now receive a temporary versioned JSON manifest (`schema_version`, `mode`, `base_ref`, `base_sha`, `merge_base_sha`, `head_sha`, `added`, `modified`, `deleted`, `renamed`, `all_changed`) with paths relative to Batten's root (`git diff --relative`), cleaned up automatically after execution. `BATTEN_BASE_REF` and `BATTEN_MERGE_BASE` both export `merge_base_sha`.
- **Lean budget configuration (`.batten/config.json`):** Repositories can explicitly raise or lower `max_active_skills` (default `25`) and `max_skill_meta_chars` (default `8000`) with strict schema validation (rejecting unknown keys, booleans, and non-positive integers).
- **Read-only skill inventory (`batten skills report [--json]`):** Shares the exact discovery model of `check`/`lock`/`pack` to report per-skill metadata size, Git tracked vs. untracked state, external `skills-lock.json` matches, and Batten lock status.
- **Standardized `--json` output:** Added `--json` to `batten check` (including `verifiers_skipped_reason`) and `batten audit` (emitting one valid JSON object to stdout on both pass and fail while preserving exit codes, and rejecting mutually exclusive format flags with exit code `2`).
- **CI & rollout guide:** Added `docs/guides/ci-and-rollout.md` covering required-check rollout, `BATTEN_CHANGESET_FILE` usage, and skill onboarding.

### Changed
- **Fail-closed `--diff` & working-tree changeset resolution:** Disconnected histories (no common merge base with `HEAD`) and failed `git diff` / `git ls-files` calls now fail closed instead of silently returning zero changes, `merge_base..HEAD` is unified across `check_tests_not_weakened` and invariant verifier selection, and unrelated config/context/skill errors no longer skip bound invariant verifiers.
- **Git fast-path discovery (~5–6× faster on large repos):** `check_invariants()` now builds the working-tree file set via `git ls-files -z --cached --others --exclude-standard` with memoized symlink/nested-corpus filtering and `git grep -Ilz --fixed-strings "@batten"` candidate nomination (preserving untracked files and falling back to pruned `os.walk` outside Git).
- **Single-pass invariant loading & hardened serial verifiers:** `run_check_suite()` loads invariants once per run and normalizes `subprocess.TimeoutExpired` / `OSError` verifier failures cleanly.
- **Hardened `shell-guard`, risk-tier classification, and test-file detection:** `builtin:shell-guard` uses token-aware parsing (allowing `git push --force-with-lease` and `rm -rf /tmp/<subpath>` while blocking `git push -f`/`--force`/`+refspec`/`--delete`/`:ref`, global `git -C` bypasses, `git clean -f -d -x`, `prisma db push --force-reset`, and `rm -rf` on absolute/`~`/`$HOME`/`..`/`.git` targets); `classify_risk_tier()` uses whole-token + acronym/alias matching (note: evidence bundles collected under v1.2.1 substring rules for non-sensitive files like `AuthorCard.tsx` may report `risk_tier mismatch` if re-verified under v1.3.0); `_is_test_file()` excludes doc extensions while supporting standard test layouts including `tests.py`, `conftest.py`, `*.e2e-spec.*`, and `*.cy.*`.

## [1.2.1] - 2026-12-11

Real-world dogfooding fixes for third-party skill ecosystems (`npx skills`, Expo, Claude Code) and binary asset scanning.

### Fixed
- **Skip binary files in `batten audit`:** Binary assets (`.png`, `.jpg`, `.pdf`, `.woff2`, or files containing NUL bytes in the first 8 KiB) are no longer decoded as text or falsely flagged with `BATTEN-SEC-005` Unicode errors.
- **External `skills-lock.json` compatibility:** `check_skills_lock()` and `audit` now detect third-party `npx skills` lockfiles (`computedHash`/`skillPath`/`sourceType`) instead of emitting per-skill Batten schema errors or false `BATTEN-SEC-008` capability violations.
- **Official ecosystem `SKILL.md` frontmatter keys:** `version` (used by `expo/skills`) and `disable-model-invocation` (used by Claude Code skills) now emit advisory warnings rather than blocking `batten check` / `batten lock`, while arbitrary unknown keys remain hard errors.
- **Doc-prose `.env` severity separation:** `.env` path mentions inside non-executable Markdown/text/CSV docs now emit advisory `warning` findings instead of blocking `error`s, while executable scripts, hooks, and `~/.ssh` / `.aws/credentials` references remain blocking errors.

## [1.2.0] - 2026-12-11

Tightened executable invariant verification, unified CLI/MCP check and scope semantics, aligned skill lock validation, added monorepo package scoping, and cut static check latency by >2×.

### Added
- **GitHub Action executable invariants (`action.yml`):** Enabled `verify_invariants` (`"true"` default), `output_format` (`"github"` default), Marketplace `branding`, strict boolean input validation, and cross-platform Python 3.10+ detection.
- **Exact Python test resolution & `verify_cwd`:** Bound `file.py::symbol` verifiers now resolve exact AST test definitions (rejecting comments, substring `-k` matches, and ambiguous names) and run via a targeted unittest loader; invariants support an optional repo-contained `verify_cwd` field so monorepo commands never interpolate paths into shells.
- **Monorepo package scoping (`batten init --preset auto --scope <pkg>`):** Validates package directory containment upfront, detects subpackage stacks, generates collision-free package-qualified invariant IDs, and sets `verify_cwd` safely.
- **Directory-scoped `batten context` & shared `run_check_suite()`:** Both CLI and MCP share check orchestration, commit-ref `--diff` validation, unified repo-containment/symlink rules, and full GitHub Actions annotation escaping.

### Changed
- **`batten lock` / `batten check` parity:** `generate_skills_lock()` now delegates directly to `check_skills()` so invalid frontmatter, missing `SKILL.md`, or budget violations (>25 skills / >8,000 chars) fail fast without modifying `.batten/skill-policy.json`.
- **Single-walk `check_invariants`:** Consolidated double `os.walk` traversal with `@functools.lru_cache` glob compilation (~2.2× faster static check on 5,000-file / 50-invariant repos).
- **Stderr-prioritized verifier failure excerpts:** Bound verifier diagnostics preserve stderr errors ahead of stdout filler and display the actual executable invoked.

## [1.1.0] - 2026-12-10

Workplace harness parity, `pre_write` built-in guards, zero-friction onboarding, and a zero-dependency stdio MCP server completing the AAIF Trifecta (`AGENTS.md` + `SKILL.md` + `MCP`).

### Added
- **GitHub Copilot, Windsurf Cascade, AWS Kiro, and JetBrains Junie support:** `batten compile` now emits `.github/hooks/batten.json` (with both `bash` and `powershell` commands), `.windsurf/hooks.json` (with `command` and `powershell`), and `.kiro/hooks/batten.json` with strict ownership protection; `batten init` adds `--with-copilot`, `--with-junie`, and `--all-harnesses`.
- **`pre_write` hook phase & 3 fail-closed built-in guards:** `builtin:secret-guard` (blocks `.env`/private-key file writes and secret token payloads), `builtin:frozen-files <globs...>` (blocks edits to protected paths across POSIX and Windows paths), and `builtin:context-inject` (auto-injects matching active invariants when an agent edits a governed file).
- **`batten mcp` zero-dependency stdio MCP server:** Pure Python 3.10+ stdlib JSON-RPC 2.0 server exposing `batten_context`, `batten_intent_list`, `batten_check`, `batten_audit`, `batten_doctor`, `batten_status`, and `batten_lease`.
- **`batten doctor` & `batten init --preset`:** Single-command workspace/harness health check (`batten doctor [--json]`) and stack-aware scaffolding (`batten init --preset auto|python|node-ts|nestjs-prisma|expo-rn|go|rust`).
- **Expanded security audit & Windows CI:** `batten audit` now scans `.github/hooks/*.json`, `.windsurf/hooks.json`, `.kiro/hooks/*.json`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.windsurf/rules/*.md`, `.kiro/steering/*.md`, and `.junie/guidelines.md`; CI matrix now includes `windows-latest`.

## [1.0.0] - 2026-12-10

First stable release of Batten — zero-dependency Python 3 CLI for repository-owned skill policies, executable invariants, portable safety hooks, and authenticated PR verification.

### Highlights
- **Executable Invariants (`batten/invariants/` & `batten context`):** Scoped Markdown contracts with strict POSIX `applies_to` globs, per-glob rotted-scope detection, `@batten <id>[#<heading>]` anchor validation, multi-node `superseded_by` cycle detection, `--prime` session snapshots, and `--verify-invariants` execution (failing closed on skipped, `@unittest.expectedFailure`, or non-executable targets).
- **Native Multi-Harness Hooks (`hooks.yaml` & `batten compile`):** Single-source hook compiler writing directly into `.claude/settings.json` and `.gemini/settings.json` with per-entry ownership tracking (`_batten_managed_hooks`) that preserves existing settings and manual hooks, plus `.codex/hooks.json`, `.cursor/hooks.json`, and `lefthook.yml`, dispatched by a fail-closed Python runtime (`batten hook`).
- **Closed Skill Policy & Security Audit (`batten lock` & `batten audit`):** Strict 6-key `SKILL.md` validation, deterministic SHA-256 tree hashing with unified symlinked-ancestor rejection, and static security/prompt-injection scanning across skills, native hook settings, and context/invariant docs (with SARIF 2.1.0 and GitHub PR annotations).
- **Authenticated PR Evidence (`batten evidence collect|sign|verify|render`):** Live `commit_sha`, `diff_sha256`, and `risk_tier` recomputation, base-mode dirty-tree and mid-run mutation detection, child-environment key scrubbing, HMAC-SHA256 signing (`batten evidence sign`) with bound `signature_alg`, and exact `name=command` check verification.
- **Portable Skill Packing & Standalone Bundle (`batten pack` & `batten bundle`):** Non-destructive overlap validation, Agent Plugins v1.0 MCP transport enforcement (`stdio`, `streamable-http`, `sse`), RFC 8615 `.well-known/agent-skills/` manifests with deterministic `.tar.gz` archives for resource-bearing skills, and a byte-reproducible single-file `dist/batten` executable.
