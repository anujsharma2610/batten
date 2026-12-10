# 06 — Validator CLI & 60-Second Brownfield Adoption

## 1. Zero-Dependency CLI (`bin/harness`)
Like Charlie Cheever's `./ref-check`, `bin/harness` is a single-file Python 3 standard-library script with **zero external packages**, ensuring identical execution in polyglot repos, local pre-commit hooks, and GitHub Actions.

### Commands
- `bin/harness compile [--hooks-out <dir>]`
  - Compiles `AGENTS.src.md` → `AGENTS.md` (stripping `<!-- ... -->` rationale blocks outside fenced code blocks).
  - Compiles `hooks.yaml` → `.claude/settings.hooks.json`, `.gemini/settings.hooks.json`, `.cursor/hooks.json`, and `lefthook.yml`.
- `bin/harness check [--diff <git-ref>]`
  - Verifies `AGENTS.md` exists, is `<= 120` lines, `< 20 KB`, contains zero unstripped rationale comments, and matches `AGENTS.src.md`.
  - Audits `AGENTS.src.md` rationale comments (`rule_id`, `added`, `model`, `failure`) and reports rules tagged `review_on: model_upgrade`.
  - Validates all `SKILL.md` files under `skills/` and `.agents/skills/` against the strict 6-key `agentskills.io` allowlist, line-1 `---`, naming regex, <25 active skill cap, 8,000-char metadata budget, and zero directory symlinks.
  - Validates `skills-lock.json` (if present) for exact 40-hex commit SHAs, deterministic SHA-256 tree hashes, and declared capability surfaces.
  - Validates `// @ref LLP NNNN(.NNN)*#anchor` comments (if `llp/` exists) against non-tombstoned LLP documents and heading slugs.
  - When `--diff <git-ref>` is passed, runs the `tests-not-weakened` diff gate flagging `.skip`, `.only`, `xit(`, `@pytest.mark.skip`, `@ts-ignore`, `eslint-disable`, and net assertion deletions.
- `bin/harness handoff init --id <ID> --goal <GOAL> --verify <CMD> [--spec <REF>] [--smoke <CMD>]`
  - Generates a clean `.agent/handoff.json` anchored to `git rev-parse --short HEAD` and current branch.
- `bin/harness handoff validate [path]`
  - Validates `.agent/handoff.json` against the `handoff/v1` contract.

## 2. 60-Second Brownfield Adoption
You do not need to restructure an existing repo to adopt Agent Harness:
1. Copy `bin/harness` into `scripts/harness` (or keep it as a git submodule / release binary).
2. Rename your existing `AGENTS.md` to `AGENTS.src.md`, wrap rule rationales in `<!-- ... -->` comments, and run `./scripts/harness compile`.
3. Add `./scripts/harness check --diff origin/main` to CI.
4. Optionally drop in `templates/doc-garden.yml` for weekly human-reviewed pruning PRs and install the 5 deletable adapter skills from `skills/`.
