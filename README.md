# Batten

> **Write a repository rule once, inject it only for matching files, and prove its bound test ran in CI — across every coding agent.**

Batten is a zero-dependency Python 3 CLI that turns fragile `AGENTS.md` prose into **executable invariants** and gives any repository one offline governance and verification layer across **Claude Code**, **GitHub Copilot**, **OpenAI Codex**, **Gemini CLI**, **Cursor**, **Windsurf**, **AWS Kiro**, **JetBrains Junie**, **Cline/OpenCode**, and **T3 Code**.

## The Core Loop: Executable Invariants

1. **Write the rule once** under `batten/invariants/<domain>/<slug>.md` with `applies_to:` file globs and `verify:` test targets.
2. **Orient agents on demand:** Before editing, any agent runs `batten context <path>` (or calls `batten mcp`) and loads *only* the invariants governing those files — no 500-line root `AGENTS.md` bloat.
3. **Prove it in CI:** `batten check --verify-invariants` validates that globs haven't rotted, `@batten` anchors resolve, and every bound test actually executed and passed (skipped tests fail closed).

```bash
$ batten context src/batten/evidence.py
# Batten Context (src/batten/evidence.py)

## `evidence.fail-closed` (`batten/invariants/evidence/fail-closed.md`)
`batten evidence verify` must recompute live `commit_sha`, `diff_sha256`, and `risk_tier`...
- **Applies to:** `src/batten/evidence.py`
- **Verify:** `tests/test_batten.py::test_evidence_fail_closed_provenance_checks`
```

## Supporting Governance Layers

- **Write-once safety hooks (`hooks.yaml`):** Define `pre_shell`, `pre_write`, `post_edit`, and `pre_stop` guardrails once (including built-in `shell-guard`, `secret-guard`, `frozen-files`, and `context-inject`) and compile into `.claude/settings.json`, `.gemini/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `.github/hooks/batten.json`, `.windsurf/hooks.json`, `.kiro/hooks/batten.json`, and `lefthook.yml`.
- **Closed skill lockfile & security audit:** Pin every installed skill by SHA-256 tree hash (`.batten/skill-policy.json`) and scan skills, native hook configs, and docs for prompt injection, hidden Unicode, and unsafe shell commands (SARIF 2.1.0 & GitHub PR annotations).
- **Tamper-evident PR evidence & worktree leases:** Verify live Git diffs, risk tiers, and HMAC-SHA256 signed CI check results (`batten evidence collect|sign|verify`), and coordinate shared local resources across parallel Git worktrees (`batten lease`).
- **Zero runtime dependencies:** Runs on Python 3.10+ standard library alone — or as a single standalone executable (`dist/batten`). No server, no database, no API keys.

## Requirements

- **Python 3.10+** (standard library only)
- **Git** (optional for basic checks; required for `--diff`, PR evidence, and worktree leases)
- **Building wheels from source (optional):** `setuptools>=77.0`

## Installation

```bash
# Run directly with uvx (no install required)
uvx batten --help

# Or install from PyPI
pip install batten

# Or use the zero-install single-file executable
python3 dist/batten --help
```

## 2-Minute Quickstart

```bash
# 1. Initialize AGENTS.src.md, harness pointers, and optional stack preset
batten init --preset auto

# 2. Add your first executable invariant
batten intent new auth.rotate-token \
  --applies "src/auth/**/*.py" \
  --verify "tests/test_auth.py::test_rotate" \
  --summary "Refresh tokens must rotate on every use." \
  --status active

# 3. Lock installed skills and compile AGENTS.md + native agent hooks
batten lock && batten compile

# 4. Run all deterministic checks, bound invariant tests, and security audit
batten check --verify-invariants && batten audit
```

### Add to GitHub Actions

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: anujsharma2610/batten@v1.2.0
  with:
    diff_base: origin/main
    verify_invariants: "true"
```

## Documentation

| Guide | What You'll Find |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | 5-minute walkthrough: `init`, first invariant, `hooks.yaml`, `lock`, `compile`, and `check`. |
| **[Multi-Agent & CI Workflow](docs/guides/multi-agent-workflow.md)** | Daily loop across Claude, Codex, Gemini, and Cursor; worktree leases; advisory → enforcing CI; process-isolated signed PR evidence. |
| **[CLI & Config Reference](docs/reference/cli.md)** | Every command, flag, `hooks.yaml` / invariant schema, `pre-commit`, and GitHub Actions setup. |
| **[Architecture & Design](docs/explanation/architecture.md)** | Why advisory docs and deterministic enforcement are split, per-entry hook ownership, and evidence trust boundaries. |
| **[Changelog](CHANGELOG.md)** | Release history and v1.0.0 highlights. |

## Command Overview

| Command | Purpose |
| :--- | :--- |
| `batten init [--preset auto] [--all-harnesses]` | Scaffold `AGENTS.src.md`, harness pointers (Claude, Gemini, Copilot, Junie), and starter presets |
| `batten doctor [--json]` | Check Python/Git, `AGENTS.md` drift, compiled hook targets, invariants, skill lockfile, and leases |
| `batten mcp` | Run zero-dependency stdio MCP server exposing `context`, `check`, `audit`, `doctor`, and `lease` |
| `batten context [paths...] [--prime] [--diff <ref>] [--json]` | Load only invariants matching target files (or a `--prime` session snapshot) |
| `batten intent list\|new\|supersede` | Manage semantic `domain.slug` invariants under `batten/invariants/` |
| `batten compile` | Compile `AGENTS.src.md` and `hooks.yaml` across Claude, Copilot, Codex, Gemini, Cursor, Windsurf, Kiro, Lefthook |
| `batten lock` | Pin installed skills into closed-inventory `.batten/skill-policy.json` |
| `batten check [--verify-invariants] [--diff <ref>]` | Run all deterministic checks, bound invariant tests, and tests-not-weakened |
| `batten audit [--sarif] [--output-format github]` | Static security & prompt-injection scan across skills, native hooks, and docs |
| `batten hook --adapter <harness> <phase>` | Fail-closed stdlib Python hook dispatcher (`shell-guard`, `secret-guard`, `frozen-files`, `context-inject`) |
| `batten evidence collect\|sign\|verify\|render` | Process-isolated, HMAC-SHA256 signed PR evidence bundles |
| `batten pack [--out dist]` | Compile portable skill packs & RFC 8615 `.well-known/agent-skills/` (`.tar.gz` for resource-bearing skills) |
| `batten bundle [--out dist/batten]` | Build a byte-reproducible single-file Python 3 executable |
| `batten status` / `shed` / `lease` / `run` / `eval-gate` / `handoff` | Repo inventory, model-upgrade rule pruning, worktree leases, silent runner, and handoff checks |

## Works With Your Existing Stack

Batten interoperates with open ecosystem standards without vendor lock-in: **`AGENTS.md`**, **`SKILL.md`** (`agentskills.io` / `skills.sh`), **Agent Plugins v1.0**, **RFC 8615 `/.well-known/agent-skills/`**, **`pre-commit`**, **GitHub Actions** (`action.yml` + SARIF 2.1.0), and optional **`DESIGN.md`** or **`llp/`** corpora.

## License

MIT
