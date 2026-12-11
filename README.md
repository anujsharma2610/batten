# Batten

> **Write a repository rule once, compile it to every coding agent's native rules & hooks, and prove its bound test ran in CI.**

Batten is a zero-dependency Python 3 CLI that turns fragile `AGENTS.md` prose into **executable invariants**, **native path-scoped agent rules**, and **fail-closed safety hooks** — across **Claude Code**, **GitHub Copilot**, **OpenAI Codex**, **Gemini CLI**, **Cursor**, **Windsurf**, **AWS Kiro**, **JetBrains Junie**, **Cline/OpenCode**, and **T3 Code**.

## The Core Loop

1. **Write the rule once** under `batten/invariants/<domain>/<slug>.md` with `applies_to:` file globs, `verify:` test targets, and optional `verify_deps:`.
2. **Deliver it natively to every agent:** Compile active invariants into native path-scoped rules (`batten compile --rules all`) for Cursor (`.cursor/rules/`), Claude Code (`.claude/rules/`), GitHub Copilot (`.github/instructions/`), and Kiro (`.kiro/steering/`) — or query on demand via `batten context <path>` and `batten mcp`.
3. **Prove it in CI:** `batten check --verify-invariants` verifies that globs haven't rotted, `@batten` anchors resolve, compiled rules haven't drifted, bound tests executed and passed (skipped tests fail closed), and flags any `verifier-modified` tampering.

```bash
$ batten context src/batten/evidence.py
# Batten Context (src/batten/evidence.py)

## `evidence.fail-closed` (`batten/invariants/evidence/fail-closed.md`)
`batten evidence verify` must recompute live `commit_sha`, `diff_sha256`, and `risk_tier`...
- **Applies to:** `src/batten/evidence.py`
- **Verify:** `tests/test_batten.py::test_evidence_fail_closed_provenance_checks`
```

## Governance Layers

- **Executable invariants & anti-tamper (`batten/invariants/`):** Glob-scoped contracts bound to real tests/commands with `BATTEN_CHANGESET_FILE`, `verify_cwd` monorepo scoping, `verify_deps` helper tracking, `verifier-modified` tamper detection, and structured `--json` findings + per-verifier telemetry.
- **Native path-scoped rule compilation (`batten compile --rules`):** Compiles active invariants into Cursor `.mdc`, Claude `.claude/rules/*.md`, Copilot `.github/instructions/*.instructions.md`, and Kiro `.kiro/steering/*.md` with ownership markers, stale-file pruning, and drift checks in `check` & `doctor`.
- **Write-once safety hooks (`hooks.yaml`):** Define `pre_shell`, `pre_write`, `post_edit`, and `pre_stop` guardrails once — including a recursive, quote-aware `builtin:shell-guard`, `builtin:secret-guard`, `builtin:frozen-files`, and `builtin:context-inject` — and compile into 8 native targets (`.claude/settings.json`, `.gemini/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `.github/hooks/batten.json`, `.windsurf/hooks.json`, `.kiro/hooks/batten.json`, and `lefthook.yml`).
- **Closed skill lockfile & static security audit:** Pin every installed skill by SHA-256 tree hash (`.batten/skill-policy.json`), configure explicit budgets in `.batten/config.json`, and scan skills, native hooks, and instruction/rule docs for prompt injection, hidden Unicode, disguised binaries, and pipe-to-shell commands (SARIF 2.1.0, JSON, & GitHub PR annotations).
- **Tamper-evident PR evidence & worktree leases:** Verify live Git diffs, configurable risk tiers, and HMAC-SHA256 signed CI check results (`batten evidence collect|sign|verify`), and coordinate shared local resources across parallel Git worktrees (`batten lease`).
- **Zero runtime dependencies:** Runs on Python 3.10+ standard library alone — or as a single byte-reproducible standalone executable (`dist/batten`). No server, no database, no API keys.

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

# Or vendor the zero-install single-file executable
python3 dist/batten --help
```

## 2-Minute Quickstart

```bash
# 1. Initialize AGENTS.src.md, harness pointers, hooks.yaml, and stack preset
batten init --preset auto --all-harnesses

# 2. Add your first executable invariant
batten intent new auth.rotate-token \
  --applies "src/auth/**/*.py" \
  --verify "tests/test_auth.py::test_rotate" \
  --summary "Refresh tokens must rotate on every use." \
  --status active

# 3. Lock installed skills and compile AGENTS.md + native hooks + path-scoped rules
batten lock && batten compile --rules all

# 4. Run workspace health check, deterministic checks + bound tests, and security audit
batten doctor
batten check --verify-invariants
batten audit
```

### Add to GitHub Actions

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: anujsharma2610/batten@v1.4.0
  with:
    diff_base: origin/main
    verify_invariants: "true"
```

### For AI Agents & MCP Clients

Batten ships a machine-scannable quick reference in **[`llms.txt`](llms.txt)**, structured `--json` output on `check`, `audit`, `doctor`, `context`, `status`, and `skills report`, and a zero-dependency stdio MCP server (`batten mcp`). See **[Agent & MCP Integration](docs/guides/agent-integration.md)** for Claude Code, Cursor, Codex, and Windsurf setup snippets.

## Documentation

| Guide | Audience | What You'll Find |
| :--- | :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Humans | 5-minute walkthrough: `init`, first invariant, `hooks.yaml`, `compile --rules`, `doctor`, and troubleshooting. |
| **[Executable Invariants & Scoped Rules](docs/guides/invariants-and-rules.md)** | Humans & Agents | Writing invariants, `verify_deps` & `verifier-modified`, monorepo `verify_cwd`, and Cursor/Claude/Copilot/Kiro rule compilation. |
| **[Hooks, Security & Threat Model](docs/guides/hooks-and-security.md)** | Humans & Security | `hooks.yaml`, recursive `shell-guard` matrix, `secret-guard`, `frozen-files`, `batten audit` rules, and skill lockfiles. |
| **[Agent & MCP Integration](docs/guides/agent-integration.md)** | AI Agents & Tooling | `batten mcp` configs, autonomous agent session loop, and exact `--json` / `BATTEN_CHANGESET_FILE` schemas. |
| **[CI & Rollout Guide](docs/guides/ci-and-rollout.md)** | Tech Leads & DevOps | Required CI checks, `BATTEN_CHANGESET_FILE` diff verifiers, and onboarding skill-heavy repositories. |
| **[Multi-Agent & Worktree Workflow](docs/guides/multi-agent-workflow.md)** | Teams | Running Claude, Codex, Gemini, and Cursor together, worktree leases, signed PR evidence, and rule shedding. |
| **[CLI & Config Reference](docs/reference/cli.md)** | Everyone | Every command, flag, `.batten/config.json` key, `hooks.yaml`, invariant schema, `pre-commit`, and GitHub Actions. |
| **[Architecture & Design](docs/explanation/architecture.md)** | Maintainers | Advisory vs. deterministic split, per-entry ownership, and evidence trust boundaries. |
| **[`llms.txt`](llms.txt)** | AI Agents | Compact, token-efficient command and schema index for coding agents. |
| **[Changelog](CHANGELOG.md)** | Everyone | Full release history through `v1.4.0`. |

## Command Overview

| Command | Purpose |
| :--- | :--- |
| `batten init [--preset auto] [--scope <pkg>] [--all-harnesses]` | Scaffold `AGENTS.src.md`, harness pointers, starter hooks, and stack invariants |
| `batten doctor [--json]` | Check Python/Git, `.batten/config.json`, `AGENTS.md`, hooks, scoped rules, invariants, skills, and leases |
| `batten mcp` | Run zero-dependency stdio MCP server exposing `context`, `check`, `audit`, `doctor`, `status`, and `lease` |
| `batten context [paths...] [--prime] [--diff <ref>] [--json]` | Load only invariants matching target files (or a `--prime` session snapshot) |
| `batten intent list\|new\|supersede` | Manage semantic `domain.slug` invariants (`--applies`, `--verify`, `--verify-dep`, `--verify-cwd`) |
| `batten compile [--rules [all\|targets]]` | Compile `AGENTS.src.md`, 8-target `hooks.yaml`, and native path-scoped rules |
| `batten lock` / `batten skills report [--json]` | Pin installed skills into `.batten/skill-policy.json` and audit skill inventory/budgets |
| `batten check [--verify-invariants] [--diff <ref>] [--json]` | Run deterministic checks, bound invariant tests, `verifier-modified`, and tests-not-weakened |
| `batten audit [--sarif] [--json] [--output-format github]` | Static security & prompt-injection scan across skills, hooks, and instruction/rule docs |
| `batten hook --adapter <harness> <phase>` | Fail-closed stdlib Python hook dispatcher (`shell-guard`, `secret-guard`, `frozen-files`, `context-inject`) |
| `batten evidence collect\|sign\|verify\|render` | Process-isolated, HMAC-SHA256 signed PR evidence bundles |
| `batten pack [--out dist]` / `batten bundle [--out dist/batten]` | Compile portable skill packs (`.well-known`) or a single-file standalone CLI |
| `batten status` / `shed` / `lease` / `run` / `eval-gate` / `handoff` | Repo inventory, rule shedding, worktree leases, silent runner, evaluator gate, and handoff validation |

## Works With Your Existing Stack

Batten interoperates with open ecosystem standards without vendor lock-in: **`AGENTS.md`**, **`SKILL.md`** (`agentskills.io` / `skills.sh`), **MCP (`stdio`)**, **Agent Plugins v1.0**, **RFC 8615 `/.well-known/agent-skills/`**, **`pre-commit`**, **GitHub Actions** (`action.yml` + SARIF 2.1.0), and optional **`DESIGN.md`** or **`llp/`** corpora.

## License

MIT
