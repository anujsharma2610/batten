# Getting Started with Batten

Get Batten running in any repository in under 5 minutes. You only need **Python 3.9+** (no third-party dependencies, no server, no API keys — works out of the box with macOS `/usr/bin/python3`).

## 1. Install or Run Batten

Choose whichever invocation fits your team:

```bash
# Option A: Run directly with uvx (no install required)
uvx batten --help

# Option B: Install from PyPI
pip install batten

# Option C: Vendor the single-file standalone executable in your repo (e.g. bin/batten)
python3 dist/batten --help
```

## 2. Initialize Your Repository

From your repository root:

```bash
batten init --preset auto --all-harnesses
```

What this scaffolds (without overwriting existing files):
- `AGENTS.src.md` → compiled into `AGENTS.md` (concise <100-line map read by Codex, Cursor, and T3 Code).
- `CLAUDE.md` (`@AGENTS.md` pointer), `.gemini/settings.json`, `.github/copilot-instructions.md`, and `.junie/guidelines.md`.
- `hooks.yaml` with `builtin:shell-guard`, `builtin:secret-guard`, and `batten check` stop hooks.
- A starter draft invariant under `batten/invariants/` tailored to your detected stack (`python`, `node-ts`, `nestjs-prisma`, `expo-rn`, `go`, or `rust`).

For a monorepo subpackage, pass `--scope`:

```bash
batten init --preset auto --scope apps/mobile
```

## 3. Add Your First Executable Invariant

Turn a critical rule into a contract bound to a real test or command:

```bash
batten intent new auth.rotate-token \
  --applies "src/auth/**/*.py" \
  --verify "tests/test_auth.py::test_rotate" \
  --summary "Refresh tokens must rotate on every use." \
  --status active
```

This creates `batten/invariants/auth/rotate-token.md`. If your `verify:` command calls a helper script, declare `--verify-dep scripts/check_auth.py` so edits to that helper automatically re-run the verifier and trigger `verifier-modified` review warnings.

Optionally anchor code directly to the invariant:

```python
# @batten auth.rotate-token
def refresh_session(token: str) -> str:
    ...
```

When an agent (or developer) is about to edit `src/auth/session.py`, they load *only* the governing rules:

```bash
batten context src/auth/session.py
```

## 4. Compile Hooks & Native Path-Scoped Rules

To also emit native path-scoped rules for Cursor, Claude Code, GitHub Copilot, and Kiro, add `rule_targets` to `.batten/config.json`:

```json
{
  "rule_targets": ["cursor", "claude", "copilot", "kiro"]
}
```

Then lock any installed skills and compile everything in one step:

```bash
batten lock && batten compile
```

What `batten compile` writes:
- `AGENTS.md` (human-only rationale comments stripped from `AGENTS.src.md`)
- Native hooks across all targets in `hooks.yaml` (`.claude/settings.json` and `.gemini/settings.json` merge Batten's entries per-entry while preserving your other settings and manual hooks; `.codex/hooks.json`, `.cursor/hooks.json`, `.github/hooks/batten.json`, `.windsurf/hooks.json`, `.kiro/hooks/batten.json`, and `lefthook.yml`)
- Native path-scoped rules in `.cursor/rules/batten-*.mdc`, `.claude/rules/batten-*.md`, `.github/instructions/batten-*.instructions.md`, and `.kiro/steering/batten-*.md`

## 5. Run Doctor, Check, and Audit

```bash
batten doctor
batten check --verify-invariants
batten audit
```

If all three exit `0`, your workspace wiring, invariants, bound tests, compiled rules, skill lockfile, and security checks are green.

## Troubleshooting Common First-Run Issues

- **`Python 3.9+ required`:** Batten requires Python 3.9 or newer (macOS system `/usr/bin/python3` 3.9.6 is supported). If your environment defaults to Python 3.8 or older, run with Homebrew Python (`/opt/homebrew/bin/python3`) or `uvx batten`.
- **`Refusing to overwrite hand-authored hook file`:** Batten never clobbers hand-written hook configs that lack `_generated_by: "batten"` (or `_batten_managed_hooks` in `.claude/settings.json` / `.gemini/settings.json`). Either migrate those rules into `hooks.yaml` or remove that target from `hooks.yaml`.
- **`exceeds hard budget of 25` skills:** Run `batten skills report` to see every discovered skill and its metadata size, then raise `max_active_skills` / `max_skill_meta_chars` in `.batten/config.json` if intentional.
- **`invalid --diff ref: no common merge base` in CI:** Set `fetch-depth: 0` on `actions/checkout@v4` so Git has the merge-base history.

## Next Steps

- Deep dive into invariants, `verify_deps`, and scoped rules: [Executable Invariants & Scoped Rules](guides/invariants-and-rules.md)
- Review the safety hook matrix and audit rules: [Hooks, Security & Threat Model](guides/hooks-and-security.md)
- Wire up `batten mcp` for AI agents: [Agent & MCP Integration](guides/agent-integration.md)
- Roll out required CI checks: [CI & Rollout Guide](guides/ci-and-rollout.md)
