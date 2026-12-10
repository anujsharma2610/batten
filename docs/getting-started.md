# Getting Started with Batten

Get Batten running in any repository in under 5 minutes. You only need **Python 3.10+** (no third-party dependencies, no server, no API keys).

## 1. Install or Run Batten

Choose one of three ways to invoke `batten`:

```bash
# Option A: Run directly with uvx or install from PyPI
uvx batten --help
# or: pip install batten

# Option B: Drop the standalone single-file executable into your repo
python3 dist/batten --help

# Option C: Run from a local checkout
./bin/batten --help
```

## 2. Initialize Your Repository

From your repository root:

```bash
batten init
```

This scaffolds four lightweight files:
- `AGENTS.src.md` — your concise (<100-line) source instruction map.
- `AGENTS.md` — compiled from `AGENTS.src.md` (read by Codex, Cursor, and T3 Code).
- `CLAUDE.md` — a 1-line `@AGENTS.md` pointer for Claude Code.
- `.gemini/settings.json` — tells Gemini CLI to load `AGENTS.md` and `GEMINI.md`.

Edit `AGENTS.src.md` to include only your build/test commands, top-level directory map, and pointers to deeper docs.

## 3. Add Your First Executable Invariant

Instead of burying critical rules in prose, turn them into contracts bound to real tests:

```bash
batten intent new auth.rotate-token \
  --applies "src/auth/**/*.py" \
  --verify "tests/test_auth.py::test_rotate" \
  --summary "Refresh tokens must rotate on every use." \
  --status active
```

This creates `batten/invariants/auth/rotate-token.md`. You can optionally link code directly to it with a comment:

```python
# @batten auth.rotate-token
def refresh_session(token: str) -> str:
    ...
```

When an agent (or developer) is about to edit `src/auth/session.py`, they load *only* the rules that apply to that file:

```bash
batten context src/auth/session.py
```

## 4. Add Portable Safety Hooks

Create `hooks.yaml` at your repository root so dangerous commands are blocked deterministically across Claude Code, Codex, Gemini CLI, and Cursor:

```yaml
version: 1
hooks:
  - id: block-dangerous-shell
    phase: pre_shell
    command: builtin:shell-guard
    fail_closed: true
    targets: [claude, codex, gemini, cursor]

  - id: batten-check
    phase: pre_stop
    command: batten check
    fail_closed: false
    targets: [claude, codex, gemini, cursor]
```

Now lock any installed skills and compile your configs:

```bash
batten lock && batten compile
```

What `batten compile` writes:
- `AGENTS.md` (stripped of human-only rationale comments from `AGENTS.src.md`)
- `.claude/settings.json` and `.gemini/settings.json` (merges Batten's hook entries per-entry while preserving your existing settings and any manual hooks)
- `.codex/hooks.json` and `.cursor/hooks.json`
- `lefthook.yml` (if any hook targets `git`)

## 5. Run the Verification Gate

```bash
batten check --verify-invariants
batten audit
```

If both exit `0`, your repository's invariants, bound tests, skill hashes, `AGENTS.md` sync, and security checks are all green.

## Next Steps

- Set up multi-agent workflows, worktrees, and CI PR evidence in [Multi-Agent & CI Workflow](guides/multi-agent-workflow.md).
- Look up every command, flag, and file schema in the [CLI & Config Reference](reference/cli.md).
