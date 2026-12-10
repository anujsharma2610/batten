# Batten — Engineering Context

> Universal map for Gemini CLI, OpenAI Codex, Claude Code, Cursor, and T3 Code. Keep under 65 lines.

## Orient First
- Load invariants for the files you plan to edit: `./bin/batten context <paths...>`
- Check active milestone & handoff state: `.agent/CONTINUITY.md`
- Active executable invariants live in `batten/invariants/` (bound via `# @batten <id>` and `verify:` tests).

## Commands
- Compile `AGENTS.md` + 5-target hooks: `./bin/batten compile`
- Lock closed skill inventory: `./bin/batten lock`
- Run deterministic checks + bound invariants: `./bin/batten check --verify-invariants`
- Run static security audit: `./bin/batten audit`
- Rebuild standalone single-file CLI: `./bin/batten bundle`
- Run unit tests (fail-fast): `python3 -m unittest discover -s tests -f`
- Inspect repo inventory: `./bin/batten status`

## Rules
- Never edit `AGENTS.md` directly; edit `AGENTS.src.md` and run `./bin/batten compile`.

- Keep `SKILL.md` top-level YAML frontmatter strictly within the 6 `agentskills.io` keys (`name`, `description`, `license`, `compatibility`, `metadata`, `allowed-tools`) with `---` on line 1.

- Keep `bin/batten` and `src/batten/` strictly Python 3 standard library (`runtime.stdlib-only`).

## Reference Specs
- `spec/00-overview.md` · `spec/01-context-and-intent.md` · `spec/04-skills-and-versioning.md` · `spec/05-portable-hooks-and-security.md`
