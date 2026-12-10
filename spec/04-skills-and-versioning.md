# 04 — Skill Architecture, Cross-Harness Compilation, Versioning & Evals

## 1. Hard Scaling & Discovery Limits
Empirical benchmarks (`SkillsBench`, `arXiv:2602.12670`) and runtime token-budget audits establish hard operational ceilings:
- **Active skill cap:** Keep **< 25 auto-invocable skills** per session (Claude Code truncates Level 1 metadata past 1% of context / 8,000-character fallback).
- **Compact & focused:** Keep each `SKILL.md` to 150–400 lines (< 5,000 tokens), with at most 3 cohesive modules and explicit **applicability boundaries** (when *not* to trigger). Push deep tables into `references/`.
- **Manual/side-effect skills:** Mark deployment, commit, or destructive workflows as manual-only so they consume zero Level 1 discovery budget.
- **Router skills:** Once a domain pack exceeds 6 sibling skills, expose a single entrypoint router skill (e.g., `expo-overview`) that routes to deeper skills or `references/`.

## 2. Strict 6-Key `SKILL.md` Portability Floor
Strict validators (`claude.ai` Cowork and Google ADK Go's `KnownFields(true)`) **hard-fail** on any top-level YAML frontmatter key outside the 6 `agentskills.io` fields:

- `name` (required, 1–64 chars, `^[a-z0-9]+(-[a-z0-9]+)*$`, matches directory name)
- `description` (required, 1–1,024 chars; acts as semantic routing trigger)
- `license` (optional)
- `compatibility` (optional, max 500 chars)
- `metadata` (optional string-to-string map — place `version`, `requires`, and vendor hints here)
- `allowed-tools` (optional, space-separated tool allowlist)

Additional portability rules enforced by `harness check`:
- `---` MUST appear on **line 1** (Gemini CLI silently skips files with leading blank lines or comments).
- **No directory symlinks** inside `.agents/skills/` or `skills/` (Google Antigravity skips directory symlinks; symlinks also create supply-chain hash-bypass risks).

## 3. Single Canonical Source → Compiled Multi-Harness Targets
Author skills once under `src/skills/` + `src/references/` + `src/mcp.json` and compile harness targets deterministically in CI:
- `plugin.json` (`agent-plugins.org` v1.0.0 closed 10-field portable floor)
- `.claude-plugin/plugin.json` + `.mcp.json` (Claude Code)
- `.cursor-plugin/plugin.json` (Cursor — automatically strips `author.url` to satisfy Cursor's strict `additionalProperties: false` schema)
- `gemini-extension.json` (Gemini CLI)
- `.well-known/agent-skills/index.json` (RFC 8615 v0.2.0 SHA-256 discovery manifest)

## 4. Dual Lockfile (`skills-lock.json` — Content + Capability Surface)
Because 36.8% of public skills carry security flaws and 38.8% execute undeclared shell commands (Snyk & SkilLock 2026 audits), `schemas/skills-lock.schema.json` pins **both** cryptographic integrity and behavioral capabilities:
- **Exact commit SHA** (40-hex Git commit, never floating `main`)
- **Deterministic `sha256`** computed over LF-normalized text files in UTF-8 byte-sorted relative path order (forbidding symlinks)
- **Declared `capabilities`**: `{ "shell": bool, "network_hosts": [], "write_paths": [] }` — CI fails if an upgrade silently expands capabilities
- **Install receipt**: Records base hash so upgrades produce a three-way diff and never clobber local user forks.

## 5. Three-Layer Skill Eval Gate
1. **Routing & Boundary Suite (Promptfoo):** Assert `skill-used` on positive prompts and `not-skill-used` on near-miss sibling prompts across Claude Code, Codex, and OpenCode.
2. **Paired Task Efficacy (SkillsBench / `skill-creator`):** Compare `no-skill` vs `v1` vs `v2` (3 repeats, 60/40 train/test split) to guarantee positive pass-rate lift.
3. **Visual / Mobile UI Gate:** Drive deterministic `agent-device` `.ad` workflows → deterministic `DESIGN.md` / AST / accessibility-tree / render-count assertions → calibrated Analyze-then-Judge multi-VLM rubric (FigmaEval pattern, 3 seeds).
