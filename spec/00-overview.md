# 00 — Overview & Design Principles

## Purpose
Agent Harness is a **composable, zero-daemon engineering standard** for working with AI coding agents across Claude Code, OpenAI Codex CLI, Gemini CLI, Cursor, and Google Antigravity.

It does **not** reinvent existing open standards. Instead, it defines how they compose cleanly in a real repository and supplies a single zero-dependency CLI (`bin/harness`) to compile and enforce the contract.

## Standards Composition Stack

| Layer | Upstream Standard | Agent Harness Addition |
| :--- | :--- | :--- |
| **Repo Entrypoint** | `AGENTS.md` (AAIF) | Dual-projection `AGENTS.src.md` with executor-stripped rationale comments + strict ≤120-line / <20 KB budget |
| **Intent & Traceability** | LLP v2 (`ccheever/llp`) | Integrated `@ref` anchor verification + slice-scoped OpenSpec-style change deltas |
| **Visual Identity** | `DESIGN.md` (Google Labs) | Wired into Tier 0/2 CI and Clean-Context Evaluator visual rubrics |
| **Procedural Skills** | `SKILL.md` (`agentskills.io`, AAIF) | Strict 6-key frontmatter lint, <25 active skill budget, compiled multi-harness targets, dual Content + Capability lockfile |
| **Tool & Hook Runtime** | `MCP` (AAIF), `agent-plugins.org` | Single `hooks.yaml` IR compiled to Claude Code, Gemini CLI, Cursor, and Lefthook via `adapter.sh` |
| **Execution & QA** | Git worktrees + CI | Zero-chat worktree isolation, ~300-token `.agent/handoff.json`, 4-tier verification pyramid, Clean Evaluator JSON contract |

## Five Non-Negotiable Principles
1. **Zero-Chat Isolation by Default:** Prefer single-threaded writes in isolated Git worktrees + PR merge gates over inter-agent message buses.
2. **Mechanical Enforcement Over Prose:** If a rule cannot have exceptions, enforce it in a hook, architectural linter, or CI gate—never rely solely on `AGENTS.md`.
3. **Every Rule Must Earn Its Tokens:** Every instruction in `AGENTS.src.md` carries outcome-grounded provenance so obsolete rules can be safely pruned ("harness shedding") on model upgrades.
4. **Skeptical Verification with an Honest Escape Hatch:** Never let a generator grade its own work, and always allow an explicit `ESCALATE_IMPOSSIBLE_SPEC` exit to eliminate reward hacking.
5. **Single Canonical Source, Zero Lock-In:** Author context, skills, and hooks once in plain repo files and compile thin adapters for each harness.
