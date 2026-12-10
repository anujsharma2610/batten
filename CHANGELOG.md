# Changelog

All notable changes to Batten are documented in this file.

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
