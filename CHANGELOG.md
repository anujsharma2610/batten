# Changelog

All notable changes to Batten are documented in this file.

## [1.0.0] - 2026-12-10

First stable release of Batten — zero-dependency Python 3 CLI for repository-owned skill policies, executable invariants, portable safety hooks, and authenticated PR verification.

### Highlights
- **Executable Invariants (`batten/invariants/` & `batten context`):** Scoped Markdown contracts with strict POSIX `applies_to` globs, per-glob rotted-scope detection, `@batten <id>[#<heading>]` anchor validation, multi-node `superseded_by` cycle detection, `--prime` session snapshots, and `--verify-invariants` execution (failing closed on skipped, `@unittest.expectedFailure`, or non-executable targets).
- **Native Multi-Harness Hooks (`hooks.yaml` & `batten compile`):** Single-source hook compiler writing directly into `.claude/settings.json` and `.gemini/settings.json` with per-entry ownership tracking (`_batten_managed_hooks`) that preserves existing settings and manual hooks, plus `.codex/hooks.json`, `.cursor/hooks.json`, and `lefthook.yml`, dispatched by a fail-closed Python runtime (`batten hook`).
- **Closed Skill Policy & Security Audit (`batten lock` & `batten audit`):** Strict 6-key `SKILL.md` validation, deterministic SHA-256 tree hashing with unified symlinked-ancestor rejection, and static security/prompt-injection scanning across skills, native hook settings, and context/invariant docs (with SARIF 2.1.0 and GitHub PR annotations).
- **Authenticated PR Evidence (`batten evidence collect|sign|verify|render`):** Live `commit_sha`, `diff_sha256`, and `risk_tier` recomputation, base-mode dirty-tree and mid-run mutation detection, child-environment key scrubbing, HMAC-SHA256 signing (`batten evidence sign`) with bound `signature_alg`, and exact `name=command` check verification.
- **Portable Skill Packing & Standalone Bundle (`batten pack` & `batten bundle`):** Non-destructive overlap validation, Agent Plugins v1.0 MCP transport enforcement (`stdio`, `streamable-http`, `sse`), RFC 8615 `.well-known/agent-skills/` manifests with deterministic `.tar.gz` archives for resource-bearing skills, and a byte-reproducible single-file `dist/batten` executable.
