# Architecture & Design Principles

Batten is built around four engineering decisions distilled from production multi-agent workflows.

## 1. Separate Advisory Guidance from Deterministic Enforcement

Instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`) are **non-deterministic**: models read them and usually follow them, but cannot guarantee 100% compliance.

Batten enforces a strict boundary:
- **Advisory layer:** Short `AGENTS.md` map (<100 lines) + progressive-disclosure `skills/<name>/SKILL.md` playbooks + scoped `batten context` output.
- **Deterministic layer:** `hooks.yaml` compiled into native harness hooks, closed-inventory SHA-256 skill locks, bound `verify:` invariant tests, and fail-closed CI checks.

If a rule cannot have exceptions (blocking `rm -rf /`, `git reset --hard`, or `prisma migrate reset`), it belongs in `hooks.yaml` or `batten/invariants/`—never only in prose.

## 2. Progressive Disclosure Over Monolithic Manuals

Large root instruction files crowd out task context, rot silently, and cannot be mechanically verified.

Batten replaces monolithic manuals with:
- `AGENTS.src.md` → compiled to a lean `AGENTS.md` map.
- `batten/invariants/<domain>/<slug>.md` → small, self-contained contracts scoped by strict POSIX `applies_to` globs (`*` stays in one directory; `**` crosses directories).
- `batten context <files...>` → loads only the invariants relevant to the files being edited, while `batten check` catches rotted globs (0 matching files), broken `@batten` anchors, superseded-invariant references, and deleted/skipped bound tests.

## 3. Safe Per-Entry Ownership & Fail-Closed Defaults

A governance tool must never break a team's existing setup or fail open when something looks wrong:
- **Per-entry hook ownership:** In shared project settings files (`.claude/settings.json`, `.gemini/settings.json`), Batten records the exact command strings it owns in `_batten_managed_hooks`. Recompiling, emptying, or deleting `hooks.yaml` removes only Batten's entries and preserves other settings (such as Gemini's `context`) and any manual hooks added by developers.
- **Non-destructive staging:** `batten pack` runs a complete read-only validation and overlap check before writing or deleting anything, and `batten lock` refuses to overwrite `.batten/skill-policy.json` if any skill fails validation.
- **Consistent symlink rejection:** `check`, `lock`, and `pack` share one `has_symlink_ancestor` validator so symlinked skill trees or ancestors are rejected identically everywhere.

## 4. Trust Boundaries in PR Verification

Self-reported test results cannot govern high-risk changes:
- **Live recomputation:** `batten evidence verify` recomputes `commit_sha`, `diff_sha256`, and `risk_tier` directly from the live Git repository and rejects dirty working trees in base mode.
- **Mid-run mutation detection:** `batten evidence collect` hashes both the committed diff and working tree before and after running checks, marking any mutation during check execution as `needs_review`.
- **Signing-key isolation:** Check subprocesses receive a scrubbed environment with signing keys stripped, and `batten evidence sign` lets CI separate untrusted PR check execution (no secrets) from authenticated HMAC-SHA256 signing (trusted step).
- **Zero third-party runtime dependencies:** Every command runs on Python 3.10+ stdlib alone, and `batten bundle` compiles the entire CLI into a single, byte-reproducible executable (`dist/batten`).
