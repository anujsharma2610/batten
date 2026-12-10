# Continuity — Batten Self-Hosting Handoff

Keep this file under 60 lines. Every agent (Gemini, Codex, Claude) reads it on session start and updates only the active state before handing off.

## Active Milestone
- **Version:** `1.0.0` (Native Claude/Gemini `settings.json` Hook Registration, HMAC-SHA256 Signed PR Provenance, Full-Payload Skill Archives)
- **Branch:** `main` (local commits; do not `git push` without explicit owner approval)

## Active Invariants (`batten/invariants/`)
- `runtime.stdlib-only` — zero third-party packages in `src/batten/` and `bin/batten`
- `skills.closed-inventory` — every installed skill must be hash-verified in `.batten/skill-policy.json`
- `evidence.fail-closed` — `batten evidence verify` recomputes live `commit_sha`, `diff_sha256`, `risk_tier`, and enforces `producer != verifier`
- `hooks.fail-closed-dispatch` — `batten hook` denies malformed JSON and dangerous shell commands without Bash/`jq`

## Standard Verification Gate
```bash
./bin/batten compile && ./bin/batten lock && ./bin/batten bundle
./dist/batten check --verify-invariants && ./dist/batten audit
python3 -m unittest discover -s tests -v
```

## Multi-Agent Worktree Rules
- Run parallel agents (Gemini + Codex + Claude) in separate Git worktrees (`git worktree add ../batten-<task> -b <task>`).
- Before editing any file, run `./bin/batten context <files...>` to load only the invariants scoped to your change.
- For high/critical changes (security, hooks, policy, evidence), the verifying agent (`--verifier`) must be a different agent/runner than the author (`--producer`).
