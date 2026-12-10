# 01 — Context, Intent & Anti-Rot Engine

## 1. Dual-Projection `AGENTS.src.md` → `AGENTS.md`

Empirical studies (`arXiv:2602.11988`, `arXiv:2608.11095`) establish two failure modes for context files:
- Auto-generated `/init` files and prose repo overviews hurt task resolution and inflate token cost by +20–23%.
- Human-maintained context files triple in size (+226%) because teams fear deleting rules whose original motivation was forgotten ("Catastrophic Remembering"), while exposing rationale comments to the runtime LLM re-introduces +28.5% bloat.

Because Claude Code natively strips block-level `<!-- ... -->` comments from `CLAUDE.md` while **Codex CLI and Gemini CLI inject them verbatim**, Agent Harness enforces a build-time dual projection:

- **Maintainer source (`AGENTS.src.md`)**: Every behavioral rule is preceded by a structured HTML rationale comment:
  ```markdown
  <!--
  rule_id: r-001 | added: 2026-12-10 | model: opus-4.6 | review_on: model_upgrade
  failure: "agent edited generated OpenAPI client instead of backend schema" (recurred: 3)
  falsified: "avoid touching src/api" (too broad; blocked hook updates)
  -->
  - Never edit `src/api/generated/**` by hand; regenerate via `npm run api:generate`.
  ```
- **Executor projection (`AGENTS.md`)**: Generated deterministically by `harness compile`, which strips all `<!-- ... -->` blocks outside fenced code blocks.

### Hard Budgets (Enforced by `harness check`)
- **Lines:** `<= 120` lines in compiled `AGENTS.md` (soft warning at 100).
- **Size:** `< 20,480` bytes (20 KB) to remain safely below Google Antigravity's 24 KB per-file cap and Codex CLI's 32 KiB combined cap.
- **Zero unstripped comments:** Compiled `AGENTS.md` must contain no `<!--` rationale blocks outside code fences.
- **Cross-harness wiring:**
  - `CLAUDE.md`: 1-line `@AGENTS.md` import (plus Claude-only `.claude/rules/*.md` path-scoped rules if needed).
  - `.gemini/settings.json`: `{ "context": { "fileName": ["AGENTS.md", "GEMINI.md"] } }`.

## 2. Harness Shedding (Model-Upgrade Pruning)
Every rule encodes an assumption about what a model cannot do reliably. On every frontier model upgrade:
1. Run `harness check` to list all rules tagged `review_on: model_upgrade`.
2. Disable candidate rules one at a time on a branch and run your repo's eval/task suite (leave-one-out ablation).
3. Delete only rules whose failure mode no longer reproduces—always keeping a human reviewer in the deletion path.

## 3. Enduring Intent (`llp/`) & Visual Spec (`DESIGN.md`)
- **LLP v2 (`llp/`)**: Store enduring architecture decisions and design rationale in flat, permanently numbered Markdown files (`llp/NNNN(.NNN)*-slug.type.md`) with `Status:` headers (`Draft`, `Review`, `Accepted`, `Active`, `Superseded`, `Tombstoned`) and two symlink overlays (`llp/foundation/` and `llp/current/`). Link non-obvious code back to intent via one-line comments:
  `// @ref LLP 0004#navigation-semantics — Modal sheets never replace stack root`
- **`DESIGN.md`**: Maintain a repo-root `DESIGN.md` (W3C DTCG YAML tokens + Markdown rationale) validated by `npx @google/design.md lint`.
- **Slice-Scoped Deltas (`changes/<slug>/`)**: Skip specs for <2-hour bug fixes. For multi-file features, create a lightweight delta folder (`proposal.md`, `tasks.md`, `spec-delta.md`), freeze it during implementation, and merge/archive it in the same PR.

## 4. Automated Doc-Gardening
- **Every PR (zero LLM cost):** `harness check` validates `AGENTS.md` parity, budgets, rationale metadata, and `@ref` anchors.
- **Weekly (human-reviewed PR):** Run `templates/doc-garden.yml` to detect dead paths, merge duplicate rules, and propose safe deletions.
