---
name: batten-delta-plan
description: Create a lightweight, slice-scoped change delta folder (proposal, tasks, spec-delta) and .agent/handoff.json for multi-file features before coding. Do not use for localized bug fixes under 2 hours or single-file refactors.
license: MIT
metadata:
  version: "1.0.0"
  harness_spec: "01,02"
allowed-tools: Read Write Edit Glob Grep Bash(python3 ./bin/harness:*)
---
# Harness Delta Plan

Prevent waterfall spec bloat while preserving clear acceptance criteria on multi-file features.

## Applicability Boundary
- Skip this skill for localized < 2-hour bug fixes or single-file edits.
- Use when a change spans multiple modules, API/schema boundaries, or multiple context resets.

## Steps
1. Create `changes/<slug>/` with three concise files:
   - `proposal.md`: Goal, non-goals, and affected boundaries (<= 40 lines).
   - `tasks.md`: Ordered atomic tasks (`T-01`, `T-02`...) with one executable verification command per task.
   - `spec-delta.md`: Exact behavioral or schema invariants added/modified.
2. Initialize `.agent/handoff.json` with `./bin/harness handoff init` pointing to `T-01`.
3. Freeze `changes/<slug>/` during implementation; archive or fold settled invariants into `llp/` in the same PR.
