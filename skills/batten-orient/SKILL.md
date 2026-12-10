---
name: batten-orient
description: Orient cleanly at session start or after context reset by reading AGENTS.md, .agent/handoff.json, llp/foundation, llp/current, and DESIGN.md without scanning the full repo. Do not use for writing code or editing specs.
license: MIT
metadata:
  version: "1.0.0"
  harness_spec: "01,02"
allowed-tools: Read Glob Grep Bash(git status:*) Bash(git log:*)
---
# Harness Orient

Fast, low-token orientation at session start or after `/clear`.

## Steps
1. Read `AGENTS.md` (repo entrypoint and commands).
2. If `.agent/handoff.json` exists, read it first and verify `base_sha` matches `git rev-parse --short HEAD`.
3. If `llp/foundation/` or `llp/current/` exists, skim only those symlinked docs—never the entire `llp/` archive.
4. If `DESIGN.md` exists and the task touches UI, read its token tables and section 10 (Do's and Don'ts).
5. Run `git status --short` and `git log --oneline -5`.
6. Report in <= 6 bullets: active task ID, target files, falsified approaches to avoid, and the exact verification command to run.
