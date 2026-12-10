# 02 — Execution Topology & Minimal Handoff Protocol

## 1. The 4-Tier Escalation Ladder

Empirical scaling studies (`arXiv:2512.08296v3`, `arXiv:2604.02460`) demonstrate that free-form peer messaging between coding agents adds 263%–515% token overhead and degrades accuracy on stateful coding benchmarks. Agent Harness enforces a strict escalation ladder:

| Tier | Topology | Synchronization | When to Use |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Default)** | Single-threaded agent / Ralph fresh-context loop | Git commits + fast local CI | Tightly coupled features, core refactors, schema migrations, sequential debugging |
| **Tier 2 (Parallel)** | $N$ isolated Git worktrees | PR-per-task + CI merge queue (zero peer chat) | Independent features, separate screens, disjoint backend endpoints |
| **Tier 3 (Quality)** | Generator → Clean-Context Skeptical Evaluator | Read-only diff + spec + live runtime evidence (zero shared chat) | Non-trivial production PRs, UI craft verification, security-sensitive changes |
| **Tier 4 (Specialized)** | Standalone Task DAG + Hardware Leases | Dolt/SQLite dependency graph (e.g., Beads) + OS/CLI resource locks | Multi-day cross-branch dependency graphs or shared local hardware (iOS Simulators, Metro ports) |

**Explicit Anti-Pattern:** Do **not** coordinate concurrent write-agents via shared-directory Markdown inboxes (`inbox.md`) or overlapping checkouts. Use isolated Git worktrees (`git worktree add`) so writes remain single-threaded per branch.

## 2. Minimal Session Handoff Schema (`.agent/handoff.json`)

When resetting context (`/clear`), resuming a multi-day task, or iterating a Ralph loop, agents persist a ~250–450 token JSON state file conforming to `schemas/handoff.schema.json`:

- **Prevents premature victory:** `active_task.passes` starts `false` and may only flip to `true` after `active_task.verify_cmd` exits `0`. A task is incomplete while `remaining_ids` is non-empty.
- **Prevents re-discovery burn:** `base_sha`, `smoke_cmd`, `touched_files` (with line ranges), and `falsified` approaches let the next fresh context resume immediately without re-grepping the repo or repeating dead-end fixes.
- **Git Commit Trailers:** Every task commit appends machine-parseable trailers:
  ```text
  Agent-Task: T-04
  Agent-Verify: pass
  ```
