# Part 7: Blueprints, Agent Readiness Scoring, and Proof-Carrying PRs

> **Status: Historical / Proposed (Partial)**
> - **Shipped:** Section 3 — Proof-Carrying PRs (`batten evidence collect|sign|verify|render`) and descriptive repository governance inventory (`batten status`, with `batten score` as an alias).
> - **Proposed / Not Implemented:** Section 1 (`batten blueprint validate`) and Section 2 (9-pillar L1–L5 gated readiness scoring). These remain design notes and are not active CLI commands.

## 1. Blueprints (Proposed — Deterministic + Bounded Agentic State Machines)
Inspired by Stripe Minions' Blueprints pattern, production coding-agent workflows should interleave **deterministic code nodes** (git hydration, fast local lint, typecheck, unit tests, security audit) with **bounded agentic nodes** rather than relying on open-ended autonomous loops.

Proposed Blueprint invariants for a future `batten blueprint validate` command:
- **Pre-hydration deterministic gate:** At least one deterministic node runs before any agentic node.
- **Post-execution deterministic gate:** At least one deterministic verification node runs after agentic edits.
- **Max 2 CI rounds (`max_ci_rounds <= 2`):** Diminishing returns set in after 2 CI retry loops; escalate to a human with a structured handoff instead of burning tokens.
- **Append-only KV-cache policy (`kv_cache_policy: "append_only"`):** Never rewrite or mutate mid-session prompt history; append observations or compact into a fresh session via `.agent/handoff.json` to keep KV-cache hit rates >99%.
- **LOC-gated LSP/AST policy (`lsp_loc_threshold: 400000`):** Below 400K LOC, prefer fast `ripgrep` + targeted file reads; at ≥400K LOC, enable LSP/AST symbol navigation to cut high-fanout token usage.

## 2. 9-Pillar Agent Readiness Scoring (Proposed)
Design note for a future 9-pillar maturity scorer (Factory AI's 8 technical pillars plus Batten's Skill & Policy Governance pillar); currently `batten status` (aliased as `batten score`) emits a descriptive governance inventory rather than gated L1–L5 scores:
1. Style & Validation
2. Build System
3. Testing
4. Documentation
5. Dev Environment
6. Code Quality
7. Observability
8. Security & Governance
9. Skill & Policy Governance

Maturity is **gated across L1–L5** (`L1 Functional`, `L2 Documented`, `L3 Standardized`, `L4 Optimized`, `L5 Autonomous`). Unlocking level $L$ requires passing **≥80%** of criteria at level $L$ and every prior level.

## 3. Proof-Carrying PRs (`batten evidence`)
An authoring agent's self-report is not proof. `batten evidence` produces and verifies tamper-evident PR evidence bundles (`schemas/pr-evidence.schema.json`):
- **Byte-level binding:** `diff_sha256` binds verification results to the exact commit diff; any subsequent edit fails `batten evidence verify`.
- **Tri-state checks:** Every check records `pass`, `fail`, or `unable_to_verify`—skipped or broken verifiers can never render green.
- **Risk-tiered separation of duties:** Changes touching auth, security, payments, migrations, infra, workflows, hooks, or `skills-lock.json` are classified `high` or `critical` and require `producer != verifier`.
- **Explicit gaps:** Every bundle declares `unverified_gaps[]` rendered directly into the PR review comment.
