# 03 — Verification Pyramid, Anti-Reward-Hacking & Local Observability

## 1. Agent-Optimized Test Output
Human-oriented test reporters flood context windows with passing logs and clip failing stack traces past ~10,000 chars. Every verification command must follow three rules:
1. **Success-is-Silent:** Passing stages emit a single line (`✓ typecheck`) and dump output only on non-zero exit.
2. **Fail-Fast Inner Loop:** Pin quiet, fail-fast flags (`vitest run --reporter=minimal --bail=1`, `jest --silent --bail`, `pytest -q --tb=short --no-showlocals -x`, `go test -failfast`, `cargo test -q -- --quiet`).
3. **Time-Blindness Guards:** Enforce hard per-command timeouts and a `--fast` 1–10% deterministic-per-worktree subsample for slow suites.

## 2. The 4-Tier Verification Pyramid

| Tier | Budget | Checks |
| :--- | :--- | :--- |
| **Tier 0: Static** | `< 2s` | Typecheck, formatter, and **architectural boundary linters** (Biome/ESLint/`ast-grep`/Semgrep) whose error messages embed the exact remediation pattern and `@ref LLP` rule. |
| **Tier 1: Behavioral** | `< 15s` | Affected unit tests + property-based invariants (`fast-check` / `Hypothesis`). |
| **Tier 2: Runtime & Visual** | `30s – 3m` | Web: Playwright MCP / CDP. Mobile (Expo/RN): `agent-device` semantic `@e1` snapshots + `.ad` replay scripts + `metro-mcp` (component tree, network, React Profiler). Backend: ephemeral per-worktree OTel + VictoriaStack (`curl`-queryable PromQL/LogsQL/Jaeger) + Sentry MCP. |
| **Tier 3: Adversarial & Integrity** | `2m – 15m` | Clean-Context Skeptical Evaluator + diff-scoped mutation testing (`Stryker --incremental` / `mutmut` / `cargo-mutants`) + external holdout scenarios + `tests-not-weakened` CI gate. |

## 3. Anti-Reward-Hacking & Clean-Context Evaluator Contract
To eliminate the 30%–76% test-gaming rate measured on frontier models (`arXiv:2510.20270`):

1. **`tests-not-weakened` Gate (`harness check --diff <base>`):** Blocks PRs that introduce `.skip`/`.only`/`@ts-ignore`/`eslint-disable`, delete test files, or reduce assertion counts without explicit human approval. CI must assert **executed assertion count**, not just exit code `0`.
2. **Context Firewall:** The Skeptical Evaluator receives *only* the task contract, `git diff`, `tests-not-weakened` report, `DESIGN.md`, and read-only runtime tools. It **never** sees the Generator's conversation transcript or chain-of-thought, and has **no write permissions** to code or tests.
3. **Verdict Schema (`schemas/evaluator-verdict.schema.json`):** The Evaluator writes `eval-report.json` with one of four verdicts:
   - `PASS` → `MERGE_READY`
   - `FAIL_FIXABLE` → `RETURN_TO_GENERATOR` (bounded to **3–5 max rounds**)
   - `FAIL_TEST_TAMPERING` → immediate `HALT_FOR_HUMAN`
   - `ESCALATE_IMPOSSIBLE_SPEC` → immediate `HALT_FOR_HUMAN` (mandatory honest-failure escape hatch)
4. **Oscillation Circuit Breaker:** Halt immediately with `HALT_FOR_HUMAN` if two consecutive rounds fail the exact same `criterion_id` with zero blocker reduction.
