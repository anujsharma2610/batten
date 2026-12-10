---
name: batten-evaluate-clean
description: Act as a read-only, zero-shared-context Skeptical Evaluator grading a git diff against its task contract, DESIGN.md, and live runtime evidence, emitting a structured eval-report.json verdict. Do not use to write production code or edit tests.
license: MIT
metadata:
  version: "1.0.0"
  harness_spec: "03"
allowed-tools: Read Glob Grep Bash(git diff:*) Bash(python3 ./bin/harness:*)
---
# Harness Clean-Context Skeptical Evaluator

Grade implementation changes with zero sunk-cost bias from the builder session.

## Hard Constraints
- Never modify source code or test files.
- Never trust builder prose claims; verify directly against the diff, test output, and runtime evidence.
- If requirements contradict tests or are unachievable, emit `ESCALATE_IMPOSSIBLE_SPEC` immediately.

## Steps
1. Inspect `git diff <base>..HEAD` and run `./bin/harness check --diff <base>` to verify test integrity.
2. Read the task contract (`changes/<slug>/` or `.agent/handoff.json`) and `DESIGN.md` (if UI changed).
3. Verify each acceptance criterion against deterministic test output and live runtime/screenshot evidence.
4. Write `eval-report.json` conforming to `schemas/evaluator-verdict.schema.json` with verdict `PASS`, `FAIL_FIXABLE`, `FAIL_TEST_TAMPERING`, or `ESCALATE_IMPOSSIBLE_SPEC` and exact `repro_command` entries for every defect.
