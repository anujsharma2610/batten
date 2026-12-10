---
name: batten-shed-rules
description: Audit AGENTS.src.md rationale comments after a model upgrade or during doc-gardening to identify obsolete workaround rules via leave-one-out ablation and propose safe human-reviewed deletions. Do not use for routine feature coding.
license: MIT
metadata:
  version: "1.0.0"
  harness_spec: "01"
allowed-tools: Read Grep Glob Bash(python3 ./bin/harness:*) Bash(git log:*)
---
# Harness Shed Rules

Counter "Catastrophic Remembering" by pruning rules whose underlying model weakness or code target no longer exists.

## Steps
1. Run `./bin/harness check` to list all rules tagged `review_on: model_upgrade` in `AGENTS.src.md`.
2. Verify every referenced file path and CLI command still exists in the repository.
3. For each candidate workaround rule, test disabling **one rule at a time** against your repo's eval or verification suite.
4. Propose deletions in a reviewable PR with evidence for each removal. Never auto-delete security or data-integrity rules without explicit human approval.
5. Re-run `./bin/harness compile && ./bin/harness check`.
