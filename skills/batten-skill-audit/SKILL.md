---
name: batten-skill-audit
description: Audit installed or candidate Agent Skills for strict 6-key agentskills.io compliance, Level 1 metadata budget, symlink safety, SHA-256 lockfile integrity, and undeclared shell or network capabilities. Do not use for general app code review.
license: MIT
metadata:
  version: "1.0.0"
  harness_spec: "04,05"
allowed-tools: Read Glob Grep Bash(python3 ./bin/harness:*)
---
# Harness Skill Audit

Prevent context-budget truncation, cross-harness validator crashes, and supply-chain prompt injection.

## Steps
1. Run `./bin/harness check` to enforce the 6-key `agentskills.io` frontmatter floor, line-1 `---`, < 25 active skill cap, 8,000-char metadata budget, and zero directory symlinks.
2. Inspect every skill's `scripts/` and Markdown instructions for undeclared shell execution, network egress, or credential/secret reads (SSH key directories, environment files, or API tokens).
3. Verify `skills-lock.json` pins exact 40-hex Git commit SHAs, matching SHA-256 tree hashes, and accurate `capabilities` declarations (`shell`, `network_hosts`, `write_paths`).
4. Report pass/fail findings with exact file paths and required `allowed-tools` or lockfile updates.
