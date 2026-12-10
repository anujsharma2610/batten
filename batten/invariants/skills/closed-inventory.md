---
id: skills.closed-inventory
status: active
applies_to: ["src/batten/skills.py", ".batten/skill-policy.json"]
verify:
  - tests/test_batten.py::test_closed_skill_inventory_tamper_and_traversal_checks
---

# Closed-Inventory Skill Policy

## Contract
Every discovered skill directory MUST have a matching, non-symlink, repo-contained entry in `.batten/skill-policy.json` with a matching deterministic SHA-256 tree digest and typed capability declarations.

## Why
Open-inventory lockfiles silently ignore unapproved skills added in PRs or subdirectories; closed-inventory enforcement guarantees every active skill was explicitly reviewed.
