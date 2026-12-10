---
id: evidence.fail-closed
status: active
applies_to: ["src/batten/evidence.py"]
verify:
  - tests/test_batten.py::test_evidence_fail_closed_provenance_checks
---

# Fail-Closed PR Evidence Verification

## Contract
`verify_evidence` MUST recompute live `commit_sha`, binary `diff_sha256`, and `risk_tier` from Git, reject empty check lists or `needs_review` verdicts, and enforce `producer != verifier` on `high` and `critical` tiers.

## Why
Trusting self-reported statuses, risk tiers, or actor strings allows an authoring agent to green-stamp its own unverified or tampered PR.
