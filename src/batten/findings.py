"""Typed structured findings and per-verifier execution records shared by check, audit, and doctor."""
from __future__ import annotations

import re
from typing import Any

_FILE_LINE_MSG_RE = re.compile(r"^([^/\s:][^:]*?):(\d+):\s*(.+)$")
_FILE_MSG_RE = re.compile(r"^([^/\s:][^:/]*(?:/[^\s:]+)+|[^/\s:]+\.[A-Za-z0-9]{1,8}):\s*(.+)$")
_INV_MSG_RE = re.compile(r"^invariant\s+([a-z0-9-]+(?:\.[a-z0-9-]+)+):\s*(.+)$")
_VERIFIER_MOD_INV_RE = re.compile(r"for invariant '([a-z0-9-]+(?:\.[a-z0-9-]+)+)'")

DEFAULT_CODE_REMEDIATIONS: dict[str, str] = {
    "rules.drift": "Run `batten compile` to regenerate scoped rule files.",
    "context.drift": "Edit AGENTS.src.md and run `batten compile` to resync AGENTS.md.",
    "invariant.verifier_modified": (
        "Have an independent reviewer inspect the verifier change; in CI, pass "
        "--ack-verifier-modified (or BATTEN_ACK_VERIFIER_MODIFIED=true) after human approval."
    ),
    "verify.tests_not_weakened": (
        "Remove test skips/suppressions, restore strict compiler/test thresholds, or restore dropped assertions."
    ),
    "role.write_authority": "Revert edits outside this role's allowed paths or coordinate with the owning role.",
    "skills.policy": "Update SKILL.md metadata/policy and run `batten lock` to refresh .batten/skill-policy.json.",
    "config.invalid": "Fix the schema error in .batten/config.json and re-run `batten doctor`.",
}


def make_finding(
    code: str,
    message: str,
    *,
    severity: str = "error",
    category: str = "check",
    path: str = "",
    line: int | None = None,
    invariant_id: str = "",
    hint: str = "",
    remediation: str = "",
) -> dict[str, Any]:
    """Create a normalized, JSON-serializable finding dict shared across check and audit."""
    item: dict[str, Any] = {
        "code": code,
        "severity": severity,
        "category": category,
        "message": message,
    }
    if path:
        item["path"] = path
    if line is not None and line > 0:
        item["line"] = line
    if invariant_id:
        item["invariant_id"] = invariant_id
    if hint:
        item["hint"] = hint
    effective_remediation = remediation or DEFAULT_CODE_REMEDIATIONS.get(code, "")
    if effective_remediation:
        item["remediation"] = effective_remediation
    return item


def make_verifier_result(
    invariant_id: str,
    target: str,
    status: str,
    *,
    exit_code: int | None = None,
    duration_ms: int = 0,
    excerpt: str = "",
    cwd: str = "",
) -> dict[str, Any]:
    """Create a per-verifier execution record for structured `batten check --verify-invariants --json` output."""
    rec: dict[str, Any] = {
        "invariant_id": invariant_id,
        "target": target,
        "status": status,
        "duration_ms": duration_ms,
    }
    if exit_code is not None:
        rec["exit_code"] = exit_code
    if cwd:
        rec["cwd"] = cwd
    if excerpt:
        rec["excerpt"] = excerpt
    return rec


def classify_message_finding(
    message: str,
    *,
    category: str = "check",
    severity: str = "error",
    default_code: str = "check.error",
    remediation: str = "",
) -> dict[str, Any]:
    """Convert a legacy check/note string into a structured Finding while preserving the full message."""
    first_line = message.splitlines()[0] if message else ""
    path = ""
    line: int | None = None
    invariant_id = ""
    code = default_code

    m_inv = _INV_MSG_RE.match(first_line)
    if m_inv:
        invariant_id = m_inv.group(1)
        code = "invariant.verifier_failed" if severity == "error" else "invariant.note"
    else:
        m_fl = _FILE_LINE_MSG_RE.match(first_line)
        if m_fl:
            path = m_fl.group(1)
            line = int(m_fl.group(2))
        else:
            m_f = _FILE_MSG_RE.match(first_line)
            if m_f:
                path = m_f.group(1)

    low = first_line.lower()
    if code == default_code:
        if "verifier-modified" in low:
            code = "invariant.verifier_modified"
            if not invariant_id:
                m_vm = _VERIFIER_MOD_INV_RE.search(first_line)
                if m_vm:
                    invariant_id = m_vm.group(1)
        elif "role-write-authority" in low or "is not allowed to modify" in low:
            code = "role.write_authority"
        elif "closed-inventory" in low or "skill-policy.json" in low or "skills-lock.json" in low:
            code = "skills.policy"
        elif (
            "tests-not-weakened" in low
            or "suppression added" in low
            or ".skip/.only" in low
            or "pytest skip" in low
            or "unittest skip" in low
            or "passwithnotests" in low
            or "testpathignorepatterns" in low
            or "coveragethreshold" in low
            or "tsconfig" in low
        ):
            code = "verify.tests_not_weakened"
        elif "scoped rule" in low or "compiled rule" in low:
            code = "rules.drift"
        elif (
            "applies_to" in low
            or "@batten" in low
            or "superseded_by" in low
            or "verify_deps" in low
            or "verify_cwd" in low
        ):
            code = "invariant.contract"
        elif "agents.md" in low or "agents.src.md" in low:
            code = "context.drift"
        elif "invalid --diff" in low or "git diff" in low:
            code = "git.diff"
        elif ".batten/config.json" in low:
            code = "config.invalid"

    return make_finding(
        code,
        message,
        severity=severity,
        category=category,
        path=path,
        line=line,
        invariant_id=invariant_id,
        remediation=remediation,
    )
