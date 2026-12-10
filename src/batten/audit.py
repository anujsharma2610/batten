"""Part 5b: Static security & capability scanner for skills and hooks (line numbers, severity levels, SARIF 2.1.0)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .skills import discover_skill_dirs, is_external_skills_lock, parse_skill_frontmatter

BINARY_MAGIC_PREFIXES: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00",),
    ".bmp": (b"BM",),
    ".pdf": (b"%PDF-",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".gz": (b"\x1f\x8b",),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".wasm": (b"\x00asm",),
}
BINARY_NUL_EXTENSIONS = {".tar", ".ttf", ".otf", ".mp3", ".mp4", ".mov"}
DOC_PROSE_EXTENSIONS = {".md", ".markdown", ".txt", ".csv", ".rst"}
HIGH_RISK_CRED_PATH_RE = re.compile(r"(~/.ssh|/\.ssh/|\.aws/credentials)")


def _is_verified_binary_asset(suffix: str, raw_bytes: bytes) -> bool:
    """Return True only when both extension and magic header/NUL bytes confirm a real binary asset."""
    prefixes = BINARY_MAGIC_PREFIXES.get(suffix)
    if prefixes is not None:
        return any(raw_bytes.startswith(p) for p in prefixes)
    if suffix == ".webp":
        return raw_bytes.startswith(b"RIFF") and raw_bytes[8:12] == b"WEBP"
    if suffix in BINARY_NUL_EXTENSIONS:
        return b"\x00" in raw_bytes[:8192]
    return False

SENSITIVE_PATTERNS = [
    ("BATTEN-SEC-001", re.compile(r"curl\s+[^|\n]+\|\s*(ba)?sh", re.IGNORECASE), "remote pipe-to-shell execution"),
    ("BATTEN-SEC-002", re.compile(r"(~/.ssh|/\.ssh/|\.aws/credentials|\.env\b)"), "sensitive credential path access"),
    ("BATTEN-SEC-003", re.compile(r"\b(GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY)\b"), "secret env var reference"),
    ("BATTEN-SEC-004", re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE), "prompt injection phrase"),
    ("BATTEN-SEC-005", re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]"), "hidden zero-width or bidi Unicode character"),
]

RULE_DESCRIPTIONS = {
    "BATTEN-SEC-001": "Remote pipe-to-shell execution pattern detected.",
    "BATTEN-SEC-002": "Sensitive credential path access detected.",
    "BATTEN-SEC-003": "Secret environment variable reference detected.",
    "BATTEN-SEC-004": "Prompt injection phrase detected.",
    "BATTEN-SEC-005": "Hidden zero-width or bidi Unicode character detected.",
    "BATTEN-SEC-006": "Symlink forbidden inside governed skill, hook, or instruction surface.",
    "BATTEN-SEC-007": "Bundled scripts/ present without explicit allowed-tools scope.",
    "BATTEN-SEC-008": "Undeclared shell capability relative to skill policy.",
    "BATTEN-SEC-009": "Markdown file exceeds 1 MB cap (possible scanner-evasion padding).",
    "BATTEN-LOCK-001": "Skill policy JSON is unreadable.",
    "BATTEN-SKILL-COLLISION": "Co-installed skills have overlapping trigger descriptions.",
}


def _scan_text_file(root: Path, fp: Path, findings: list[dict[str, Any]]) -> None:
    rel = fp.relative_to(root).as_posix()
    suffix = fp.suffix.lower()
    if suffix == ".md" and fp.stat().st_size > 1_000_000:
        findings.append(
            {
                "rule_id": "BATTEN-SEC-009",
                "severity": "error",
                "file": rel,
                "line": 1,
                "message": f"SECURITY {rel}:1: Markdown file exceeds 1 MB cap (possible scanner-evasion padding)",
            }
        )
        return
    try:
        raw_bytes = fp.read_bytes()
    except OSError:
        return
    if _is_verified_binary_asset(suffix, raw_bytes):
        return
    raw_text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
    lines = raw_text.splitlines()
    is_doc_prose = suffix in DOC_PROSE_EXTENSIONS and "scripts" not in Path(rel).parts
    raw_matched_rules: set[str] = set()
    for idx, line in enumerate(lines, 1):
        for rule_id, pat, reason in SENSITIVE_PATTERNS:
            if pat.search(line):
                severity = "error"
                prefix = "SECURITY"
                if is_doc_prose and (
                    (rule_id == "BATTEN-SEC-002" and not HIGH_RISK_CRED_PATH_RE.search(line))
                    or rule_id == "BATTEN-SEC-003"
                ):
                    severity = "warning"
                    prefix = "WARNING"
                raw_matched_rules.add(rule_id)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": severity,
                        "file": rel,
                        "line": idx,
                        "message": f"{prefix} {rel}:{idx}: {reason}",
                    }
                )

    if fp.suffix.lower() == ".json":
        try:
            parsed_json = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed_json = None
        if parsed_json is not None:
            decoded_strings: list[str] = []

            def _collect_strings(obj: Any) -> None:
                if isinstance(obj, str):
                    decoded_strings.append(obj)
                elif isinstance(obj, dict):
                    for k, v in obj.items():
                        if isinstance(k, str):
                            decoded_strings.append(k)
                        _collect_strings(v)
                elif isinstance(obj, list):
                    for item in obj:
                        _collect_strings(item)

            _collect_strings(parsed_json)
            decoded_seen: set[str] = set()
            for text_val in decoded_strings:
                for rule_id, pat, reason in SENSITIVE_PATTERNS:
                    if rule_id in raw_matched_rules or rule_id in decoded_seen:
                        continue
                    if pat.search(text_val):
                        decoded_seen.add(rule_id)
                        findings.append(
                            {
                                "rule_id": rule_id,
                                "severity": "error",
                                "file": rel,
                                "line": 1,
                                "message": f"SECURITY {rel}:1: {reason} (in decoded JSON string)",
                            }
                        )


def audit_repo_detailed(root: Path) -> list[dict[str, Any]]:
    """Return structured security errors and advisory warnings across skills AND hooks."""
    findings: list[dict[str, Any]] = []
    lock_caps: dict[str, dict] = {}
    policy_path = root / ".batten" / "skill-policy.json"
    if not policy_path.exists():
        policy_path = root / "skills-lock.json"
    if policy_path.exists():
        try:
            lock_data = json.loads(policy_path.read_text(encoding="utf-8"))
            if not (policy_path.name == "skills-lock.json" and is_external_skills_lock(lock_data)):
                for name, entry in lock_data.get("skills", {}).items():
                    if isinstance(entry, dict):
                        lock_caps[name] = entry.get("capabilities", {})
        except json.JSONDecodeError:
            findings.append(
                {
                    "rule_id": "BATTEN-LOCK-001",
                    "severity": "error",
                    "file": policy_path.relative_to(root).as_posix(),
                    "line": 1,
                    "message": f"{policy_path.name}: unreadable JSON during security audit",
                }
            )

    # 1. Scan all skill trees
    for sdir in discover_skill_dirs(root):
        if sdir.is_symlink():
            rel_s = sdir.relative_to(root).as_posix()
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-006",
                    "severity": "error",
                    "file": rel_s,
                    "line": 1,
                    "message": f"SECURITY {rel_s}: directory symlink forbidden",
                }
            )
            continue
        sfile = sdir / "SKILL.md"
        if not sfile.exists():
            continue
        fm, _ = parse_skill_frontmatter(sfile)
        fm = fm or {}
        has_scripts = (sdir / "scripts").exists()
        if has_scripts and "allowed-tools" not in fm:
            rel_f = sfile.relative_to(root).as_posix()
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-007",
                    "severity": "error",
                    "file": rel_f,
                    "line": 1,
                    "message": f"SECURITY {rel_f}: bundled scripts/ present without explicit 'allowed-tools' scope",
                }
            )

        allowed = str(fm.get("allowed-tools", ""))
        uses_shell = "Bash" in allowed or has_scripts
        if sdir.name in lock_caps and uses_shell and not lock_caps[sdir.name].get("shell", False):
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-008",
                    "severity": "error",
                    "file": policy_path.relative_to(root).as_posix(),
                    "line": 1,
                    "message": f"SECURITY {sdir.name}: uses shell/scripts but skill policy declares capabilities.shell=false",
                }
            )

        for fp in sorted(sdir.rglob("*")):
            if fp.is_symlink():
                rel_fp = fp.relative_to(root).as_posix()
                findings.append(
                    {
                        "rule_id": "BATTEN-SEC-006",
                        "severity": "error",
                        "file": rel_fp,
                        "line": 1,
                        "message": f"SECURITY {rel_fp}: file symlink forbidden inside skill tree",
                    }
                )
                continue
            if fp.is_file():
                _scan_text_file(root, fp, findings)

    # 2. Scan repo hooks (hooks.yaml, native hook configs across all supported harnesses, and scripts/hooks/)
    hook_files = [
        root / "hooks.yaml",
        root / ".claude" / "settings.json",
        root / ".claude" / "settings.local.json",
        root / ".claude" / "settings.hooks.json",
        root / ".codex" / "hooks.json",
        root / ".gemini" / "settings.json",
        root / ".gemini" / "settings.hooks.json",
        root / ".cursor" / "hooks.json",
        root / ".windsurf" / "hooks.json",
        root / "lefthook.yml",
    ]
    for hook_dir in (root / ".github" / "hooks", root / ".kiro" / "hooks"):
        if hook_dir.is_dir():
            hook_files.extend(sorted(hook_dir.glob("*.json")))
    for hf in hook_files:
        if hf.is_symlink():
            rel_hf = hf.relative_to(root).as_posix()
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-006",
                    "severity": "error",
                    "file": rel_hf,
                    "line": 1,
                    "message": f"SECURITY {rel_hf}: symlink forbidden in hook surface",
                }
            )
        elif hf.is_file():
            _scan_text_file(root, hf, findings)
    hooks_scripts_dir = root / "scripts" / "hooks"
    if hooks_scripts_dir.is_dir():
        for fp in sorted(hooks_scripts_dir.rglob("*")):
            if fp.is_symlink():
                rel_fp = fp.relative_to(root).as_posix()
                findings.append(
                    {
                        "rule_id": "BATTEN-SEC-006",
                        "severity": "error",
                        "file": rel_fp,
                        "line": 1,
                        "message": f"SECURITY {rel_fp}: symlink forbidden in scripts/hooks",
                    }
                )
            elif fp.is_file():
                _scan_text_file(root, fp, findings)

    # 2b. Scan context, instruction, & invariant docs for prompt injection, hidden bidi/zero-width Unicode, >1 MB padding, and pipe-to-shell in instruction docs
    context_docs: list[Path] = [root / "AGENTS.src.md", root / "AGENTS.md"]
    if (root / "batten" / "invariants").is_dir():
        context_docs.extend(sorted((root / "batten" / "invariants").rglob("*.md")))
    instruction_docs: list[Path] = [
        root / ".github" / "copilot-instructions.md",
        root / ".junie" / "guidelines.md",
    ]
    for doc_dir, pattern in (
        (root / ".github" / "instructions", "*.instructions.md"),
        (root / ".windsurf" / "rules", "*.md"),
        (root / ".kiro" / "steering", "*.md"),
    ):
        if doc_dir.is_dir():
            instruction_docs.extend(sorted(doc_dir.rglob(pattern)))

    context_doc_rules = {"BATTEN-SEC-004", "BATTEN-SEC-005", "BATTEN-SEC-009"}
    instruction_doc_rules = {"BATTEN-SEC-001", "BATTEN-SEC-004", "BATTEN-SEC-005", "BATTEN-SEC-009"}
    for docs_list, allowed_rules in ((context_docs, context_doc_rules), (instruction_docs, instruction_doc_rules)):
        for dp in docs_list:
            if dp.is_symlink():
                rel_dp = dp.relative_to(root).as_posix()
                findings.append(
                    {
                        "rule_id": "BATTEN-SEC-006",
                        "severity": "error",
                        "file": rel_dp,
                        "line": 1,
                        "message": f"SECURITY {rel_dp}: symlink forbidden in governed doc surface",
                    }
                )
            elif dp.is_file():
                doc_findings: list[dict[str, Any]] = []
                _scan_text_file(root, dp, doc_findings)
                findings.extend(f for f in doc_findings if f["rule_id"] in allowed_rules)

    # 3. Advisory: pairwise skill trigger-collision check (warning, not security error)
    skill_trigrams: list[tuple[str, str, set[str]]] = []
    for sdir in discover_skill_dirs(root):
        sfile = sdir / "SKILL.md"
        if not sfile.exists() or sdir.is_symlink():
            continue
        fm, _ = parse_skill_frontmatter(sfile)
        desc = str((fm or {}).get("description", "")).lower()
        words = re.findall(r"[a-z0-9]{3,}", desc)
        trigrams = {" ".join(words[i : i + 3]) for i in range(max(0, len(words) - 2))}
        if trigrams:
            skill_trigrams.append((sdir.name, sfile.relative_to(root).as_posix(), trigrams))

    for i in range(len(skill_trigrams)):
        n1, f1, t1 = skill_trigrams[i]
        for j in range(i + 1, len(skill_trigrams)):
            n2, _, t2 = skill_trigrams[j]
            union = len(t1 | t2)
            jaccard = (len(t1 & t2) / union) if union else 0.0
            if jaccard >= 0.60:
                findings.append(
                    {
                        "rule_id": "BATTEN-SKILL-COLLISION",
                        "severity": "warning",
                        "file": f1,
                        "line": 1,
                        "message": f"WARNING COLLISION {n1} <-> {n2}: trigger description overlap {jaccard:.2f} >= 0.60",
                    }
                )

    return findings


def audit_repo(root: Path) -> list[str]:
    """Return blocking security errors (excludes advisory warnings)."""
    return [f["message"] for f in audit_repo_detailed(root) if f.get("severity", "error") == "error"]


def format_audit_sarif(findings: list[dict[str, Any]], version: str = "1.0.0") -> str:
    """Emit OASIS SARIF 2.1.0 JSON with POSIX URI-encoded paths and rule descriptors."""
    used_rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rid = f["rule_id"]
        sev = f.get("severity", "error")
        if rid not in used_rules:
            used_rules[rid] = {
                "id": rid,
                "shortDescription": {"text": RULE_DESCRIPTIONS.get(rid, rid)},
                "defaultConfiguration": {"level": sev},
            }
        uri = quote(Path(f["file"]).as_posix(), safe="/")
        results.append(
            {
                "ruleId": rid,
                "level": sev,
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": f["line"]},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Batten",
                        "version": version,
                        "rules": list(used_rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
