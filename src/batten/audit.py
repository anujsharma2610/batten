"""Part 5b: Static security & capability scanner for skills and hooks (line numbers, severity levels, SARIF 2.1.0)."""
from __future__ import annotations

import json
import re
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .skills import discover_skill_dirs, load_skill_policy, parse_skill_frontmatter

EXECUTABLE_DIR_NAMES = {"scripts", "bin", "tools", "hooks"}
NON_PROSE_DIR_NAMES = {"scripts", "bin", "tools", "hooks", "resources", "lib"}
DOUBLE_EXT_SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd"}
BINARY_MEDIA_AND_CONTAINER_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov",
    ".pdf", ".zip", ".gz", ".tar", ".wasm",
}
UNINSPECTED_CONTAINER_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".pdf": (b"%PDF-",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".gz": (b"\x1f\x8b",),
    ".wasm": (b"\x00asm",),
}
DOC_PROSE_EXTENSIONS = {".md", ".markdown", ".txt", ".csv", ".rst"}
HIGH_RISK_CRED_PATH_RE = re.compile(r"(~/.ssh|/\.ssh/|\.aws/credentials)")
ACTIONABLE_CRED_RE = re.compile(
    r"\b(cat|head|tail|less|more|grep|sed|awk|curl|wget|fetch|printenv|source|cp|scp|nc|base64|readfile|open|process\.env|os\.environ)\b"
    r"|\becho\s+\$|\bexport\s+|--data|-d\s+@|\|\s*(ba)?sh",
    re.IGNORECASE,
)


def _is_strict_png(raw_bytes: bytes) -> bool:
    """Validate PNG signature, leading IHDR, chunk CRCs, and exact IEND termination with zero trailing bytes."""
    if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    pos = 8
    n = len(raw_bytes)
    chunk_index = 0
    while pos + 12 <= n:
        length = int.from_bytes(raw_bytes[pos : pos + 4], "big")
        chunk_type = raw_bytes[pos + 4 : pos + 8]
        data_end = pos + 8 + length
        crc_end = data_end + 4
        if crc_end > n:
            return False
        if chunk_index == 0 and (chunk_type != b"IHDR" or length != 13):
            return False
        expected_crc = int.from_bytes(raw_bytes[data_end:crc_end], "big")
        actual_crc = zlib.crc32(raw_bytes[pos + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return False
        if chunk_type == b"IEND":
            return length == 0 and crc_end == n
        pos = crc_end
        chunk_index += 1
    return False


def _is_strict_jpeg(raw_bytes: bytes) -> bool:
    """Validate JPEG SOI, marker segments, and exact EOI (FF D9) termination with zero trailing bytes."""
    n = len(raw_bytes)
    if n < 4 or not raw_bytes.startswith(b"\xff\xd8") or not raw_bytes.endswith(b"\xff\xd9"):
        return False
    pos = 2
    while pos < n:
        if raw_bytes[pos] != 0xFF:
            return False
        while pos < n and raw_bytes[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return False
        marker = raw_bytes[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            return pos == n
        if marker in (0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7):
            continue
        if pos + 2 > n:
            return False
        seg_len = int.from_bytes(raw_bytes[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > n:
            return False
        pos += seg_len
        if marker == 0xDA:  # SOS -> scan entropy-coded data until next non-stuffed/non-RST marker
            while pos < n:
                if raw_bytes[pos] == 0xFF:
                    if pos + 1 >= n:
                        return False
                    nxt = raw_bytes[pos + 1]
                    if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                        pos += 2
                        continue
                    if nxt == 0xFF:
                        pos += 1
                        continue
                    break
                pos += 1
    return False


def _is_strict_gif(raw_bytes: bytes) -> bool:
    """Validate GIF87a/GIF89a block stream terminating at 0x3B trailer with zero trailing bytes."""
    n = len(raw_bytes)
    if n < 14 or not raw_bytes.startswith((b"GIF87a", b"GIF89a")):
        return False
    pos = 13
    packed = raw_bytes[10]
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
    if pos >= n:
        return False

    def _skip_sub_blocks(p: int) -> int | None:
        while p < n:
            sz = raw_bytes[p]
            p += 1
            if sz == 0:
                return p
            p += sz
            if p > n:
                return None
        return None

    while pos < n:
        intro = raw_bytes[pos]
        pos += 1
        if intro == 0x3B:  # Trailer
            return pos == n
        if intro == 0x2C:  # Image Descriptor
            if pos + 9 > n:
                return False
            img_packed = raw_bytes[pos + 8]
            pos += 9
            if img_packed & 0x80:
                pos += 3 * (1 << ((img_packed & 0x07) + 1))
            if pos >= n:
                return False
            pos += 1  # LZW minimum code size
            nxt = _skip_sub_blocks(pos)
            if nxt is None:
                return False
            pos = nxt
        elif intro == 0x21:  # Extension
            if pos >= n:
                return False
            pos += 1  # Extension label
            nxt = _skip_sub_blocks(pos)
            if nxt is None:
                return False
            pos = nxt
        else:
            return False
    return False


def _is_strict_webp(raw_bytes: bytes) -> bool:
    """Validate WebP RIFF container length matches exact EOF with zero trailing bytes."""
    if len(raw_bytes) < 12 or not raw_bytes.startswith(b"RIFF") or raw_bytes[8:12] != b"WEBP":
        return False
    riff_size = int.from_bytes(raw_bytes[4:8], "little")
    return riff_size >= 4 and (riff_size + 8) == len(raw_bytes)


def _classify_binary_asset(fp: Path, raw_bytes: bytes) -> str | None:
    """Return 'passive_media', 'uninspected_container', 'disguised_double_ext', 'malformed_media', or None."""
    suffixes = [s.lower() for s in fp.suffixes]
    if not suffixes:
        return None
    suffix = suffixes[-1]
    if (
        len(suffixes) >= 2
        and suffix in BINARY_MEDIA_AND_CONTAINER_EXTS
        and any(s in DOUBLE_EXT_SCRIPT_SUFFIXES for s in suffixes[:-1])
    ):
        return "disguised_double_ext"
    if suffix == ".png":
        if _is_strict_png(raw_bytes):
            return "passive_media"
        if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return "malformed_media"
        return None
    if suffix in (".jpg", ".jpeg"):
        if _is_strict_jpeg(raw_bytes):
            return "passive_media"
        if raw_bytes.startswith(b"\xff\xd8"):
            return "malformed_media"
        return None
    if suffix == ".gif":
        if _is_strict_gif(raw_bytes):
            return "passive_media"
        if raw_bytes.startswith((b"GIF87a", b"GIF89a")):
            return "malformed_media"
        return None
    if suffix == ".webp":
        if _is_strict_webp(raw_bytes):
            return "passive_media"
        if len(raw_bytes) >= 12 and raw_bytes.startswith(b"RIFF") and raw_bytes[8:12] == b"WEBP":
            return "malformed_media"
        return None
    if suffix == ".ico" and raw_bytes.startswith(b"\x00\x00\x01\x00"):
        return "passive_media"
    if suffix == ".bmp" and len(raw_bytes) >= 6 and raw_bytes.startswith(b"BM"):
        if len(raw_bytes) == int.from_bytes(raw_bytes[2:6], "little"):
            return "passive_media"
        return "malformed_media"
    if suffix == ".woff" and raw_bytes.startswith(b"wOFF"):
        return "passive_media"
    if suffix == ".woff2" and raw_bytes.startswith(b"wOF2"):
        return "passive_media"
    if suffix in (".ttf", ".otf") and raw_bytes.startswith((b"\x00\x01\x00\x00", b"OTTO", b"true")):
        return "passive_media"
    if suffix == ".mp3" and raw_bytes.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "passive_media"
    if suffix in (".mp4", ".mov") and len(raw_bytes) >= 8 and raw_bytes[4:8] == b"ftyp":
        return "passive_media"
    if suffix == ".tar" and len(raw_bytes) >= 265 and raw_bytes[257:263] in (b"ustar\x00", b"ustar "):
        return "uninspected_container"
    container_prefixes = UNINSPECTED_CONTAINER_MAGIC.get(suffix)
    if container_prefixes is not None and any(raw_bytes.startswith(p) for p in container_prefixes):
        return "uninspected_container"
    return None


SENSITIVE_PATTERNS = [
    (
        "BATTEN-SEC-001",
        re.compile(
            r"(?:(?:curl|wget)\s+[^|\n]+\|\s*(?:(?:sudo|env)(?:\s+-[A-Za-z0-9]+)*\s+)?(?:(?:/usr)?/bin/)?(?:ba|z|da|k)?sh\b|(?:\b(?:ba|z|da|k)?sh|\bsource|(?:^|[\s;|&(])\.)\s+<\(\s*(?:curl|wget)\b)",
            re.IGNORECASE,
        ),
        "remote pipe-to-shell execution",
    ),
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
    "BATTEN-SEC-010": "Opaque binary, malformed media, or disguised script asset forbidden.",
    "BATTEN-AUDIT-UNINSPECTED": "Opaque archive, PDF, or WASM asset cannot be statically inspected.",
    "BATTEN-LOCK-001": "Skill policy JSON is unreadable or malformed.",
    "BATTEN-SKILL-COLLISION": "Co-installed skills have overlapping trigger descriptions.",
}
RULE_DEFAULT_LEVELS = {
    "BATTEN-AUDIT-UNINSPECTED": "warning",
    "BATTEN-SKILL-COLLISION": "warning",
}
RULE_REMEDIATIONS = {
    "BATTEN-SEC-001": "Remove remote pipe-to-shell commands; pin and verify local scripts instead.",
    "BATTEN-SEC-002": "Remove direct reads/writes of credential paths (.env, ~/.ssh, .aws/credentials).",
    "BATTEN-SEC-003": "Remove hardcoded secret env-var references or move documentation notes out of executable files.",
    "BATTEN-SEC-004": "Remove prompt-injection phrasing from governed instructions or skill files.",
    "BATTEN-SEC-005": "Strip hidden zero-width or bidirectional Unicode characters from the file.",
    "BATTEN-SEC-006": "Replace symlinks with regular files inside governed skill, hook, and doc paths.",
    "BATTEN-SEC-007": "Declare an explicit 'allowed-tools' scope in SKILL.md when bundling scripts/.",
    "BATTEN-SEC-008": "Update .batten/skill-policy.json via `batten lock` or remove shell usage from the skill.",
    "BATTEN-SEC-009": "Reduce Markdown file size below 1 MB.",
    "BATTEN-SEC-010": "Remove opaque binaries, malformed media, or disguised double-extension scripts.",
    "BATTEN-AUDIT-UNINSPECTED": "Replace opaque archives/PDFs/WASM with inspectable text sources if executable.",
    "BATTEN-LOCK-001": "Fix invalid JSON in .batten/skill-policy.json or regenerate it with `batten lock`.",
    "BATTEN-SKILL-COLLISION": "Differentiate overlapping SKILL.md trigger descriptions to avoid ambiguous routing.",
}


def _scan_text_file(root: Path, fp: Path, findings: list[dict[str, Any]]) -> None:
    rel = fp.relative_to(root).as_posix()
    rel_parts = set(Path(rel).parts[:-1])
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
    asset_kind = _classify_binary_asset(fp, raw_bytes)
    if asset_kind == "disguised_double_ext":
        findings.append(
            {
                "rule_id": "BATTEN-SEC-010",
                "severity": "error",
                "file": rel,
                "line": 1,
                "message": f"SECURITY {rel}:1: disguised double-extension script asset forbidden",
            }
        )
        return
    if asset_kind == "malformed_media":
        findings.append(
            {
                "rule_id": "BATTEN-SEC-010",
                "severity": "error",
                "file": rel,
                "line": 1,
                "message": f"SECURITY {rel}:1: malformed media asset or trailing data after end-of-file marker",
            }
        )
        return
    if rel_parts & EXECUTABLE_DIR_NAMES:
        is_non_utf8 = False
        if asset_kind is None:
            if b"\x00" in raw_bytes[:8192]:
                is_non_utf8 = True
            else:
                try:
                    raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    is_non_utf8 = True
        if asset_kind is not None or is_non_utf8:
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-010",
                    "severity": "error",
                    "file": rel,
                    "line": 1,
                    "message": f"SECURITY {rel}:1: opaque or non-UTF-8 binary asset forbidden in executable directory",
                }
            )
            return
    if asset_kind is not None:
        if asset_kind == "uninspected_container":
            findings.append(
                {
                    "rule_id": "BATTEN-AUDIT-UNINSPECTED",
                    "severity": "warning",
                    "file": rel,
                    "line": 1,
                    "message": f"WARNING {rel}:1: opaque archive/PDF/WASM asset is not statically inspected",
                }
            )
            return
        return
    raw_text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
    lines = raw_text.splitlines()
    is_passive_doc = suffix in DOC_PROSE_EXTENSIONS and not (rel_parts & NON_PROSE_DIR_NAMES)
    raw_matched_rules: set[str] = set()
    for idx, line in enumerate(lines, 1):
        for rule_id, pat, reason in SENSITIVE_PATTERNS:
            if pat.search(line):
                severity = "error"
                prefix = "SECURITY"
                if (
                    is_passive_doc
                    and not ACTIONABLE_CRED_RE.search(line)
                    and (
                        (rule_id == "BATTEN-SEC-002" and not HIGH_RISK_CRED_PATH_RE.search(line))
                        or rule_id == "BATTEN-SEC-003"
                    )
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
    policy_path, lock_data, lock_kind, lock_errs = load_skill_policy(root)
    if lock_errs and policy_path is not None:
        for err_msg in lock_errs:
            findings.append(
                {
                    "rule_id": "BATTEN-LOCK-001",
                    "severity": "error",
                    "file": policy_path.relative_to(root).as_posix(),
                    "line": 1,
                    "message": f"SECURITY {err_msg}",
                }
            )
    elif lock_kind == "batten" and lock_data is not None:
        for name, entry in lock_data.get("skills", {}).items():
            caps = entry.get("capabilities")
            if isinstance(caps, dict):
                lock_caps[name] = caps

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
        fm, fm_errs = parse_skill_frontmatter(sfile)
        if fm is None and any("unreadable" in e or "invalid UTF-8" in e for e in fm_errs):
            rel_f = sfile.relative_to(root).as_posix()
            findings.append(
                {
                    "rule_id": "BATTEN-SEC-010",
                    "severity": "error",
                    "file": rel_f,
                    "line": 1,
                    "message": f"SECURITY {rel_f}:1: unreadable or invalid UTF-8 SKILL.md manifest",
                }
            )
            continue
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
        (root / ".cursor" / "rules", "*.mdc"),
        (root / ".claude" / "rules", "*.md"),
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

    normalized: list[dict[str, Any]] = []
    for f in findings:
        item = dict(f)
        path_val = str(item.get("path") or item.get("file", ""))
        rid = str(item.get("code") or item.get("rule_id", "BATTEN"))
        item["path"] = path_val
        item["file"] = path_val
        item["code"] = rid
        item["rule_id"] = rid
        item.setdefault("category", "audit")
        rem = str(item.get("remediation") or RULE_REMEDIATIONS.get(rid, ""))
        if rem:
            item["remediation"] = rem
        normalized.append(item)
    return normalized


def audit_repo(root: Path) -> list[str]:
    """Return blocking security errors (excludes advisory warnings)."""
    return [f["message"] for f in audit_repo_detailed(root) if f.get("severity", "error") == "error"]


def format_audit_sarif(findings: list[dict[str, Any]], version: str = "1.0.0") -> str:
    """Emit OASIS SARIF 2.1.0 JSON with POSIX URI-encoded paths and rule descriptors."""
    used_rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rid = f.get("code") or f["rule_id"]
        sev = f.get("severity", "error")
        if rid not in used_rules:
            used_rules[rid] = {
                "id": rid,
                "shortDescription": {"text": RULE_DESCRIPTIONS.get(rid, rid)},
                "defaultConfiguration": {"level": RULE_DEFAULT_LEVELS.get(rid, "error")},
            }
        uri = quote(Path(f.get("path") or f["file"]).as_posix(), safe="/")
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


AUDIT_BASELINE_REL = ".batten/audit-baseline.json"
_BASELINE_MSG_PREFIX_RE = re.compile(r"^(?:SECURITY|WARNING)\s+")
_BASELINE_LOC_PREFIX_RE = re.compile(r"^\S+?:\d+:\s*")


def _audit_fingerprint(finding: dict[str, Any]) -> tuple[str, str, str]:
    """Stable identity for a finding: rule, path, and message without the `path:line:` location prefix."""
    rule = str(finding.get("rule_id") or finding.get("code") or "BATTEN")
    path = str(finding.get("path") or finding.get("file") or "")
    msg = _BASELINE_MSG_PREFIX_RE.sub("", str(finding.get("message", "")).strip())
    msg = _BASELINE_LOC_PREFIX_RE.sub("", msg)
    return rule, path, msg


def build_audit_baseline(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[tuple[str, str, str], int] = {}
    for f in findings:
        if str(f.get("rule_id") or "").startswith("BATTEN-BASELINE"):
            continue
        key = _audit_fingerprint(f)
        counts[key] = counts.get(key, 0) + 1
    entries = [
        {"rule_id": r, "path": p, "message": m, "count": c}
        for (r, p, m), c in sorted(counts.items())
    ]
    return {"version": 1, "findings": entries}


def load_audit_baseline(root: Path) -> tuple[dict[tuple[str, str, str], int] | None, list[dict[str, Any]]]:
    """Return (baseline counts or None when absent, fail-closed error findings for a malformed baseline)."""
    fp = root / AUDIT_BASELINE_REL
    if not fp.exists() and not fp.is_symlink():
        return None, []

    def _err(msg: str) -> tuple[None, list[dict[str, Any]]]:
        return None, [
            {
                "rule_id": "BATTEN-BASELINE-001",
                "code": "BATTEN-BASELINE-001",
                "severity": "error",
                "file": AUDIT_BASELINE_REL,
                "path": AUDIT_BASELINE_REL,
                "line": 1,
                "message": f"SECURITY {AUDIT_BASELINE_REL}: {msg} (baseline ignored; all findings reported)",
                "category": "audit",
            }
        ]

    if fp.is_symlink() or not fp.is_file():
        return _err("symlinked or non-regular baseline file forbidden")
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _err(f"unreadable baseline ({exc.__class__.__name__})")
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("findings"), list):
        return _err("expected {\"version\": 1, \"findings\": [...]}")
    counts: dict[tuple[str, str, str], int] = {}
    for entry in data["findings"]:
        if not isinstance(entry, dict):
            return _err("baseline entries must be objects")
        r, p, m, c = entry.get("rule_id"), entry.get("path"), entry.get("message"), entry.get("count", 1)
        if not all(isinstance(x, str) and x for x in (r, p, m)) or not isinstance(c, int) or isinstance(c, bool) or c < 1:
            return _err("each entry needs non-empty rule_id/path/message and a positive integer count")
        counts[(r, p, m)] = counts.get((r, p, m), 0) + c
    return counts, []


def apply_audit_baseline(
    findings: list[dict[str, Any]],
    baseline: dict[tuple[str, str, str], int] | None,
) -> tuple[list[dict[str, Any]], int, int]:
    """Drop findings covered by the baseline (per-fingerprint counts). Returns (remaining, suppressed, stale_entries)."""
    if not baseline:
        return list(findings), 0, 0
    budget = dict(baseline)
    remaining: list[dict[str, Any]] = []
    suppressed = 0
    for f in findings:
        key = _audit_fingerprint(f)
        if budget.get(key, 0) > 0:
            budget[key] -= 1
            suppressed += 1
        else:
            remaining.append(f)
    stale = sum(1 for v in budget.values() if v > 0)
    return remaining, suppressed, stale
