"""Part 1: Dual-projection AGENTS.src.md -> AGENTS.md, rationale comments & harness shedding."""
from __future__ import annotations

import re
from pathlib import Path

MAX_AGENTS_LINES = 120
MAX_AGENTS_BYTES = 20_480
REQUIRED_RATIONALE_FIELDS = {"rule_id", "added", "model", "failure"}

_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)")
_FENCE_CLOSE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*$")


def normalize_text(text: str) -> str:
    """Normalize UTF-8 BOM and Windows CRLF line endings so cross-OS checkouts never cause false drift."""
    return text.lstrip("\ufeff").replace("\r\n", "\n")


def _fence_open_marker(line: str) -> tuple[str, int] | None:
    """CommonMark-compliant fence opener: ignores inline triple-backtick code like ```cmd```."""
    m = _FENCE_OPEN_RE.match(line)
    if not m:
        return None
    marker, info = m.group(1), m.group(2)
    if marker[0] == "`" and "`" in info:
        return None
    return marker[0], len(marker)


def _is_fence_close(line: str, active: tuple[str, int]) -> bool:
    m = _FENCE_CLOSE_RE.match(line)
    return bool(m and m.group(1)[0] == active[0] and len(m.group(1)) >= active[1])


def strip_html_comments_outside_fences(text: str) -> str:
    """Strip HTML <!-- ... --> comments outside CommonMark fenced code blocks."""
    text = normalize_text(text)
    out_lines: list[str] = []
    active_fence: tuple[str, int] | None = None
    in_comment = False

    for line in text.splitlines(keepends=True):
        if not in_comment:
            if active_fence is None:
                opened = _fence_open_marker(line)
                if opened is not None:
                    active_fence = opened
                    out_lines.append(line)
                    continue
            else:
                out_lines.append(line)
                if _is_fence_close(line, active_fence):
                    active_fence = None
                continue

        buf = line
        result = ""
        while buf:
            if in_comment:
                end_idx = buf.find("-->")
                if end_idx == -1:
                    buf = ""
                else:
                    buf = buf[end_idx + 3 :]
                    in_comment = False
            else:
                start_idx = buf.find("<!--")
                if start_idx == -1:
                    result += buf
                    buf = ""
                else:
                    result += buf[:start_idx]
                    buf = buf[start_idx + 4 :]
                    in_comment = True
        if result.strip() or (not line.strip() and not in_comment):
            out_lines.append(result)

    compiled = "".join(out_lines)
    compiled = re.sub(r"\n{3,}", "\n\n", compiled)
    return compiled.strip() + "\n"


def extract_rationale_comments(text: str) -> list[dict[str, str]]:
    """Extract structured rationale comments from AGENTS.src.md outside CommonMark code fences."""
    text = normalize_text(text)
    comments: list[dict[str, str]] = []
    active_fence: tuple[str, int] | None = None
    block: list[str] = []
    in_comment = False
    for line in text.splitlines():
        if not in_comment:
            if active_fence is None:
                opened = _fence_open_marker(line)
                if opened is not None:
                    active_fence = opened
                    continue
            else:
                if _is_fence_close(line, active_fence):
                    active_fence = None
                continue
        if "<!--" in line and "-->" in line:
            body = line.split("<!--", 1)[1].split("-->", 1)[0]
            comments.append(_parse_rationale_body(body))
        elif "<!--" in line:
            in_comment = True
            block = [line.split("<!--", 1)[1]]
        elif in_comment:
            if "-->" in line:
                block.append(line.split("-->", 1)[0])
                comments.append(_parse_rationale_body("\n".join(block)))
                block = []
                in_comment = False
            else:
                block.append(line)
    return comments


def _parse_rationale_body(body: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for line in body.splitlines():
        for part in line.split("|"):
            part = part.strip()
            if ":" in part:
                k, v = part.split(":", 1)
                k = k.strip().lower()
                if k in {"rule_id", "added", "model", "review_on", "failure", "falsified", "owner"}:
                    meta[k] = v.strip()
    return meta


def compile_agents_md(root: Path) -> tuple[bool, str]:
    src = root / "AGENTS.src.md"
    dst = root / "AGENTS.md"
    if not src.exists():
        return False, ""
    compiled = strip_html_comments_outside_fences(src.read_text(encoding="utf-8"))
    dst.write_text(compiled, encoding="utf-8")
    return True, f"compiled AGENTS.src.md -> AGENTS.md ({len(compiled.splitlines())} lines, {len(compiled.encode('utf-8'))} bytes)"


def check_context(root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    agents_src = root / "AGENTS.src.md"
    agents_md = root / "AGENTS.md"

    if agents_src.exists():
        src_text = normalize_text(agents_src.read_text(encoding="utf-8"))
        expected = strip_html_comments_outside_fences(src_text)
        if not agents_md.exists():
            errors.append("AGENTS.md missing; run 'batten compile'")
        elif normalize_text(agents_md.read_text(encoding="utf-8")) != expected:
            errors.append("AGENTS.md is out of sync with AGENTS.src.md; run 'batten compile'")
        comments = extract_rationale_comments(src_text)
        upgrade_candidates = []
        seen_ids: set[str] = set()
        for idx, c in enumerate(comments, 1):
            missing = REQUIRED_RATIONALE_FIELDS - set(c.keys())
            if missing:
                errors.append(f"AGENTS.src.md rationale comment #{idx} missing fields: {sorted(missing)}")
            rid = c.get("rule_id")
            if rid:
                if rid in seen_ids:
                    errors.append(f"AGENTS.src.md duplicate rule_id: {rid}")
                seen_ids.add(rid)
            if c.get("review_on") == "model_upgrade":
                upgrade_candidates.append(rid or f"#{idx}")
        if upgrade_candidates:
            notes.append(f"harness-shedding candidates on next model upgrade: {', '.join(upgrade_candidates)}")

    if agents_md.exists():
        text = normalize_text(agents_md.read_text(encoding="utf-8"))
        lines = text.splitlines()
        size = len(text.encode("utf-8"))
        if len(lines) > MAX_AGENTS_LINES:
            errors.append(f"AGENTS.md has {len(lines)} lines (hard cap: {MAX_AGENTS_LINES})")
        if size >= MAX_AGENTS_BYTES:
            errors.append(f"AGENTS.md is {size} bytes (hard cap: {MAX_AGENTS_BYTES})")
        if strip_html_comments_outside_fences(text) != (text.strip() + "\n"):
            errors.append("AGENTS.md contains unstripped HTML comments outside code fences")

    return errors, notes
