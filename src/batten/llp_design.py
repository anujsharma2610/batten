"""Part 1b: Built-in LLP v2 validator (no separate LLP install needed) & DESIGN.md token-ref checker."""
from __future__ import annotations

import os
import re
from pathlib import Path

VALID_LLP_STATUSES = {"Draft", "Review", "Accepted", "Active", "Superseded", "Tombstoned"}
SOURCE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".sh", ".swift", ".kt"}


def check_llp_v2(root: Path) -> list[str]:
    """Full LLP v2 structural & @ref validation (compatible with ccheever/llp without separate install)."""
    llp_dir = root / "llp"
    if not llp_dir.exists():
        return []

    errors: list[str] = []
    docs: dict[str, dict] = {}

    for md in sorted(llp_dir.glob("*.md")):
        m = re.match(r"^(\d{4}(?:\.\d{3})*)-([a-z0-9-]+)\.([a-z0-9-]+)\.md$", md.name)
        if not m:
            # Allow simple NNNN-slug.md too, warn/check ID
            m2 = re.match(r"^(\d{4}(?:\.\d{3})*)-", md.name)
            if not m2:
                continue
            doc_id = m2.group(1)
        else:
            doc_id = m.group(1)

        if doc_id in docs:
            errors.append(f"llp/: duplicate LLP number {doc_id} ({md.name})")
            continue

        text = md.read_text(encoding="utf-8")
        status_m = re.search(r"^Status:\s*(\w+)", text, re.MULTILINE)
        status = status_m.group(1) if status_m else ""
        if status and status not in VALID_LLP_STATUSES:
            errors.append(f"{md}: invalid LLP Status '{status}' (allowed: {sorted(VALID_LLP_STATUSES)})")

        if status in {"Accepted", "Active"}:
            bare_inferred = text.lower().count("[inferred]") - text.lower().count("`[inferred]")
            if bare_inferred > 0:
                errors.append(f"{md}: '[inferred]' claim forbidden in {status} LLP document")

        anchors: set[str] = set()
        for hm in re.finditer(r"^#{1,6}\s+(.+)$", text, re.MULTILINE):
            slug = re.sub(r"[^a-z0-9\s-]", "", hm.group(1).strip().lower())
            slug = re.sub(r"\s+", "-", slug)
            anchors.add(slug)

        docs[doc_id] = {"path": md, "status": status or "Unknown", "anchors": anchors}

    # Verify parent existence for dotted sub-LLPs (e.g. 0011.000 requires 0011)
    for doc_id, info in docs.items():
        if "." in doc_id:
            parent_id = doc_id.rsplit(".", 1)[0]
            if parent_id not in docs:
                errors.append(f"{info['path']}: sub-LLP {doc_id} missing parent LLP {parent_id}")

    # Verify overlays: foundation/ links must resolve and be Active; current/ links must resolve
    for overlay in ("foundation", "current"):
        ov_dir = llp_dir / overlay
        if not ov_dir.exists():
            continue
        for entry in sorted(ov_dir.iterdir()):
            target = entry.resolve() if entry.is_symlink() else (ov_dir / entry.read_text(encoding="utf-8").strip()).resolve()
            if not target.exists():
                errors.append(f"llp/{overlay}/{entry.name}: broken overlay link")
                continue
            if overlay == "foundation":
                tm = re.match(r"^(\d{4}(?:\.\d{3})*)-", target.name)
                if tm and tm.group(1) in docs and docs[tm.group(1)]["status"] != "Active":
                    errors.append(
                        f"llp/foundation/{entry.name}: foundation overlay requires Status: Active (got {docs[tm.group(1)]['status']})"
                    )

    # Scan source files for @ref LLP NNNN(.NNN)*#anchor (skipping nested llp/ sub-corpora)
    ref_re = re.compile(r"@ref\s+LLP\s+(\d{4}(?:\.\d{3})*)#([a-z0-9-]+)")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in {"node_modules", "dist", "build"}]
        if Path(dirpath) != root and "llp" in dirnames:
            dirnames[:] = []
            continue
        for fn in filenames:
            path = Path(dirpath) / fn
            if path.suffix not in SOURCE_EXTS:
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for m in ref_re.finditer(content):
                doc_id, anchor = m.group(1), m.group(2)
                if doc_id not in docs:
                    errors.append(f"{path}: broken @ref LLP {doc_id}#{anchor} (doc not found)")
                else:
                    info = docs[doc_id]
                    if info["status"] == "Tombstoned":
                        errors.append(f"{path}: @ref LLP {doc_id}#{anchor} points to Tombstoned doc")
                    elif anchor not in info["anchors"]:
                        errors.append(f"{path}: broken @ref LLP {doc_id}#{anchor} (heading anchor not found)")

    return errors


def check_design_md(root: Path) -> list[str]:
    """Zero-dependency DESIGN.md sanity check: verifies token {path.to.token} references resolve."""
    design_md = root / "DESIGN.md"
    if not design_md.exists():
        return []

    text = design_md.read_text(encoding="utf-8")
    # Collect YAML blocks (frontmatter + ```yaml blocks)
    yaml_blocks: list[str] = []
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                yaml_blocks.append("\n".join(lines[1:i]))
                break
    for m in re.finditer(r"```ya?ml\n(.*?)```", text, re.DOTALL):
        yaml_blocks.append(m.group(1))

    if not yaml_blocks:
        return ["DESIGN.md: no YAML token blocks or frontmatter found"]

    defined_paths: set[str] = set()
    referenced_paths: list[str] = []
    ref_re = re.compile(r"\{([a-zA-Z0-9_.-]+)\}")

    for block in yaml_blocks:
        stack: list[tuple[int, str]] = []
        for raw in block.splitlines():
            clean = raw.split("#", 1)[0].rstrip()
            if not clean.strip() or ":" not in clean:
                continue
            indent = len(clean) - len(clean.lstrip())
            k, v = clean.strip().split(":", 1)
            k = k.strip().strip("\"'")
            v = v.strip()
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, k))
            full_path = ".".join(item[1] for item in stack)
            defined_paths.add(full_path)
            for rm in ref_re.finditer(v):
                referenced_paths.append(rm.group(1))

    errors: list[str] = []
    for ref in referenced_paths:
        if ref not in defined_paths:
            errors.append(f"DESIGN.md: broken token reference '{{{ref}}}'")
    return errors
