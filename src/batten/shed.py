"""Part 1c: Harness Shedding — detects stale rules, dead paths, and model-upgrade pruning candidates."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .context import extract_rationale_comments


def find_dead_backtick_paths(root: Path, text: str) -> list[str]:
    """Find backticked repo-relative paths in AGENTS.src.md that no longer exist on disk."""
    dead: list[str] = []
    # Match backticked paths containing a slash (e.g. `src/foo/bar.ts`, `spec/01-context.md`)
    for m in re.finditer(r"`([a-zA-Z0-9._-]+/[a-zA-Z0-9._/*-]+)`", text):
        raw = m.group(1)
        # Skip glob examples, URLs, flags, or placeholder tokens
        if any(ch in raw for ch in ("*", "<", ">", "{", "}", ":")):
            continue
        if raw.startswith(("http", "origin/", "feat/", "chore/")):
            continue
        candidate = root / raw.rstrip("/")
        if not candidate.exists():
            dead.append(raw)
    return sorted(set(dead))


def analyze_shedding(root: Path) -> dict[str, Any]:
    """Inspect AGENTS.src.md for model-upgrade ablation candidates and dead file references."""
    src = root / "AGENTS.src.md"
    if not src.exists():
        return {"candidates": [], "dead_paths": [], "total_rules": 0}

    text = src.read_text(encoding="utf-8")
    comments = extract_rationale_comments(text)
    candidates = [
        {
            "rule_id": c.get("rule_id", "unknown"),
            "added": c.get("added", ""),
            "model": c.get("model", ""),
            "failure": c.get("failure", ""),
        }
        for c in comments
        if c.get("review_on") == "model_upgrade"
    ]
    dead_paths = find_dead_backtick_paths(root, text)
    return {
        "total_rules": len(comments),
        "candidates": candidates,
        "dead_paths": dead_paths,
    }
