"""Part 7a: Honest, descriptive repository inventory (`batten status`) — zero gamified badges or placeholder scaffolding."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .intent import load_invariants
from .skills import discover_skill_dirs

_INV_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".expo",
    "coverage",
    ".agent",
    ".batten",
}

_INV_CODE_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".java", ".kt", ".swift", ".rb", ".c", ".cpp", ".h", ".cs",
}


def _inv_has_any(root: Path, candidates: list[str]) -> bool:
    for rel in candidates:
        if "*" in rel:
            if any(root.glob(rel)):
                return True
        elif (root / rel).exists():
            return True
    return False


def _inv_estimate_loc(root: Path, max_files: int = 2500) -> int:
    total = 0
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _INV_SKIP_DIRS]
        for fname in filenames:
            if Path(fname).suffix.lower() not in _INV_CODE_EXTS:
                continue
            fpath = Path(dirpath) / fname
            try:
                with fpath.open("rb") as fh:
                    total += sum(1 for _ in fh)
            except OSError:
                continue
            seen += 1
            if seen >= max_files:
                return total
    return total


def inspect_repo_status(root: Path) -> dict[str, Any]:
    """Return factual inventory of repo governance artifacts without gamified maturity scores."""
    est_loc = _inv_estimate_loc(root)
    skill_dirs = [d for d in discover_skill_dirs(root) if not d.is_symlink() and (d / "SKILL.md").exists()]
    profile = "skill-pack" if (skill_dirs and est_loc == 0) else "code"

    invariants, _ = load_invariants(root)
    active_invariants = sum(1 for inv in invariants.values() if inv.get("status") == "active")

    policy_file = (
        ".batten/skill-policy.json"
        if (root / ".batten" / "skill-policy.json").exists()
        else ("skills-lock.json" if (root / "skills-lock.json").exists() else None)
    )

    return {
        "profile": profile,
        "estimated_loc": est_loc,
        "skills_count": len(skill_dirs),
        "skill_policy_file": policy_file,
        "invariants_active": active_invariants,
        "invariants_total": len(invariants),
        "agents_md": (root / "AGENTS.md").exists(),
        "agents_src_md": (root / "AGENTS.src.md").exists(),
        "claude_md": (root / "CLAUDE.md").exists(),
        "gemini_settings": (root / ".gemini" / "settings.json").exists(),
        "codex_hooks": (root / ".codex" / "hooks.json").exists(),
        "continuity_md": (root / ".agent" / "CONTINUITY.md").exists(),
        "hooks_yaml": (root / "hooks.yaml").exists(),
        "ci_workflows": _inv_has_any(root, [".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml"]),
        "tests_present": _inv_has_any(root, ["tests", "test", "__tests__", "**/*.test.*", "**/*.spec.*"]),
        "llp_present": (root / "llp").is_dir(),
        "design_md_present": (root / "DESIGN.md").exists(),
    }


def format_status_terminal(status: dict[str, Any]) -> str:
    yn = lambda b: "yes" if b else "no"
    lines = [
        f"Batten Repo Status [{status['profile']}] (estimated LOC: {status['estimated_loc']:,})",
        f"  Skills discovered:  {status['skills_count']}",
        f"  Skill policy file:  {status['skill_policy_file'] or 'none (run `batten lock`)'}",
        f"  Executable intents: {status['invariants_active']} active / {status['invariants_total']} total",
        f"  AGENTS.md / src:    {yn(status['agents_md'])} / {yn(status['agents_src_md'])} (CLAUDE.md: {yn(status['claude_md'])}, Gemini: {yn(status['gemini_settings'])})",
        f"  hooks.yaml / Codex: {yn(status['hooks_yaml'])} / {yn(status['codex_hooks'])} (CONTINUITY.md: {yn(status['continuity_md'])})",
        f"  CI / tests:         {yn(status['ci_workflows'])} / {yn(status['tests_present'])}",
        f"  Optional LLP/DESIGN:{yn(status['llp_present'])} / {yn(status['design_md_present'])}",
    ]
    return "\n".join(lines)
