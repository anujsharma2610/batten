"""Part 6c: Batten Doctor — single-command workspace, harness, drift, and lease health check."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .context import check_context
from .hooks import parse_simple_hooks_yaml
from .intent import check_invariants
from .skills import check_skills_lock
from .worktree import list_leases

TARGET_EXPECTED_FILES = {
    "claude": ".claude/settings.json",
    "gemini": ".gemini/settings.json",
    "codex": ".codex/hooks.json",
    "cursor": ".cursor/hooks.json",
    "copilot": ".github/hooks/batten.json",
    "windsurf": ".windsurf/hooks.json",
    "kiro": ".kiro/hooks/batten.json",
    "git": "lefthook.yml",
}

AGENT_CLIS = ("claude", "codex", "gemini", "cursor", "gh", "kiro", "opencode", "uv")


def run_doctor(root: Path) -> dict[str, Any]:
    """Inspect environment, harness wiring, compile drift, invariants, skill lockfile, and leases."""
    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Python & Git runtime
    py_ok = sys.version_info >= (3, 10)
    add(
        "python",
        "ok" if py_ok else "error",
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        + ("" if py_ok else " (requires >=3.10)"),
    )
    git_bin = shutil.which("git")
    if git_bin:
        res = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=str(root), capture_output=True, text=True)
        add("git", "ok" if res.returncode == 0 else "warn", "git repo detected" if res.returncode == 0 else "not inside a git repository")
    else:
        add("git", "warn", "git executable not found on PATH")

    # 2. Context / AGENTS.md compile drift
    ctx_errs, _ = check_context(root)
    if ctx_errs:
        add("context", "error", "; ".join(ctx_errs))
    elif (root / "AGENTS.src.md").exists():
        add("context", "ok", "AGENTS.src.md and AGENTS.md are in sync")
    else:
        add("context", "warn", "AGENTS.src.md not initialized (run `batten init`)")

    # 3. Hooks compilation coverage & compiled config syntax validation
    hooks_file = root / "hooks.yaml"
    if hooks_file.exists():
        try:
            parsed = parse_simple_hooks_yaml(hooks_file.read_text(encoding="utf-8"))
            declared_targets = sorted({t for h in parsed for t in h.get("targets", [])})
            missing_targets: list[str] = []
            invalid_targets: list[str] = []
            for t in declared_targets:
                rel = TARGET_EXPECTED_FILES.get(t)
                if not rel:
                    continue
                tpath = root / rel
                if not tpath.exists():
                    missing_targets.append(f"{t} ({rel})")
                    continue
                if tpath.suffix == ".json":
                    try:
                        data = json.loads(tpath.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        invalid_targets.append(f"{t} ({rel}: invalid JSON: {exc})")
                        continue
                    if not isinstance(data, dict):
                        invalid_targets.append(f"{t} ({rel}: root must be a JSON object)")
                    elif t == "kiro":
                        khooks = data.get("hooks")
                        expected_kiro = [h for h in parsed if "kiro" in h.get("targets", [])]
                        if data.get("version") != "v1" or not isinstance(khooks, list):
                            invalid_targets.append(f"{t} ({rel}: expected version 'v1' and hooks list)")
                        elif len(khooks) < len(expected_kiro):
                            invalid_targets.append(
                                f"{t} ({rel}: expected at least {len(expected_kiro)} hook(s), found {len(khooks)})"
                            )
                        else:
                            valid_triggers = {"PreToolUse", "PostToolUse", "PostFileSave", "Stop"}
                            bad_entry = False
                            for item in khooks:
                                if (
                                    not isinstance(item, dict)
                                    or not isinstance(item.get("name"), str)
                                    or not item["name"].strip()
                                    or item.get("trigger") not in valid_triggers
                                    or not isinstance(item.get("action"), dict)
                                    or item["action"].get("type") != "command"
                                    or not isinstance(item["action"].get("command"), str)
                                    or not item["action"]["command"].strip()
                                ):
                                    bad_entry = True
                                    break
                            if bad_entry:
                                invalid_targets.append(
                                    f"{t} ({rel}: hook entries must have name, valid trigger, and command action)"
                                )
                    elif not isinstance(data.get("hooks"), dict) or not data.get("hooks"):
                        invalid_targets.append(f"{t} ({rel}: missing non-empty 'hooks' object)")
            issues: list[str] = []
            if missing_targets:
                issues.append(f"uncompiled hook targets: {', '.join(missing_targets)} (run `batten compile`)")
            if invalid_targets:
                issues.append(f"invalid compiled hook configs: {', '.join(invalid_targets)}")
            if issues:
                add("hooks", "error", "; ".join(issues))
            else:
                add("hooks", "ok", f"{len(parsed)} hook(s) compiled across {', '.join(declared_targets) or 'none'}")
        except ValueError as exc:
            add("hooks", "error", str(exc))
    else:
        add("hooks", "warn", "hooks.yaml not present (optional; add for cross-harness safety hooks)")

    # 4. Invariants & Skill Policy
    inv_errs = check_invariants(root)
    if inv_errs:
        add("invariants", "error", "; ".join(inv_errs))
    else:
        inv_dir = root / "batten" / "invariants"
        count = len(list(inv_dir.rglob("*.md"))) if inv_dir.is_dir() else 0
        add("invariants", "ok", f"{count} invariant contract(s) valid")

    lock_errs = check_skills_lock(root)
    if lock_errs:
        add("skill_policy", "error", "; ".join(lock_errs))
    else:
        add("skill_policy", "ok", "skill policy lockfile valid")

    # 5. Pointer files & Worktree leases
    pointers = {
        "CLAUDE.md": (root / "CLAUDE.md").exists(),
        ".gemini/settings.json": (root / ".gemini" / "settings.json").exists(),
        ".github/copilot-instructions.md": (root / ".github" / "copilot-instructions.md").exists(),
        ".junie/guidelines.md": (root / ".junie" / "guidelines.md").exists(),
    }
    active_pointers = [k for k, v in pointers.items() if v]
    add("harness_pointers", "ok" if active_pointers else "warn", ", ".join(active_pointers) if active_pointers else "none")

    leases = list_leases(root)
    add("leases", "ok", f"{len(leases)} active worktree lease(s)")

    installed_clis = [c for c in AGENT_CLIS if shutil.which(c)]
    errors = [c for c in checks if c["status"] == "error"]
    warnings = [c for c in checks if c["status"] == "warn"]
    return {
        "ok": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "checks": checks,
        "installed_clis": installed_clis,
    }


def format_doctor_terminal(report: dict[str, Any]) -> str:
    icons = {"ok": "✓", "warn": "⚠", "error": "✗"}
    lines = ["Batten Doctor"]
    for c in report["checks"]:
        lines.append(f"  {icons.get(c['status'], '•')} {c['name']}: {c['detail']}")
    clis = ", ".join(report["installed_clis"]) if report["installed_clis"] else "none detected"
    lines.append(f"  ℹ local CLIs on PATH: {clis}")
    summary = "healthy" if report["ok"] else f"{report['error_count']} error(s), {report['warning_count']} warning(s)"
    lines.append(f"Summary: {summary}")
    return "\n".join(lines)
