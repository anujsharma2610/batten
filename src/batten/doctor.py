"""Part 6c: Batten Doctor — single-command workspace, harness, drift, and lease health check."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import load_batten_config
from .context import check_context
from .evidence import _path_matches_risk_pattern
from .hooks import parse_simple_hooks_yaml
from .intent import _iter_repo_files, check_invariants
from .rules import check_invariant_rules_drift
from .shed import analyze_shedding
from .skills import check_skills, check_skills_lock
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


def _validate_risk_tier_override_patterns(root: Path, overrides: dict[str, list[str]]) -> tuple[list[str], list[str]]:
    """Validate risk_tier_overrides patterns using the same prefix/token matcher used at runtime."""
    if not overrides:
        return [], []
    errors: list[str] = []
    warnings: list[str] = []
    repo_files = _iter_repo_files(root)
    for tier, patterns in overrides.items():
        for pat in patterns:
            if pat.startswith("/") or ".." in Path(pat).parts or "***" in pat or pat.count("[") != pat.count("]"):
                errors.append(f"malformed risk_tier_overrides.{tier} pattern '{pat}'")
                continue
            if repo_files and not any(_path_matches_risk_pattern(f, pat) for f in repo_files):
                warnings.append(f"risk_tier_overrides.{tier} pattern '{pat}' matches 0 repository files")
    return errors, warnings


_BATTEN_ACTION_USES_RE = re.compile(r"""^\s*-?\s*uses:\s*['"]?([A-Za-z0-9_.-]+/batten)@([^'"\s#]+)""")
_SHA_REF_RE = re.compile(r"^[0-9a-f]{40}$")


def _inspect_ci_gate(root: Path, cfg: dict[str, Any]) -> tuple[str, str]:
    """Advisory: is `batten check --diff` wired into CI, SHA-pinned, and strict about verifier edits?"""
    wf_dir = root / ".github" / "workflows"
    wf_files = (
        sorted(f for f in wf_dir.rglob("*") if f.is_file() and f.suffix.lower() in {".yml", ".yaml"})
        if wf_dir.is_dir()
        else []
    )
    runs_diff_gate = False
    unpinned: list[str] = []
    for wf in wf_files:
        try:
            text = wf.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = wf.relative_to(root).as_posix()
        if re.search(r"batten\s+check\b[^\n]*--diff", text) or "diff_base:" in text:
            runs_diff_gate = True
        for line in text.splitlines():
            m = _BATTEN_ACTION_USES_RE.match(line)
            if m:
                runs_diff_gate = runs_diff_gate or "diff_base" in text
                if not _SHA_REF_RE.match(m.group(2)):
                    unpinned.append(f"{rel} ({m.group(1)}@{m.group(2)})")
    issues: list[str] = []
    if not runs_diff_gate:
        issues.append("no workflow runs `batten check --diff` (the merge gate is the enforcement boundary)")
    if unpinned:
        issues.append("pin the Batten action to a full commit SHA instead of a mutable ref: " + ", ".join(sorted(set(unpinned))))
    if cfg.get("fail_on_verifier_modified") is not True:
        issues.append("`fail_on_verifier_modified` is off, so verifier/workflow edits only warn")
    if issues:
        return "warn", "; ".join(issues)
    return "ok", "diff gate wired, SHA-pinned, strict on verifier edits (also make it a required status check)"


def _inspect_sandbox(root: Path, hooks_text: str) -> tuple[str, str] | None:
    """Advisory: shell-guard is a guardrail, so recommend a harness sandbox when it is configured."""
    if "builtin:shell-guard" not in hooks_text:
        return None
    found: list[str] = []
    claude = root / ".claude" / "settings.json"
    try:
        data = json.loads(claude.read_text(encoding="utf-8")) if claude.is_file() else {}
        sb = data.get("sandbox") if isinstance(data, dict) else None
        if isinstance(sb, dict) and sb.get("enabled") is True:
            found.append("claude")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        pass
    codex = root / ".codex" / "config.toml"
    try:
        if codex.is_file() and re.search(r'^\s*sandbox_mode\s*=\s*"(?:workspace-write|read-only)"', codex.read_text(encoding="utf-8"), re.M):
            found.append("codex")
    except (OSError, UnicodeDecodeError):
        pass
    if found:
        return "ok", f"harness sandbox configured in repo settings ({', '.join(found)})"
    return (
        "warn",
        "builtin:shell-guard is a guardrail, not a sandbox; no repo-level harness sandbox found "
        "(enable Claude Code `sandbox.enabled` / Codex `sandbox_mode`, or run agents in a container/VM)",
    )


def run_doctor(root: Path, *, include_shed: bool = False) -> dict[str, Any]:
    """Inspect environment, harness wiring, compile drift, invariants, skill lockfile, and leases."""
    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Python & Git runtime
    py_ok = sys.version_info >= (3, 9)
    add(
        "python",
        "ok" if py_ok else "error",
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        + ("" if py_ok else " (requires >=3.9)"),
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
                        else:
                            valid_triggers = {"PreToolUse", "PostToolUse", "PostFileSave", "Stop"}
                            phase_to_trigger = {
                                "pre_shell": "PreToolUse",
                                "pre_write": "PreToolUse",
                                "post_edit": "PostToolUse",
                                "pre_stop": "Stop",
                            }
                            bad_entry = False
                            compiled_entries: list[tuple[str, str, str]] = []
                            for item in khooks:
                                trig = item.get("trigger") if isinstance(item, dict) else None
                                action = item.get("action") if isinstance(item, dict) else None
                                if (
                                    not isinstance(item, dict)
                                    or not isinstance(item.get("name"), str)
                                    or not item["name"].strip()
                                    or not isinstance(trig, str)
                                    or trig not in valid_triggers
                                    or not isinstance(action, dict)
                                    or action.get("type") != "command"
                                    or not isinstance(action.get("command"), str)
                                    or not action["command"].strip()
                                ):
                                    bad_entry = True
                                    break
                                compiled_entries.append((item["name"].strip(), trig, action["command"]))
                            if bad_entry:
                                invalid_targets.append(
                                    f"{t} ({rel}: hook entries must have name, valid trigger, and command action)"
                                )
                            else:
                                missing_declared: list[str] = []
                                for h in expected_kiro:
                                    hid = str(h.get("id", "unnamed"))
                                    phase = str(h.get("phase", ""))
                                    exp_trig = phase_to_trigger.get(phase)
                                    if exp_trig and not any(
                                        name == hid and trig == exp_trig and f"hook --adapter kiro {phase}" in cmd
                                        for name, trig, cmd in compiled_entries
                                    ):
                                        missing_declared.append(f"{hid} ({exp_trig})")
                                if missing_declared:
                                    invalid_targets.append(
                                        f"{t} ({rel}: missing declared hook(s): {', '.join(missing_declared)})"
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

    # 4. Invariants, Compiled Scoped Rules & Skill Policy
    inv_errs = check_invariants(root)
    if inv_errs:
        add("invariants", "error", "; ".join(inv_errs))
    else:
        inv_dir = root / "batten" / "invariants"
        count = len(list(inv_dir.rglob("*.md"))) if inv_dir.is_dir() else 0
        add("invariants", "ok", f"{count} invariant contract(s) valid")

    cfg, cfg_errs = load_batten_config(root)
    if cfg_errs:
        add("config", "error", "; ".join(cfg_errs))
    elif (root / ".batten" / "config.json").exists():
        add("config", "ok", ".batten/config.json valid")

    if cfg.get("risk_tier_overrides"):
        rto_errs, rto_warns = _validate_risk_tier_override_patterns(root, cfg["risk_tier_overrides"])
        if rto_errs:
            add("risk_tier_overrides", "error", "; ".join(rto_errs))
        elif rto_warns:
            add("risk_tier_overrides", "warn", "; ".join(rto_warns))
        else:
            total_pats = sum(len(v) for v in cfg["risk_tier_overrides"].values())
            add("risk_tier_overrides", "ok", f"{total_pats} pattern(s) validated")

    gate_status, gate_detail = _inspect_ci_gate(root, cfg)
    add("ci_gate", gate_status, gate_detail)
    hooks_path = root / "hooks.yaml"
    try:
        hooks_text = hooks_path.read_text(encoding="utf-8") if hooks_path.is_file() else ""
    except (OSError, UnicodeDecodeError):
        hooks_text = ""
    sandbox = _inspect_sandbox(root, hooks_text)
    if sandbox is not None:
        add("sandbox", sandbox[0], sandbox[1])

    rule_targets = cfg.get("rule_targets", [])
    if rule_targets:
        rule_errs = check_invariant_rules_drift(root)
        if rule_errs:
            add("scoped_rules", "error", "; ".join(rule_errs))
        else:
            add("scoped_rules", "ok", f"compiled scoped rules in sync ({', '.join(rule_targets)})")

    skill_errs, skill_warns = check_skills(root)
    lock_errs = check_skills_lock(root)
    all_skill_errs = [e for e in (skill_errs + lock_errs) if e not in cfg_errs]
    if all_skill_errs:
        add("skill_policy", "error", "; ".join(all_skill_errs))
    elif skill_warns:
        add("skill_policy", "warn", "; ".join(skill_warns))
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

    shed_report: dict[str, Any] | None = None
    if include_shed:
        shed_report = analyze_shedding(root)
        cand_ids = [c.get("rule_id", "unknown") for c in shed_report.get("candidates", [])]
        dead = shed_report.get("dead_paths", [])
        if dead:
            add("shed", "error", f"{len(dead)} dead path(s) in AGENTS.src.md: {', '.join(dead)}")
        elif cand_ids:
            add("shed", "warn", f"{len(cand_ids)} model-upgrade shedding candidate(s): {', '.join(cand_ids)}")
        else:
            add("shed", "ok", f"{shed_report.get('total_rules', 0)} rule(s) audited; no shedding candidates or dead paths")

    installed_clis = [c for c in AGENT_CLIS if shutil.which(c)]
    errors = [c for c in checks if c["status"] == "error"]
    warnings = [c for c in checks if c["status"] == "warn"]
    result: dict[str, Any] = {
        "ok": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "checks": checks,
        "installed_clis": installed_clis,
    }
    if shed_report is not None:
        result["shed"] = shed_report
    return result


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
