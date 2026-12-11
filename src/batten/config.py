"""Lean repository configuration (.batten/config.json)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_MAX_ACTIVE_SKILLS = 25
DEFAULT_MAX_SKILL_META_CHARS = 8_000
SUPPORTED_RULE_TARGETS = ("cursor", "claude", "copilot", "kiro")
ALLOWED_RISK_TIERS = ("critical", "high", "low")
ALLOWED_CONFIG_KEYS = {
    "max_active_skills",
    "max_skill_meta_chars",
    "rule_targets",
    "tests_not_weakened_ignore",
    "risk_tier_overrides",
    "fail_on_verifier_modified",
}


def load_batten_config(root: Path) -> tuple[dict[str, Any], list[str]]:
    """Load optional .batten/config.json settings with strict key and type validation."""
    defaults: dict[str, Any] = {
        "max_active_skills": DEFAULT_MAX_ACTIVE_SKILLS,
        "max_skill_meta_chars": DEFAULT_MAX_SKILL_META_CHARS,
        "rule_targets": [],
        "tests_not_weakened_ignore": [],
        "risk_tier_overrides": {},
        "fail_on_verifier_modified": False,
    }
    batten_dir = root / ".batten"
    cfg_path = batten_dir / "config.json"
    if batten_dir.is_symlink():
        return defaults, [".batten: symlinked config directory forbidden"]
    if not cfg_path.exists() and not cfg_path.is_symlink():
        return defaults, []
    if cfg_path.is_symlink() or not cfg_path.is_file():
        return defaults, [f"{cfg_path.relative_to(root).as_posix()}: config must be a regular non-symlink file"]
    try:
        raw: Any = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return defaults, [f".batten/config.json: invalid UTF-8 or JSON ({exc})"]
    if not isinstance(raw, dict):
        return defaults, [".batten/config.json: root must be a JSON object"]

    errors: list[str] = []
    unknown = sorted(set(raw.keys()) - ALLOWED_CONFIG_KEYS)
    if unknown:
        errors.append(
            f".batten/config.json: unknown key(s) {unknown} (allowed: {sorted(ALLOWED_CONFIG_KEYS)})"
        )

    config = dict(defaults)
    for key in ("max_active_skills", "max_skill_meta_chars"):
        if key not in raw:
            continue
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            errors.append(f".batten/config.json: '{key}' must be a positive integer (got {val!r})")
        else:
            config[key] = val

    if "rule_targets" in raw:
        rt = raw["rule_targets"]
        if not isinstance(rt, list) or not all(isinstance(x, str) for x in rt):
            errors.append(".batten/config.json: 'rule_targets' must be a list of strings")
        else:
            bad_rt = sorted(set(rt) - set(SUPPORTED_RULE_TARGETS))
            if bad_rt:
                errors.append(
                    f".batten/config.json: unknown 'rule_targets' {bad_rt} (allowed: {list(SUPPORTED_RULE_TARGETS)})"
                )
            else:
                config["rule_targets"] = list(dict.fromkeys(rt))

    if "tests_not_weakened_ignore" in raw:
        ig = raw["tests_not_weakened_ignore"]
        if not isinstance(ig, list) or not all(isinstance(x, str) and x.strip() for x in ig):
            errors.append(".batten/config.json: 'tests_not_weakened_ignore' must be a list of non-empty glob strings")
        else:
            config["tests_not_weakened_ignore"] = [x.strip() for x in ig]

    if "risk_tier_overrides" in raw:
        rto = raw["risk_tier_overrides"]
        if not isinstance(rto, dict):
            errors.append(".batten/config.json: 'risk_tier_overrides' must be a JSON object")
        else:
            bad_tiers = sorted(set(rto.keys()) - set(ALLOWED_RISK_TIERS))
            if bad_tiers:
                errors.append(
                    f".batten/config.json: unknown 'risk_tier_overrides' tier(s) {bad_tiers} (allowed: {list(ALLOWED_RISK_TIERS)})"
                )
            cleaned_rto: dict[str, list[str]] = {}
            for tier, pats in rto.items():
                if tier not in ALLOWED_RISK_TIERS:
                    continue
                if not isinstance(pats, list) or not all(isinstance(p, str) and p.strip() for p in pats):
                    errors.append(f".batten/config.json: 'risk_tier_overrides.{tier}' must be a list of non-empty strings")
                else:
                    cleaned_rto[tier] = [p.strip() for p in pats]
            config["risk_tier_overrides"] = cleaned_rto

    if "fail_on_verifier_modified" in raw:
        fvm = raw["fail_on_verifier_modified"]
        if not isinstance(fvm, bool):
            errors.append(f".batten/config.json: 'fail_on_verifier_modified' must be a boolean (got {fvm!r})")
        else:
            config["fail_on_verifier_modified"] = fvm

    return config, errors
