"""Lean repository configuration (.batten/config.json)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_MAX_ACTIVE_SKILLS = 25
DEFAULT_MAX_SKILL_META_CHARS = 8_000
SUPPORTED_RULE_TARGETS = ("cursor", "claude", "copilot", "kiro")
ALLOWED_RISK_TIERS = ("critical", "high", "low")
SUPPORTED_SHELL_GUARD_PRESETS = ("shared-checkout", "ios-simulator", "local-db")
ALLOWED_SHELL_GUARD_KEYS = {"presets", "deny"}
ALLOWED_SHELL_GUARD_DENY_KEYS = {"id", "reason", "remediation", "argv", "any_args", "unless_args", "script"}
ALLOWED_ROLE_KEYS = {"authors", "allow_write", "deny_write"}
ALLOWED_CONFIG_KEYS = {
    "max_active_skills",
    "max_skill_meta_chars",
    "rule_targets",
    "tests_not_weakened_ignore",
    "risk_tier_overrides",
    "fail_on_verifier_modified",
    "verifier_paths",
    "shell_guard",
    "roles",
}


def _validate_shell_guard_config(raw_sg: Any, errors: list[str]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {"presets": [], "deny": []}
    if not isinstance(raw_sg, dict):
        errors.append(".batten/config.json: 'shell_guard' must be a JSON object")
        return cleaned
    unknown = sorted(set(raw_sg.keys()) - ALLOWED_SHELL_GUARD_KEYS)
    if unknown:
        errors.append(
            f".batten/config.json: unknown 'shell_guard' key(s) {unknown} (allowed: {sorted(ALLOWED_SHELL_GUARD_KEYS)})"
        )
    if "presets" in raw_sg:
        presets = raw_sg["presets"]
        if not isinstance(presets, list) or not all(isinstance(p, str) for p in presets):
            errors.append(".batten/config.json: 'shell_guard.presets' must be a list of strings")
        else:
            bad_presets = sorted(set(presets) - set(SUPPORTED_SHELL_GUARD_PRESETS))
            if bad_presets:
                errors.append(
                    f".batten/config.json: unknown 'shell_guard.presets' {bad_presets} "
                    f"(allowed: {list(SUPPORTED_SHELL_GUARD_PRESETS)})"
                )
            else:
                cleaned["presets"] = list(dict.fromkeys(presets))

    if "deny" in raw_sg:
        deny = raw_sg["deny"]
        if not isinstance(deny, list):
            errors.append(".batten/config.json: 'shell_guard.deny' must be a list of rule objects")
        else:
            seen_ids: set[str] = set()
            valid_rules: list[dict[str, Any]] = []
            for idx, item in enumerate(deny):
                prefix = f".batten/config.json: 'shell_guard.deny[{idx}]'"
                if not isinstance(item, dict):
                    errors.append(f"{prefix} must be a JSON object")
                    continue
                bad_keys = sorted(set(item.keys()) - ALLOWED_SHELL_GUARD_DENY_KEYS)
                if bad_keys:
                    errors.append(f"{prefix} has unknown key(s) {bad_keys} (allowed: {sorted(ALLOWED_SHELL_GUARD_DENY_KEYS)})")
                    continue
                rule_id = item.get("id")
                if not isinstance(rule_id, str) or not rule_id.strip():
                    errors.append(f"{prefix} requires a non-empty string 'id'")
                    continue
                rule_id = rule_id.strip()
                if rule_id in seen_ids:
                    errors.append(f"{prefix} duplicate deny rule id '{rule_id}'")
                    continue
                seen_ids.add(rule_id)

                reason = item.get("reason")
                if not isinstance(reason, str) or not reason.strip():
                    errors.append(f"{prefix} ('{rule_id}') requires a non-empty string 'reason'")
                    continue

                remediation = item.get("remediation")
                if remediation is not None and (not isinstance(remediation, str) or not remediation.strip()):
                    errors.append(f"{prefix} ('{rule_id}') 'remediation' must be a non-empty string")
                    continue

                has_argv = "argv" in item
                has_script = "script" in item
                if has_argv == has_script:
                    errors.append(f"{prefix} ('{rule_id}') must specify exactly one of 'argv' or 'script'")
                    continue

                rule_out: dict[str, Any] = {
                    "id": rule_id,
                    "reason": reason.strip(),
                }
                if remediation:
                    rule_out["remediation"] = remediation.strip()

                if has_argv:
                    argv = item["argv"]
                    if not isinstance(argv, list) or not argv or not all(isinstance(t, str) and t.strip() for t in argv):
                        errors.append(f"{prefix} ('{rule_id}') 'argv' must be a non-empty list of non-empty strings")
                        continue
                    rule_out["argv"] = [t.strip() for t in argv]
                else:
                    script = item["script"]
                    if not isinstance(script, str) or not script.strip():
                        errors.append(f"{prefix} ('{rule_id}') 'script' must be a non-empty string")
                        continue
                    rule_out["script"] = script.strip()

                bad_opt = False
                for opt_key in ("any_args", "unless_args"):
                    if opt_key in item:
                        val = item[opt_key]
                        if not isinstance(val, list) or not all(isinstance(t, str) and t.strip() for t in val):
                            errors.append(f"{prefix} ('{rule_id}') '{opt_key}' must be a list of non-empty strings")
                            bad_opt = True
                        else:
                            rule_out[opt_key] = [t.strip() for t in val]
                if not bad_opt:
                    valid_rules.append(rule_out)
            cleaned["deny"] = valid_rules
    return cleaned


def _validate_roles_config(raw_roles: Any, errors: list[str]) -> dict[str, dict[str, list[str]]]:
    cleaned: dict[str, dict[str, list[str]]] = {}
    if not isinstance(raw_roles, dict):
        errors.append(".batten/config.json: 'roles' must be a JSON object mapping role names to rules")
        return cleaned
    for role_name, role_val in raw_roles.items():
        if not isinstance(role_name, str) or not role_name.strip():
            errors.append(".batten/config.json: 'roles' keys must be non-empty strings")
            continue
        rname = role_name.strip()
        prefix = f".batten/config.json: 'roles.{rname}'"
        if not isinstance(role_val, dict):
            errors.append(f"{prefix} must be a JSON object")
            continue
        bad_keys = sorted(set(role_val.keys()) - ALLOWED_ROLE_KEYS)
        if bad_keys:
            errors.append(f"{prefix} has unknown key(s) {bad_keys} (allowed: {sorted(ALLOWED_ROLE_KEYS)})")
            continue
        role_out: dict[str, list[str]] = {"authors": [], "allow_write": [], "deny_write": []}
        valid = True
        for field in ("authors", "allow_write", "deny_write"):
            if field in role_val:
                val = role_val[field]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    errors.append(f"{prefix}.{field} must be a list of non-empty strings")
                    valid = False
                else:
                    role_out[field] = [x.strip() for x in val]
        if valid:
            cleaned[rname] = role_out
    return cleaned


def load_batten_config(root: Path) -> tuple[dict[str, Any], list[str]]:
    """Load optional .batten/config.json settings with strict key and type validation."""
    defaults: dict[str, Any] = {
        "max_active_skills": DEFAULT_MAX_ACTIVE_SKILLS,
        "max_skill_meta_chars": DEFAULT_MAX_SKILL_META_CHARS,
        "rule_targets": [],
        "tests_not_weakened_ignore": [],
        "risk_tier_overrides": {},
        "fail_on_verifier_modified": False,
        "verifier_paths": [],
        "shell_guard": {"presets": [], "deny": []},
        "roles": {},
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

    if "verifier_paths" in raw:
        vp = raw["verifier_paths"]
        if not isinstance(vp, list) or not all(isinstance(x, str) and x.strip() for x in vp):
            errors.append(".batten/config.json: 'verifier_paths' must be a list of non-empty glob strings")
        else:
            config["verifier_paths"] = list(dict.fromkeys(x.strip() for x in vp))

    if "shell_guard" in raw:
        config["shell_guard"] = _validate_shell_guard_config(raw["shell_guard"], errors)

    if "roles" in raw:
        config["roles"] = _validate_roles_config(raw["roles"], errors)

    return config, errors
