"""Lean repository budget configuration (.batten/config.json)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_MAX_ACTIVE_SKILLS = 25
DEFAULT_MAX_SKILL_META_CHARS = 8_000
ALLOWED_CONFIG_KEYS = {"max_active_skills", "max_skill_meta_chars"}


def load_batten_config(root: Path) -> tuple[dict[str, int], list[str]]:
    """Load optional .batten/config.json numeric budget overrides with strict validation."""
    defaults: dict[str, int] = {
        "max_active_skills": DEFAULT_MAX_ACTIVE_SKILLS,
        "max_skill_meta_chars": DEFAULT_MAX_SKILL_META_CHARS,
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
    for key in sorted(ALLOWED_CONFIG_KEYS):
        if key not in raw:
            continue
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            errors.append(f".batten/config.json: '{key}' must be a positive integer (got {val!r})")
        else:
            config[key] = val
    return config, errors
