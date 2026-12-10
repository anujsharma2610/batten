"""Part 4: Strict 6-key SKILL.md validator, deterministic SHA-256, and closed-inventory skill policy."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .config import load_batten_config

ALLOWED_SKILL_KEYS = {
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
}
ECOSYSTEM_SKILL_KEYS = {
    "version",
    "disable-model-invocation",
    "user-invocable",
    "argument-hint",
}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_ACTIVE_SKILLS = 25
MAX_SKILL_META_CHARS = 8_000


def parse_skill_frontmatter(skill_md: Path) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse SKILL.md YAML frontmatter supporting folded/literal block scalars and duplicate-key rejection."""
    try:
        text = skill_md.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"{skill_md}: unreadable or invalid UTF-8 ({exc})"]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, [f"{skill_md}: '---' must appear on line 1 (Gemini CLI requirement)"]
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, [f"{skill_md}: unterminated YAML frontmatter"]

    fm: dict[str, Any] = {}
    errors: list[str] = []
    block_key: str | None = None
    block_mode: str | None = None  # "folded" | "literal" | "plain" | "map"
    block_lines: list[str] = []

    def flush_block() -> None:
        nonlocal block_key, block_mode, block_lines
        if block_key is not None and block_mode in ("folded", "literal", "plain"):
            sep = "\n" if block_mode == "literal" else " "
            val = sep.join(ln.strip() if block_mode != "literal" else ln for ln in block_lines).strip()
            if block_mode == "plain" and len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            fm[block_key] = val
        block_key = None
        block_mode = None
        block_lines = []

    for raw in lines[1:end_idx]:
        if block_key is not None and (raw.startswith((" ", "\t")) or not raw.strip()):
            stripped = raw.strip()
            if block_mode == "map":
                if stripped and not stripped.startswith("#") and ":" in raw:
                    mk, mv = stripped.split(":", 1)
                    fm.setdefault(block_key, {})[mk.strip()] = mv.strip().strip("\"'")
            elif block_mode == "plain":
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped == "-" or stripped.startswith("- "):
                    errors.append(f"{skill_md}: YAML list not supported for scalar key '{block_key}'")
                    continue
                if not block_lines and stripped.startswith(("[", "{")):
                    errors.append(f"{skill_md}: YAML flow collection not supported for scalar key '{block_key}'")
                    continue
                if re.match(r"^[A-Za-z0-9_-]+:\s*(?:\S.*)?$", stripped):
                    errors.append(f"{skill_md}: nested YAML map not supported for scalar key '{block_key}'")
                    continue
                block_lines.append(stripped)
            else:
                block_lines.append(raw.lstrip() if block_mode == "folded" else raw.lstrip(" \t"))
            continue

        flush_block()
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if ":" not in raw:
            errors.append(f"{skill_md}: malformed YAML line '{raw.strip()}'")
            continue
        k, v = raw.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k in fm:
            errors.append(f"{skill_md}: duplicate top-level YAML key '{k}'")
            continue
        if v in (">", ">-", ">+"):
            block_key, block_mode, block_lines = k, "folded", []
            fm[k] = ""
        elif v in ("|", "|-", "|+"):
            block_key, block_mode, block_lines = k, "literal", []
            fm[k] = ""
        elif not v:
            if k == "metadata":
                block_key, block_mode, block_lines = k, "map", []
                fm[k] = {}
            else:
                block_key, block_mode, block_lines = k, "plain", []
                fm[k] = ""
        else:
            if k != "metadata" and v.startswith(("[", "{")):
                errors.append(f"{skill_md}: YAML flow collection not supported for scalar key '{k}'")
                continue
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                v = v[1:-1]
            fm[k] = v

    flush_block()
    return fm, errors


def compute_dir_sha256(directory: Path) -> tuple[str | None, list[str]]:
    """Deterministic SHA-256 over LF-normalized text files, UTF-8 sorted paths, rejecting symlinks (including root)."""
    if directory.is_symlink():
        return None, [f"symlink directory forbidden in skill tree: {directory}"]
    if not directory.is_dir():
        return None, [f"skill path is not a directory: {directory}"]

    errors: list[str] = []
    entries: list[tuple[str, Path]] = []
    for root_dir, dirnames, filenames in os.walk(directory, followlinks=False):
        root_p = Path(root_dir)
        for d in sorted(dirnames):
            dp = root_p / d
            if dp.is_symlink():
                errors.append(f"symlink directory forbidden in skill tree: {dp}")
        for fn in sorted(filenames):
            fp = root_p / fn
            if fp.is_symlink():
                errors.append(f"symlink file forbidden in skill tree: {fp}")
            else:
                rel = fp.relative_to(directory).as_posix()
                entries.append((rel, fp))
    if errors:
        return None, errors
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    h = hashlib.sha256()
    for rel, fp in entries:
        raw = fp.read_bytes()
        try:
            normalized = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
        except UnicodeDecodeError:
            normalized = raw
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(str(len(normalized)).encode("ascii"))
        h.update(b"\x00")
        h.update(normalized)
    return h.hexdigest(), []


def has_symlink_ancestor(path: Path, root: Path) -> bool:
    """Return True if path or any ancestor between root and path is a symlink."""
    try:
        rel = path.relative_to(root)
    except ValueError:
        return path.is_symlink()
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def discover_skill_dirs(root: Path) -> list[Path]:
    dirs: list[Path] = []
    for base in (root / "skills", root / ".agents" / "skills", root / "src" / "skills"):
        if base.is_symlink():
            dirs.append(base)
            continue
        if base.exists():
            for child in sorted(base.iterdir()):
                if child.is_dir() or child.is_symlink():
                    dirs.append(child)
    return dirs


def check_skills(root: Path) -> tuple[list[str], list[str]]:
    config, cfg_errs = load_batten_config(root)
    errors: list[str] = list(cfg_errs)
    warnings: list[str] = []
    discovered: list[tuple[Path, dict[str, Any]]] = []
    seen_names: dict[str, Path] = {}

    for child in discover_skill_dirs(root):
        if has_symlink_ancestor(child, root):
            errors.append(f"directory symlink or symlinked ancestor forbidden (skipped by Antigravity & hash risk): {child}")
            continue
        sfile = child / "SKILL.md"
        if not sfile.exists():
            errors.append(f"missing SKILL.md inside {child}")
            continue
        fm, fm_errs = parse_skill_frontmatter(sfile)
        errors.extend(fm_errs)
        if fm is None:
            continue
        unknown = set(fm.keys()) - ALLOWED_SKILL_KEYS - ECOSYSTEM_SKILL_KEYS
        if unknown:
            errors.append(
                f"{sfile}: unknown top-level frontmatter key(s) {sorted(unknown)} "
                f"(strict 6-key agentskills.io floor violated)"
            )
        eco_keys = sorted(set(fm.keys()) & ECOSYSTEM_SKILL_KEYS)
        if eco_keys:
            warnings.append(
                f"{sfile}: ecosystem frontmatter key(s) {eco_keys} outside core 6-key floor"
            )
        name = fm.get("name", "")
        desc = fm.get("description", "")
        if not isinstance(name, str) or not name or not SKILL_NAME_RE.match(name) or len(name) > 64:
            errors.append(f"{sfile}: invalid 'name' ({name!r}); must match ^[a-z0-9]+(-[a-z0-9]+)*$ (1-64 chars)")
        elif name != child.name:
            errors.append(f"{sfile}: 'name' ({name}) must match directory name ({child.name})")
        else:
            if name in seen_names:
                errors.append(f"duplicate skill name '{name}' found in {seen_names[name]} and {child}")
            else:
                seen_names[name] = child

        if not isinstance(desc, str) or not desc or len(desc) > 1024:
            errors.append(f"{sfile}: 'description' required and must be <= 1024 chars")

        compat = fm.get("compatibility")
        if compat is not None and (not isinstance(compat, str) or len(compat) > 500):
            errors.append(f"{sfile}: 'compatibility' must be a string <= 500 chars")

        meta = fm.get("metadata")
        if meta is not None:
            if not isinstance(meta, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in meta.items()):
                errors.append(f"{sfile}: 'metadata' must be a string-to-string map")

        allowed_tools = fm.get("allowed-tools")
        if allowed_tools is not None and not isinstance(allowed_tools, str):
            errors.append(f"{sfile}: 'allowed-tools' must be a space-delimited string")

        discovered.append((sfile, fm))

    max_skills = config["max_active_skills"]
    max_meta_chars = config["max_skill_meta_chars"]
    if len(discovered) > max_skills:
        errors.append(f"active skill count {len(discovered)} exceeds hard budget of {max_skills}")

    total_meta_chars = sum(len(str(fm.get("name", ""))) + len(str(fm.get("description", ""))) for _, fm in discovered)
    if total_meta_chars > max_meta_chars:
        errors.append(
            f"aggregate skill metadata {total_meta_chars} chars exceeds {max_meta_chars:,}-char Level 1 truncation budget"
        )
    return errors, warnings


def is_external_skills_lock(data: dict[str, Any]) -> bool:
    """Return True if a validated skills-lock.json matches an external tool lockfile (e.g. npx skills)."""
    if not isinstance(data, dict):
        return False
    skills_obj = data.get("skills")
    if not isinstance(skills_obj, dict) or not skills_obj:
        return False
    if not all(isinstance(v, dict) for v in skills_obj.values()):
        return False
    entries = list(skills_obj.values())
    has_batten_fields = any(
        any(k in entry for k in ("commit", "capabilities", "sha256", "path"))
        for entry in entries
    )
    has_external_fields = any(
        any(k in entry for k in ("computedHash", "skillPath", "sourceType"))
        for entry in entries
    )
    return has_external_fields and not has_batten_fields


def _resolve_policy_path(root: Path) -> Path:
    preferred = root / ".batten" / "skill-policy.json"
    if preferred.exists():
        return preferred
    return root / "skills-lock.json"


def load_skill_policy(root: Path) -> tuple[Path | None, dict[str, Any] | None, str | None, list[str]]:
    """Typed lockfile loader shared by check, doctor, and audit. Returns (path, data, kind, errors)."""
    lock_path = _resolve_policy_path(root)
    if not lock_path.exists():
        return None, None, None, []
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return lock_path, None, None, [f"{lock_path.name}: invalid UTF-8 or JSON ({exc})"]
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("skills"), dict):
        return lock_path, None, None, [f"{lock_path.name}: must be a JSON object with version=1 and object 'skills'"]
    bad_entries = [name for name, entry in data["skills"].items() if not isinstance(entry, dict)]
    if bad_entries:
        return lock_path, None, None, [f"{lock_path.name}[{name}]: skill entry must be a JSON object" for name in sorted(bad_entries)]
    kind = "external" if (lock_path.name == "skills-lock.json" and is_external_skills_lock(data)) else "batten"
    return lock_path, data, kind, []


# @batten skills.closed-inventory
def check_skills_lock(root: Path) -> list[str]:
    """Closed-inventory skill policy check: every discovered skill MUST have a valid, contained, hash-verified entry."""
    discovered_dirs = [d for d in discover_skill_dirs(root) if not d.is_symlink() and (d / "SKILL.md").exists()]
    lock_path, data, kind, load_errs = load_skill_policy(root)
    if load_errs:
        return load_errs
    if lock_path is None or data is None:
        if discovered_dirs:
            return [
                f"closed-inventory violation: {len(discovered_dirs)} skill(s) installed but neither .batten/skill-policy.json nor skills-lock.json exists (run `batten lock`)."
            ]
        return []

    if kind == "external":
        if discovered_dirs:
            return [
                "closed-inventory violation: found external skills-lock.json (npx skills format) and no .batten/skill-policy.json (run `batten lock`)."
            ]
        return []

    errors: list[str] = []

    root_resolved = root.resolve()
    locked_paths: set[str] = set()

    for name, entry in data["skills"].items():
        commit = entry.get("commit", "")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            errors.append(f"{lock_path.name}[{name}]: commit must be a 40-hex Git SHA")
        caps = entry.get("capabilities")
        if (
            not isinstance(caps, dict)
            or not isinstance(caps.get("shell"), bool)
            or not isinstance(caps.get("network_hosts"), list)
            or not all(isinstance(x, str) for x in caps.get("network_hosts", []))
            or not isinstance(caps.get("write_paths"), list)
            or not all(isinstance(x, str) for x in caps.get("write_paths", []))
        ):
            errors.append(
                f"{lock_path.name}[{name}]: capabilities must declare boolean 'shell' and string lists 'network_hosts'/'write_paths'"
            )

        rel_path = entry.get("path", "")
        if not rel_path or Path(rel_path).is_absolute():
            errors.append(f"{lock_path.name}[{name}]: path must be a non-empty relative path")
            continue
        target = root / rel_path
        cur = root
        has_symlink_ancestor = False
        for part in Path(rel_path).parts:
            cur = cur / part
            if cur.is_symlink():
                has_symlink_ancestor = True
                break
        if has_symlink_ancestor:
            errors.append(f"{lock_path.name}[{name}]: symlinked path/ancestor forbidden ({rel_path})")
            continue
        try:
            target_resolved = target.resolve()
            if not target_resolved.is_relative_to(root_resolved):
                errors.append(f"{lock_path.name}[{name}]: path escapes repository root ({rel_path})")
                continue
        except OSError as exc:
            errors.append(f"{lock_path.name}[{name}]: unreadable path ({exc})")
            continue

        if target.is_symlink() or not target.is_dir():
            errors.append(f"{lock_path.name}[{name}]: path must be a non-symlink directory ({rel_path})")
            continue

        locked_paths.add(target.relative_to(root).as_posix())
        actual_hash, hash_errs = compute_dir_sha256(target)
        errors.extend(hash_errs)
        if actual_hash and actual_hash != entry.get("sha256"):
            errors.append(
                f"{lock_path.name}[{name}]: sha256 mismatch (expected {entry.get('sha256')}, got {actual_hash})"
            )

    # Closed inventory: every discovered skill MUST be covered by the policy
    for sdir in discovered_dirs:
        rel = sdir.relative_to(root).as_posix()
        if rel not in locked_paths:
            errors.append(f"unapproved skill '{rel}' is not listed in {lock_path.name}")

    return errors


def generate_skills_lock(root: Path, source_label: str = "local", out_path: Path | None = None) -> tuple[Path, int, list[str]]:
    """Generate/update closed-inventory skill policy for all discovered skills in root."""
    lock_path = out_path or (root / ".batten" / "skill-policy.json")
    _, _, _, existing_policy_errs = load_skill_policy(root)
    if existing_policy_errs:
        return lock_path, 0, existing_policy_errs
    validation_errs, _ = check_skills(root)
    if validation_errs:
        return lock_path, 0, validation_errs

    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True
    ).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        sha = "0" * 40

    skills_map: dict[str, Any] = {}
    errors: list[str] = []
    for child in discover_skill_dirs(root):
        if has_symlink_ancestor(child, root):
            errors.append(f"refusing to lock symlinked skill dir or symlinked ancestor: {child}")
            continue
        sfile = child / "SKILL.md"
        if not sfile.exists():
            continue
        fm, fm_errs = parse_skill_frontmatter(sfile)
        if fm_errs or fm is None:
            errors.extend(fm_errs)
            continue
        if child.name in skills_map:
            errors.append(f"duplicate skill name '{child.name}' cannot be uniquely locked")
            continue
        digest, hash_errs = compute_dir_sha256(child)
        if hash_errs or not digest:
            errors.extend(hash_errs)
            continue
        allowed = str(fm.get("allowed-tools", ""))
        uses_shell = "Bash" in allowed or (child / "scripts").exists()
        rel = child.relative_to(root).as_posix()
        skills_map[child.name] = {
            "source": source_label,
            "version": str(fm.get("metadata", {}).get("version", "0.1.0")) if isinstance(fm.get("metadata"), dict) else "0.1.0",
            "commit": sha,
            "path": rel,
            "sha256": digest,
            "receipt_base_sha256": digest,
            "capabilities": {
                "shell": uses_shell,
                "network_hosts": [],
                "write_paths": [],
            },
        }
    if not errors:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.write_text(json.dumps({"version": 1, "skills": skills_map}, indent=2) + "\n", encoding="utf-8")
    return lock_path, len(skills_map), errors


def _git_tracked_file_set(root: Path) -> set[str] | None:
    """Return set of repo-relative git-tracked POSIX paths, or None if not in a Git work tree."""
    try:
        chk = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if chk.returncode != 0 or chk.stdout.strip() != "true":
        return None
    p = subprocess.run(["git", "ls-files", "-z"], cwd=str(root), capture_output=True)
    if p.returncode != 0:
        return None
    return {chunk.decode("utf-8", errors="surrogateescape") for chunk in p.stdout.split(b"\x00") if chunk}


def _strip_leading_dot_slash(p: str) -> str:
    while p.startswith("./"):
        p = p[2:]
    return p


def build_skills_report(root: Path) -> dict[str, Any]:
    """Read-only inventory of discovered skills using the exact discovery model of check/lock/pack."""
    config, cfg_errs = load_batten_config(root)
    tracked_files = _git_tracked_file_set(root)
    lock_path, policy_data, policy_kind, policy_errs = load_skill_policy(root)

    ext_lock_names: set[str] = set()
    ext_lock_paths: set[str] = set()
    ext_lock_file = root / "skills-lock.json"
    if ext_lock_file.is_file() and not ext_lock_file.is_symlink():
        try:
            ext_raw = json.loads(ext_lock_file.read_text(encoding="utf-8"))
            if isinstance(ext_raw, dict) and is_external_skills_lock(ext_raw):
                for k, v in ext_raw.get("skills", {}).items():
                    ext_lock_names.add(str(k))
                    if isinstance(v, dict) and isinstance(v.get("skillPath"), str):
                        ext_lock_paths.add(_strip_leading_dot_slash(v["skillPath"]))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    batten_locked_by_path: dict[str, dict[str, Any]] = {}
    if policy_kind == "batten" and isinstance(policy_data, dict):
        for entry in policy_data.get("skills", {}).values():
            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                batten_locked_by_path[_strip_leading_dot_slash(entry["path"])] = entry

    items: list[dict[str, Any]] = []
    seen_names: dict[str, str] = {}
    total_meta_chars = 0
    tracked_count = 0
    untracked_count = 0

    for child in discover_skill_dirs(root):
        rel = child.relative_to(root).as_posix()
        item_errs: list[str] = []
        item_warns: list[str] = []
        name = ""
        meta_chars = 0

        if has_symlink_ancestor(child, root):
            item_errs.append("symlinked directory or ancestor forbidden")
            git_tracked: bool | None = None if tracked_files is None else False
        else:
            sfile = child / "SKILL.md"
            rel_sfile = f"{rel}/SKILL.md"
            git_tracked = None if tracked_files is None else (rel_sfile in tracked_files)
            if not sfile.exists():
                item_errs.append("missing SKILL.md")
            else:
                fm, fm_errs = parse_skill_frontmatter(sfile)
                item_errs.extend(fm_errs)
                if fm is not None:
                    name = str(fm.get("name", ""))
                    desc = str(fm.get("description", ""))
                    meta_chars = len(name) + len(desc)
                    total_meta_chars += meta_chars
                    unknown = set(fm.keys()) - ALLOWED_SKILL_KEYS - ECOSYSTEM_SKILL_KEYS
                    if unknown:
                        item_errs.append(f"unknown frontmatter key(s): {sorted(unknown)}")
                    eco_keys = sorted(set(fm.keys()) & ECOSYSTEM_SKILL_KEYS)
                    if eco_keys:
                        item_warns.append(f"ecosystem frontmatter key(s): {eco_keys}")
                    if not isinstance(name, str) or not name or not SKILL_NAME_RE.match(name) or len(name) > 64:
                        item_errs.append(f"invalid name {name!r}")
                    elif name != child.name:
                        item_errs.append(f"name {name!r} does not match dir {child.name!r}")
                    elif name in seen_names:
                        item_errs.append(f"duplicate skill name '{name}' (already in {seen_names[name]})")
                    else:
                        seen_names[name] = rel
                    if not isinstance(desc, str) or not desc or len(desc) > 1024:
                        item_errs.append("description missing or > 1024 chars")
                    compat = fm.get("compatibility")
                    if compat is not None and (not isinstance(compat, str) or len(compat) > 500):
                        item_errs.append("compatibility must be a string <= 500 chars")
                    meta = fm.get("metadata")
                    if meta is not None and (
                        not isinstance(meta, dict)
                        or not all(isinstance(k, str) and isinstance(v, str) for k, v in meta.items())
                    ):
                        item_errs.append("metadata must be a string-to-string map")
                    allowed_tools = fm.get("allowed-tools")
                    if allowed_tools is not None and not isinstance(allowed_tools, str):
                        item_errs.append("allowed-tools must be a space-delimited string")

        if git_tracked is True:
            tracked_count += 1
        elif git_tracked is False:
            untracked_count += 1

        in_external_lock = (child.name in ext_lock_names) or (name in ext_lock_names) or (rel in ext_lock_paths)

        if policy_errs:
            lock_status = "invalid_policy"
        elif policy_kind != "batten":
            lock_status = "no_batten_lock"
        elif rel not in batten_locked_by_path:
            lock_status = "unapproved"
        else:
            actual_hash, hash_errs = compute_dir_sha256(child)
            if hash_errs or not actual_hash or actual_hash != batten_locked_by_path[rel].get("sha256"):
                lock_status = "hash_mismatch"
            else:
                lock_status = "locked"

        items.append(
            {
                "name": name or child.name,
                "dir_name": child.name,
                "path": rel,
                "meta_chars": meta_chars,
                "git_tracked": git_tracked,
                "in_external_lock": in_external_lock,
                "batten_lock_status": lock_status,
                "valid": len(item_errs) == 0,
                "errors": item_errs,
                "warnings": item_warns,
            }
        )

    items.sort(key=lambda x: (-int(x["meta_chars"]), x["path"]))
    max_skills = config["max_active_skills"]
    max_meta_chars = config["max_skill_meta_chars"]
    return {
        "total_skills": len(items),
        "tracked_skills": tracked_count if tracked_files is not None else None,
        "untracked_skills": untracked_count if tracked_files is not None else None,
        "total_meta_chars": total_meta_chars,
        "max_active_skills": max_skills,
        "max_skill_meta_chars": max_meta_chars,
        "over_skill_budget": len(items) > max_skills,
        "over_meta_budget": total_meta_chars > max_meta_chars,
        "policy_kind": policy_kind,
        "policy_path": lock_path.relative_to(root).as_posix() if lock_path is not None else None,
        "policy_errors": policy_errs,
        "config_errors": cfg_errs,
        "skills": items,
    }


def format_skills_report_terminal(report: dict[str, Any]) -> str:
    lines = [
        "Batten Skills Report",
        f"  Skills: {report['total_skills']} / {report['max_active_skills']} budget"
        + (
            f" ({report['tracked_skills']} tracked, {report['untracked_skills']} untracked)"
            if report["tracked_skills"] is not None
            else ""
        ),
        f"  Metadata: {report['total_meta_chars']:,} / {report['max_skill_meta_chars']:,} chars",
        f"  Policy: {report['policy_kind'] or 'none'} ({report['policy_path'] or 'not found'})",
    ]
    for err in report.get("config_errors", []):
        lines.append(f"  ✗ config: {err}")
    for err in report.get("policy_errors", []):
        lines.append(f"  ✗ policy: {err}")
    if report["skills"]:
        lines.append("  Top skills by metadata size:")
        for item in report["skills"]:
            trk = "tracked" if item["git_tracked"] is True else ("untracked" if item["git_tracked"] is False else "n/a")
            ext = "ext-lock" if item["in_external_lock"] else "-"
            flag = "✓" if item["valid"] else "✗"
            lines.append(
                f"    {flag} {item['path']} ({item['meta_chars']} chars | {trk} | {ext} | {item['batten_lock_status']})"
            )
    return "\n".join(lines)
