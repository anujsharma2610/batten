"""Part 4b: Single-source skill pack compiler (stages real skill payloads + 5 ecosystem manifests)."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

from .skills import SKILL_NAME_RE, check_skills, compute_dir_sha256, discover_skill_dirs, has_symlink_ancestor, parse_skill_frontmatter

VALID_MCP_TRANSPORTS = {"stdio", "streamable-http", "sse"}


def _load_pack_manifest(root: Path) -> dict[str, Any]:
    manifest_json = root / "pack.json"
    if manifest_json.exists():
        return json.loads(manifest_json.read_text(encoding="utf-8"))
    return {
        "name": root.name,
        "version": "0.1.0",
        "description": f"Portable Agent Skills pack for {root.name}",
        "license": "MIT",
        "author": {"name": "Maintainer", "email": "dev@example.com", "url": "https://example.com"},
        "mcpServers": {},
    }


def _validate_mcp_servers(mcp_servers: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for srv_name, cfg in mcp_servers.items():
        if not isinstance(cfg, dict):
            raise ValueError(f"mcpServers.{srv_name} must be an object")
        entry = dict(cfg)
        if "type" not in entry:
            if "url" in entry:
                entry["type"] = "streamable-http"
            elif "command" in entry:
                entry["type"] = "stdio"
            else:
                raise ValueError(f"mcpServers.{srv_name} must specify 'type' (or 'url'/'command')")
        if entry["type"] not in VALID_MCP_TRANSPORTS:
            raise ValueError(
                f"mcpServers.{srv_name} has invalid transport type '{entry['type']}' "
                f"(Agent Plugins v1.0 allows: {sorted(VALID_MCP_TRANSPORTS)})"
            )
        normalized[srv_name] = entry
    return normalized


def _paths_overlap(a: Path, b: Path) -> bool:
    ar, br = a.resolve(), b.resolve()
    return ar == br or ar.is_relative_to(br) or br.is_relative_to(ar)


def _build_deterministic_targz(skill_dir: Path, skill_name: str) -> bytes:
    """Build a byte-deterministic .tar.gz archive covering all files in skill_dir."""
    buf = io.BytesIO()
    files = sorted(
        (p for p in skill_dir.rglob("*") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.relative_to(skill_dir).as_posix().encode("utf-8"),
    )
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for fp in files:
                rel = fp.relative_to(skill_dir).as_posix()
                data = fp.read_bytes()
                ti = tarfile.TarInfo(name=f"{skill_name}/{rel}")
                ti.size = len(data)
                ti.mtime = 0
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mode = 0o755 if (fp.stat().st_mode & 0o111) else 0o644
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def compile_skill_pack(root: Path, out_dir: Path) -> list[str]:
    """Compile a canonical skill pack, validating all inputs & non-overlap before any writes."""
    meta = _load_pack_manifest(root)
    written: list[str] = []

    name = meta["name"]
    version = meta.get("version", "0.1.0")
    description = meta.get("description", "")
    author = meta.get("author", {"name": "Maintainer"})
    license_id = meta.get("license", "MIT")
    mcp_servers = _validate_mcp_servers(meta.get("mcpServers", {}))

    out_resolved = out_dir.resolve()

    # Pass 1 (read-only): run shared skill manifest validator and verify zero source/destination overlap before writes
    skill_errs, _ = check_skills(root)
    if skill_errs:
        raise ValueError(f"skill validation failed before packing: {'; '.join(skill_errs)}")
    validated_skills: list[tuple[Path, str, dict[str, Any], Path, Path]] = []
    seen_skill_names: set[str] = set()
    for child in discover_skill_dirs(root):
        if has_symlink_ancestor(child, root):
            raise ValueError(f"pack refuses symlinked skill directory or ancestor: {child}")
        sfile = child / "SKILL.md"
        if not sfile.exists():
            continue
        fm, errs = parse_skill_frontmatter(sfile)
        if errs or not fm:
            raise ValueError(f"invalid SKILL.md in {child}: {errs}")
        _, hash_errs = compute_dir_sha256(child)
        if hash_errs:
            raise ValueError(f"unsafe skill tree in {child}: {hash_errs}")

        skill_name = str(fm.get("name", ""))
        if not SKILL_NAME_RE.match(skill_name) or len(skill_name) > 64:
            raise ValueError(f"invalid skill name '{skill_name}' in {sfile}")
        if skill_name in seen_skill_names:
            raise ValueError(f"duplicate skill name '{skill_name}' cannot be packed")
        seen_skill_names.add(skill_name)

        staged_skill_dir = (out_resolved / "skills" / skill_name).resolve()
        if not staged_skill_dir.is_relative_to(out_resolved):
            raise ValueError(f"staged skill path escapes output directory: {skill_name}")
        if _paths_overlap(child, staged_skill_dir):
            raise ValueError(
                f"pack output directory '{out_dir}' overlaps source skill '{child}'; choose a separate --out directory (e.g., dist/)."
            )

        wk_skill_dir = (out_resolved / ".well-known" / "agent-skills" / skill_name).resolve()
        if not wk_skill_dir.is_relative_to(out_resolved):
            raise ValueError(f"well-known skill path escapes output directory: {skill_name}")
        if _paths_overlap(child, wk_skill_dir):
            raise ValueError(
                f"pack well-known directory overlaps source skill '{child}'; choose a separate --out directory (e.g., dist/)."
            )

        validated_skills.append((child, skill_name, fm, staged_skill_dir, wk_skill_dir))

    # Pass 2: stage validated skills into out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    well_known_skills: list[dict[str, str]] = []
    for child, skill_name, fm, staged_skill_dir, wk_skill_dir in validated_skills:
        if staged_skill_dir.exists():
            shutil.rmtree(staged_skill_dir)
        shutil.copytree(child, staged_skill_dir, symlinks=False)
        written.append(f"skills/{skill_name}/SKILL.md")

        supporting_files = [
            p for p in child.rglob("*")
            if p.is_file() and p.relative_to(child).as_posix() != "SKILL.md"
        ]
        if supporting_files:
            if wk_skill_dir.exists():
                shutil.rmtree(wk_skill_dir)
            archive_bytes = _build_deterministic_targz(child, skill_name)
            archive_path = out_dir / ".well-known" / "agent-skills" / f"{skill_name}.tar.gz"
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            archive_path.write_bytes(archive_bytes)
            written.append(f".well-known/agent-skills/{skill_name}.tar.gz")
            digest = hashlib.sha256(archive_bytes).hexdigest()
            well_known_skills.append(
                {
                    "name": skill_name,
                    "type": "archive",
                    "description": fm["description"],
                    "url": f"/.well-known/agent-skills/{skill_name}.tar.gz",
                    "digest": f"sha256:{digest}",
                }
            )
        else:
            stale_archive = out_dir / ".well-known" / "agent-skills" / f"{skill_name}.tar.gz"
            if stale_archive.exists():
                stale_archive.unlink()
            if wk_skill_dir.exists():
                shutil.rmtree(wk_skill_dir)
            shutil.copytree(child, wk_skill_dir, symlinks=False)
            staged_sfile = wk_skill_dir / "SKILL.md"
            digest = hashlib.sha256(staged_sfile.read_bytes()).hexdigest()
            well_known_skills.append(
                {
                    "name": skill_name,
                    "type": "skill-md",
                    "description": fm["description"],
                    "url": f"/.well-known/agent-skills/{skill_name}/SKILL.md",
                    "digest": f"sha256:{digest}",
                }
            )

    # 1. agent-plugins.org v1.0.0 portable root plugin.json
    portable_plugin: dict[str, Any] = {
        "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        "name": name,
        "version": version,
        "description": description,
        "author": {k: v for k, v in author.items() if k in {"name", "email", "url"}},
        "license": license_id,
    }
    (out_dir / "plugin.json").write_text(json.dumps(portable_plugin, indent=2) + "\n", encoding="utf-8")
    written.append("plugin.json")

    if mcp_servers:
        mcp_payload = {
            "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
            "mcpServers": mcp_servers,
        }
        (out_dir / "mcp.json").write_text(json.dumps(mcp_payload, indent=2) + "\n", encoding="utf-8")
        written.append("mcp.json")

    # 2. Claude Code (.claude-plugin/plugin.json + .mcp.json)
    claude_dir = out_dir / ".claude-plugin"
    claude_dir.mkdir(parents=True, exist_ok=True)
    claude_plugin: dict[str, Any] = {
        "name": name,
        "version": version,
        "description": description,
        "author": {k: v for k, v in author.items() if k in {"name", "email", "url"}},
    }
    if mcp_servers:
        claude_plugin["mcpServers"] = "./.mcp.json"
        (out_dir / ".mcp.json").write_text(json.dumps({"mcpServers": mcp_servers}, indent=2) + "\n", encoding="utf-8")
        written.append(".mcp.json")
    (claude_dir / "plugin.json").write_text(json.dumps(claude_plugin, indent=2) + "\n", encoding="utf-8")
    written.append(".claude-plugin/plugin.json")

    # 3. Cursor (.cursor-plugin/plugin.json — strict additionalProperties: false, strips author.url)
    cursor_dir = out_dir / ".cursor-plugin"
    cursor_dir.mkdir(parents=True, exist_ok=True)
    cursor_author = {k: v for k, v in author.items() if k in {"name", "email"}}
    cursor_plugin: dict[str, Any] = {
        "name": name,
        "version": version,
        "description": description,
        "author": cursor_author,
        "skills": ["./skills/"],
    }
    if mcp_servers:
        cursor_plugin["mcpServers"] = "./mcp.json"
    (cursor_dir / "plugin.json").write_text(json.dumps(cursor_plugin, indent=2) + "\n", encoding="utf-8")
    written.append(".cursor-plugin/plugin.json")

    # 4. Gemini CLI (gemini-extension.json)
    gemini_ext: dict[str, Any] = {
        "name": name,
        "version": version,
        "description": description,
        "contextFileName": "AGENTS.md",
    }
    if mcp_servers:
        gemini_ext["mcpServers"] = mcp_servers
    (out_dir / "gemini-extension.json").write_text(json.dumps(gemini_ext, indent=2) + "\n", encoding="utf-8")
    written.append("gemini-extension.json")

    # 5. RFC 8615 /.well-known/agent-skills/index.json (v0.2.0, every URL backed by staged bytes)
    wk_path = out_dir / ".well-known" / "agent-skills" / "index.json"
    wk_path.parent.mkdir(parents=True, exist_ok=True)
    wk_payload = {
        "$schema": "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        "skills": well_known_skills,
    }
    wk_path.write_text(json.dumps(wk_payload, indent=2) + "\n", encoding="utf-8")
    written.append(".well-known/agent-skills/index.json")

    return written
