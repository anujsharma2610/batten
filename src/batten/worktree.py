"""Part 2b: Atomic exclusive local hardware/resource leases shared across Git worktrees via git-common-dir."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


def _leases_dir(root: Path) -> Path:
    proc = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        common = Path(proc.stdout.strip())
        if not common.is_absolute():
            common = (root / common).resolve()
        return common / "batten-leases"
    return root / ".agent" / "leases"


def acquire_lease(root: Path, resource: str, owner: str, ttl_seconds: int = 3600) -> tuple[bool, str]:
    """Atomically claim a local exclusive resource using O_CREAT | O_EXCL."""
    ldir = _leases_dir(root)
    ldir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in resource)
    lease_file = ldir / f"{safe_name}.json"
    now = int(time.time())
    payload = {
        "resource": resource,
        "owner": owner,
        "pid": os.getpid(),
        "acquired_at": now,
        "expires_at": now + ttl_seconds,
    }
    encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")

    for _ in range(2):
        try:
            fd = os.open(str(lease_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            try:
                os.write(fd, encoded)
            finally:
                os.close(fd)
            return True, f"acquired lease '{resource}' for '{owner}' (ttl={ttl_seconds}s)"
        except FileExistsError:
            try:
                existing = json.loads(lease_file.read_text(encoding="utf-8"))
                expires = int(existing.get("expires_at", 0))
                if expires > now and existing.get("owner") != owner:
                    remaining = expires - now
                    return False, f"resource '{resource}' is leased by '{existing.get('owner')}' ({remaining}s remaining)"
            except (OSError, json.JSONDecodeError, ValueError):
                pass
            # Expired or same-owner renewal: unlink and retry atomic create once
            try:
                lease_file.unlink()
            except FileNotFoundError:
                pass
    return False, f"concurrent contention while acquiring lease '{resource}'"


def release_lease(root: Path, resource: str, owner: str | None = None) -> tuple[bool, str]:
    ldir = _leases_dir(root)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in resource)
    lease_file = ldir / f"{safe_name}.json"
    if not lease_file.exists():
        return True, f"no active lease for '{resource}'"
    if owner:
        try:
            existing = json.loads(lease_file.read_text(encoding="utf-8"))
            if existing.get("owner") != owner:
                return False, f"cannot release '{resource}': owned by '{existing.get('owner')}', not '{owner}'"
        except (OSError, json.JSONDecodeError):
            pass
    lease_file.unlink(missing_ok=True)
    return True, f"released lease '{resource}'"


def list_leases(root: Path) -> list[dict[str, Any]]:
    ldir = _leases_dir(root)
    if not ldir.exists():
        return []
    now = int(time.time())
    active: list[dict[str, Any]] = []
    for f in sorted(ldir.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if int(data.get("expires_at", 0)) > now:
                active.append(data)
        except (OSError, json.JSONDecodeError, ValueError):
            continue
    return active
