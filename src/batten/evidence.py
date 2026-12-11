"""Part 7b: Proof-Carrying PR Evidence Bundle (fail-closed provenance, collect, verify, render)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import load_batten_config

HIGH_RISK_PATTERNS = (
    "auth",
    "security",
    "crypto",
    "payment",
    "billing",
    "migration",
    "migrations/",
    "infra/",
    "terraform",
    ".github/workflows/",
    "hooks.yaml",
    "scripts/hooks/",
    ".claude/",
    ".codex/",
    ".gemini/",
    ".cursor/",
    "lefthook.yml",
    ".pre-commit-hooks.yaml",
    "skills-lock.json",
    ".batten/skill-policy.json",
    ".batten/config.json",
    "batten/invariants/",
)

CRITICAL_RISK_PATTERNS = (
    "secrets",
    "iam",
    "rbac",
    "permissions",
    "keystore",
)


def _ev_git_bytes(root: Path, args: list[str]) -> tuple[int, bytes, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            capture_output=True,
            timeout=15,
        )
        return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace")
    except Exception as exc:
        return 1, b"", str(exc)


def _ev_is_git_repo(root: Path) -> bool:
    rc, out, _ = _ev_git_bytes(root, ["rev-parse", "--is-inside-work-tree"])
    return rc == 0 and out.strip() == b"true"


def _ev_is_dirty(root: Path) -> bool:
    rc, out, _ = _ev_git_bytes(root, ["status", "--porcelain"])
    return rc == 0 and bool(out.strip())


def compute_diff_digest(root: Path, base_ref: str | None = None) -> tuple[str, str, list[str]]:
    """Return (commit_sha, diff_sha256, changed_files) bound to exact binary bytes. Fails closed on bad Git refs."""
    if _ev_is_git_repo(root):
        rc_head, head_out, head_err = _ev_git_bytes(root, ["rev-parse", "HEAD"])
        if rc_head != 0:
            raise ValueError(f"git rev-parse HEAD failed: {head_err.strip()}")
        commit_sha = head_out.decode("ascii").strip()

        if base_ref:
            rc_base, _, base_err = _ev_git_bytes(root, ["rev-parse", "--verify", base_ref])
            if rc_base != 0:
                raise ValueError(f"invalid git base_ref '{base_ref}': {base_err.strip()}")
            rc_diff, diff_bytes, diff_err = _ev_git_bytes(root, ["diff", "--binary", f"{base_ref}...HEAD"])
            if rc_diff != 0:
                raise ValueError(f"git diff {base_ref}...HEAD failed: {diff_err.strip()}")
            rc_names, names_bytes, names_err = _ev_git_bytes(root, ["diff", "--name-only", "-z", f"{base_ref}...HEAD"])
            if rc_names != 0:
                raise ValueError(f"git diff --name-only {base_ref}...HEAD failed: {names_err.strip()}")
            changed = [p.decode("utf-8", errors="surrogateescape") for p in names_bytes.split(b"\x00") if p]
            return commit_sha, hashlib.sha256(diff_bytes).hexdigest(), sorted(set(changed))

        # Working tree mode: hash tracked binary diff + all untracked file contents
        rc_diff, diff_bytes, diff_err = _ev_git_bytes(root, ["diff", "--binary", "HEAD"])
        if rc_diff != 0:
            raise ValueError(f"git diff HEAD failed: {diff_err.strip()}")
        rc_names, names_bytes, names_err = _ev_git_bytes(root, ["diff", "--name-only", "-z", "HEAD"])
        if rc_names != 0:
            raise ValueError(f"git diff --name-only HEAD failed: {names_err.strip()}")
        changed = [p.decode("utf-8", errors="surrogateescape") for p in names_bytes.split(b"\x00") if p]

        rc_untracked, untracked_bytes, untracked_err = _ev_git_bytes(root, ["ls-files", "--others", "--exclude-standard", "-z"])
        if rc_untracked != 0:
            raise ValueError(f"git ls-files --others failed: {untracked_err.strip()}")
        untracked = sorted(p.decode("utf-8", errors="surrogateescape") for p in untracked_bytes.split(b"\x00") if p)

        h = hashlib.sha256()
        h.update(diff_bytes)
        for rel in untracked:
            if rel.startswith((".batten/evidence/", ".agent/logs/", ".agent/leases/")):
                continue
            fp = root / rel
            if fp.is_file() and not fp.is_symlink():
                changed.append(rel)
                h.update(b"\x00UNTRACKED\x00")
                h.update(rel.encode("utf-8", errors="surrogateescape"))
                h.update(b"\x00")
                h.update(fp.read_bytes())
        return commit_sha, h.hexdigest(), sorted(set(changed))

    # Non-Git fallback (explicitly tagged as non-git working-tree)
    h = hashlib.sha256()
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if rel.startswith((".git/", ".batten/", ".agent/", "dist/", "__pycache__/")):
            continue
        files.append(rel)
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
    return "working-tree", h.hexdigest(), files


_RISK_TOKEN_ALIASES: dict[str, set[str]] = {
    "auth": {
        "auth", "authentication", "authenticator", "authorization",
        "authorize", "authorizer", "unauthorized", "preauth",
        "authn", "authz", "oauth",
    },
    "crypto": {"crypto", "cryptography"},
    "secrets": {"secrets", "secret", "secretsmanager"},
}


def _path_matches_risk_pattern(rel_path: str, pat: str) -> bool:
    """Match risk patterns by exact path/prefix or whole CamelCase/acronym/digit/delimiter tokens (never raw substrings)."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    low = norm.lower()
    pat_low = pat.lower()
    if "/" in pat_low:
        if pat_low.endswith("/"):
            return low.startswith(pat_low) or f"/{pat_low}" in low
        return low == pat_low or low.endswith(f"/{pat_low}")
    if "." in pat_low:
        return low == pat_low or low.endswith(f"/{pat_low}")
    accepted = set(_RISK_TOKEN_ALIASES.get(pat_low, {pat_low}))
    accepted.add(f"{pat_low}s")
    if pat_low.endswith("s") and len(pat_low) > 2:
        accepted.add(pat_low[:-1])
    for part in norm.split("/"):
        for word in (w for w in re.split(r"[^A-Za-z0-9]+", part) if w):
            if word.lower() in accepted:
                return True
            camel_split = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", word)
            camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", camel_split)
            camel_split = re.sub(r"([A-Za-z])([0-9])", r"\1_\2", camel_split)
            camel_split = re.sub(r"([0-9])([A-Za-z])", r"\1_\2", camel_split)
            subtokens = [t for t in camel_split.lower().split("_") if t]
            if any(t in accepted for t in subtokens):
                return True
            if any((subtokens[i] + subtokens[i + 1]) in accepted for i in range(len(subtokens) - 1)):
                return True
    return False


def classify_risk_tier(changed_files: list[str], root: Path | None = None) -> str:
    """Linear-style risk-tiered review classification over ALL changed files (with optional .batten/config.json overrides)."""
    if not changed_files:
        return "low"
    extra_critical: list[str] = []
    extra_high: list[str] = []
    extra_low: list[str] = []
    if root is not None:
        cfg, _ = load_batten_config(root)
        overrides = cfg.get("risk_tier_overrides", {})
        if isinstance(overrides, dict):
            extra_critical = list(overrides.get("critical", []))
            extra_high = list(overrides.get("high", []))
            extra_low = list(overrides.get("low", []))
    critical_pats = tuple(CRITICAL_RISK_PATTERNS) + tuple(extra_critical)
    high_pats = tuple(HIGH_RISK_PATTERNS) + tuple(extra_high)
    for f in changed_files:
        if any(_path_matches_risk_pattern(f, pat) for pat in critical_pats):
            return "critical"
    for f in changed_files:
        if any(_path_matches_risk_pattern(f, pat) for pat in high_pats):
            return "high"

    def _is_low_file(path: str) -> bool:
        low_p = path.replace("\\", "/").lower()
        if low_p.endswith((".md", ".txt", ".json")) or "/tests/" in low_p or low_p.startswith("tests/"):
            return True
        if extra_low and any(_path_matches_risk_pattern(path, pat) for pat in extra_low):
            return True
        return False

    if all(_is_low_file(f) for f in changed_files):
        return "low"
    return "medium"


def compute_bundle_signature(bundle: dict[str, Any], signing_key: str) -> str:
    """Compute deterministic HMAC-SHA256 signature over canonical evidence payload (binding signature_alg too)."""
    signable = {k: v for k, v in bundle.items() if k != "signature"}
    canonical = json.dumps(signable, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


def _scrubbed_child_env(signing_key: str | None, signing_key_env: str | None) -> dict[str, str]:
    """Build child process environment with all signing-key env vars and key values scrubbed."""
    env = dict(os.environ)
    for var in ("BATTEN_EVIDENCE_KEY", signing_key_env):
        if var:
            env.pop(var, None)
    if signing_key:
        for k in [k for k, v in env.items() if v == signing_key]:
            env.pop(k, None)
    return env


def collect_evidence(
    root: Path,
    intent_ref: str = "",
    base_ref: str | None = None,
    producer: str = "coding-agent",
    verifier: str = "local-cli",
    commands: list[tuple[str, str]] | None = None,
    unverified_gaps: list[str] | None = None,
    out_path: Path | None = None,
    allow_dirty: bool = False,
    signing_key: str | None = None,
    signing_key_env: str | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Collect tri-state verification results into a tamper-evident Proof-Carrying PR bundle."""
    dirty_with_base = False
    if base_ref and _ev_is_git_repo(root) and _ev_is_dirty(root):
        if not allow_dirty:
            raise ValueError(
                "Working tree has uncommitted changes while --base is set. Commit/stash changes before collecting PR evidence (or pass --allow-dirty for a non-mergeable local report)."
            )
        dirty_with_base = True

    pre_sha, pre_digest, _ = compute_diff_digest(root, base_ref=base_ref)
    pre_wt_digest: str | None = None
    if base_ref and _ev_is_git_repo(root):
        _, pre_wt_digest, _ = compute_diff_digest(root, base_ref=None)

    checks: list[dict[str, Any]] = []
    gaps = list(unverified_gaps or [])
    if dirty_with_base:
        gaps.append("Collected on a dirty working tree with --allow-dirty; not eligible for merge approval.")

    child_env = _scrubbed_child_env(signing_key, signing_key_env)
    for name, cmd_str in (commands or []):
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                cmd_str,
                cwd=str(root),
                shell=True,
                env=child_env,
                capture_output=True,
                text=True,
                timeout=300,
            )
            dur_ms = int((time.monotonic() - t0) * 1000)
            combined = (proc.stdout or "") + (proc.stderr or "")
            log_hash = hashlib.sha256(combined.encode("utf-8")).hexdigest()
            status = "pass" if proc.returncode == 0 else "fail"
            checks.append(
                {
                    "name": name,
                    "command": cmd_str,
                    "status": status,
                    "exit_code": proc.returncode,
                    "duration_ms": dur_ms,
                    "output_sha256": log_hash,
                }
            )
        except Exception as exc:
            dur_ms = int((time.monotonic() - t0) * 1000)
            checks.append(
                {
                    "name": name,
                    "command": cmd_str,
                    "status": "unable_to_verify",
                    "exit_code": -1,
                    "duration_ms": dur_ms,
                    "output_sha256": "",
                    "reason": str(exc),
                }
            )
            gaps.append(f"Check '{name}' could not be executed: {exc}")

    # Recompute committed AND working-tree digests AFTER commands run to detect any mid-run mutation
    commit_sha, diff_sha256, changed_files = compute_diff_digest(root, base_ref=base_ref)
    mutated_during_run = (commit_sha != pre_sha) or (diff_sha256 != pre_digest)
    if base_ref and _ev_is_git_repo(root):
        _, post_wt_digest, _ = compute_diff_digest(root, base_ref=None)
        if post_wt_digest != pre_wt_digest or (not dirty_with_base and _ev_is_dirty(root)):
            mutated_during_run = True
    if mutated_during_run:
        gaps.append("Repository or working-tree state mutated during verification commands; re-run checks on a clean snapshot.")

    risk_tier = classify_risk_tier(changed_files, root=root)

    if not checks:
        gaps.append("No automated verifier commands were executed during collection.")

    has_fail = any(c["status"] == "fail" for c in checks)
    has_unverified = any(c["status"] == "unable_to_verify" for c in checks)
    same_actor_high_risk = risk_tier in ("high", "critical") and producer == verifier

    if has_fail:
        verdict = "blocked"
    elif has_unverified or same_actor_high_risk or not checks or dirty_with_base or mutated_during_run:
        verdict = "needs_review"
    else:
        verdict = "pass"

    bundle: dict[str, Any] = {
        "schema_version": "1.0",
        "created_at": int(time.time()),
        "commit_sha": commit_sha,
        "base_ref": base_ref or "",
        "diff_sha256": diff_sha256,
        "changed_files": changed_files,
        "intent_ref": intent_ref,
        "risk_tier": risk_tier,
        "producer": producer,
        "verifier": verifier,
        "checks": checks,
        "unverified_gaps": gaps,
        "verdict": verdict,
    }

    if signing_key:
        bundle["signature_alg"] = "hmac-sha256"
        bundle["signature"] = compute_bundle_signature(bundle, signing_key)

    target = out_path or (root / ".batten" / "evidence" / f"{commit_sha[:12]}.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    return target, bundle


# @batten evidence.fail-closed
def verify_evidence(
    root: Path,
    bundle_path: Path,
    check_diff: bool = True,
    expected_verifier: str | None = None,
    required_checks: list[str] | None = None,
    expected_base: str | None = None,
    signing_key: str | None = None,
    require_signature: bool = False,
) -> list[str]:
    """Fail-closed CI gate verifying proof-carrying PR bundle integrity, live risk tier, and separation of duties."""
    errors: list[str] = []
    if not bundle_path.exists():
        return [f"Evidence bundle not found: {bundle_path}"]
    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON in {bundle_path}: {exc}"]

    required = [
        "schema_version", "commit_sha", "diff_sha256", "risk_tier",
        "producer", "verifier", "checks", "unverified_gaps", "verdict",
    ]
    for key in required:
        if key not in data:
            errors.append(f"Evidence bundle missing required field '{key}'.")
    if errors:
        return errors

    if data["verdict"] not in ("pass", "needs_review", "blocked"):
        errors.append(f"Invalid verdict '{data['verdict']}'.")

    bundle_base = data.get("base_ref") or None
    if expected_base and bundle_base != expected_base:
        errors.append(f"base_ref mismatch: expected '{expected_base}', got '{bundle_base or ''}'.")
    effective_base = expected_base or bundle_base

    # 1. Anti-tamper HEAD, clean-tree base check, diff_sha256, and live risk_tier recomputation
    live_risk_tier = data["risk_tier"]
    if check_diff:
        if effective_base and _ev_is_git_repo(root) and _ev_is_dirty(root):
            errors.append("Working tree is dirty while verifying base-mode PR evidence (must be clean).")
        try:
            current_sha, current_digest, live_changed = compute_diff_digest(root, base_ref=effective_base)
        except ValueError as exc:
            return [f"Unable to compute live diff digest: {exc}"]

        if _ev_is_git_repo(root) and data["commit_sha"] != current_sha:
            errors.append(
                f"commit_sha mismatch: bundle={data['commit_sha'][:12]} != HEAD={current_sha[:12]}."
            )
        if current_digest != data["diff_sha256"]:
            errors.append(
                f"diff_sha256 mismatch: bundle={data['diff_sha256'][:12]} != current={current_digest[:12]} (code changed after verification)."
            )
        live_risk_tier = classify_risk_tier(live_changed, root=root)
        if data["risk_tier"] != live_risk_tier:
            errors.append(
                f"risk_tier mismatch: bundle claimed '{data['risk_tier']}', live diff classifies as '{live_risk_tier}'."
            )

    # 2. Expected verifier & separation-of-duties on high/critical risk tiers
    if expected_verifier and data["verifier"] != expected_verifier:
        errors.append(
            f"verifier mismatch: expected '{expected_verifier}', got '{data['verifier']}'."
        )
    if live_risk_tier in ("high", "critical") and data["producer"] == data["verifier"]:
        errors.append(
            f"Separation-of-duties violation: risk_tier='{live_risk_tier}' requires independent verifier (producer == verifier == '{data['producer']}')."
        )

    # 2b. Cryptographic HMAC-SHA256 provenance verification when required or key supplied
    if require_signature or signing_key is not None:
        if not signing_key:
            errors.append("Authenticated provenance required: signing key is missing or empty.")
        elif data.get("signature_alg") != "hmac-sha256":
            errors.append(
                f"Evidence bundle signature_alg must be 'hmac-sha256' (got {data.get('signature_alg')!r})."
            )
        else:
            sig = data.get("signature")
            expected_sig = compute_bundle_signature(data, signing_key)
            if not isinstance(sig, str) or not hmac.compare_digest(sig, expected_sig):
                errors.append("Evidence bundle signature is missing or invalid (tampered or untrusted provenance).")

    # 3. Non-empty tri-state check validation + exit_code & command reconciliation
    checks = data.get("checks", [])
    if not isinstance(checks, list) or not checks:
        errors.append("Evidence bundle contains zero executed checks (empty check list cannot pass).")
    else:
        seen_commands: dict[str, str] = {}
        for chk in checks:
            cname = chk.get("name", "<unnamed>")
            seen_commands[cname] = str(chk.get("command", "")).strip()
            st = chk.get("status")
            ec = chk.get("exit_code")
            if st not in ("pass", "fail", "unable_to_verify"):
                errors.append(f"Check '{cname}' has invalid tri-state status '{st}'.")
            elif st == "pass" and ec != 0:
                errors.append(f"Check '{cname}' claims 'pass' but exit_code={ec}.")
            elif st == "fail":
                errors.append(f"Check '{cname}' failed (exit_code={ec}).")
            elif st == "unable_to_verify":
                errors.append(f"Check '{cname}' returned unable_to_verify; cannot silently pass.")

        for req_spec in (required_checks or []):
            if "=" in req_spec:
                req_name, req_cmd = req_spec.split("=", 1)
                req_name, req_cmd = req_name.strip(), req_cmd.strip()
                if req_name not in seen_commands:
                    errors.append(f"Required check '{req_name}' is missing from evidence bundle.")
                elif seen_commands[req_name] != req_cmd:
                    errors.append(
                        f"Required check '{req_name}' command mismatch: expected '{req_cmd}', got '{seen_commands[req_name]}'."
                    )
            elif req_spec not in seen_commands:
                errors.append(f"Required check '{req_spec}' is missing from evidence bundle.")

    # 4. Fail closed on anything other than 'pass'
    if data["verdict"] != "pass":
        errors.append(f"Evidence bundle verdict is '{data['verdict']}' (only 'pass' clears verification).")

    return errors


def sign_evidence(
    root: Path,
    bundle_path: Path,
    signing_key: str,
    expected_base: str | None = None,
    check_diff: bool = True,
) -> list[str]:
    """Sign an already-collected evidence bundle in an isolated trusted process after verifying its live state."""
    if not signing_key:
        return ["Signing key is missing or empty."]
    errs = verify_evidence(
        root,
        bundle_path,
        check_diff=check_diff,
        expected_base=expected_base,
    )
    if errs:
        return errs
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    data["signature_alg"] = "hmac-sha256"
    data["signature"] = compute_bundle_signature(data, signing_key)
    bundle_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return []


def render_evidence_markdown(bundle: dict[str, Any]) -> str:
    """Render a compact, reviewer-ready PR comment from a Proof-Carrying PR bundle."""
    verdict_badge = {
        "pass": "PASS",
        "needs_review": "NEEDS REVIEW",
        "blocked": "BLOCKED",
    }.get(bundle.get("verdict", ""), "UNKNOWN")

    lines = [
        f"### Proof-Carrying PR Evidence — `{verdict_badge}`",
        "",
        f"- **Intent:** {bundle.get('intent_ref') or '_(not specified)_'}",
        f"- **Risk Tier:** `{bundle.get('risk_tier', 'unknown')}` | **Producer:** `{bundle.get('producer')}` | **Verifier:** `{bundle.get('verifier')}`",
        f"- **Commit:** `{bundle.get('commit_sha', '')[:12]}` | **Diff SHA-256:** `{bundle.get('diff_sha256', '')[:16]}`",
        "",
        "| Check | Status | Duration | Output SHA-256 |",
        "| :--- | :---: | :---: | :--- |",
    ]
    for chk in bundle.get("checks", []):
        out_hash = (chk.get("output_sha256") or "-")[:12]
        lines.append(
            f"| `{chk.get('name')}` | `{chk.get('status')}` | {chk.get('duration_ms', 0)} ms | `{out_hash}` |"
        )
    if not bundle.get("checks"):
        lines.append("| _(none)_ | `unable_to_verify` | 0 ms | `-` |")

    gaps = bundle.get("unverified_gaps") or []
    lines.extend(["", "**What could not be verified:**"])
    if gaps:
        for g in gaps:
            lines.append(f"- {g}")
    else:
        lines.append("- None declared.")

    return "\n".join(lines) + "\n"
