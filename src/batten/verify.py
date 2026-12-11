"""Part 2 & 3: tests-not-weakened, success-is-silent runner, Clean Evaluator gate, and handoff."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .config import load_batten_config
from .context import check_context
from .findings import classify_message_finding
from .intent import (
    _glob_matches,
    check_invariants,
    detect_verifier_modifications,
    discover_local_action_dirs,
    load_invariants,
    normalize_diff_ref,
    resolve_git_changeset,
    run_bound_invariant_verifiers_report,
    validate_diff_ref,
)
from .llp_design import check_design_md, check_llp_v2
from .rules import check_invariant_rules_drift
from .skills import check_skills, check_skills_lock

MAX_SILENT_TAIL_CHARS = 4_000
VALID_VERDICTS = {"PASS", "FAIL_FIXABLE", "FAIL_TEST_TAMPERING", "ESCALATE_IMPOSSIBLE_SPEC"}
VALID_NEXT_ACTIONS = {"MERGE_READY", "RETURN_TO_GENERATOR", "HALT_FOR_HUMAN"}


def run_check_suite(
    root: Path,
    diff_ref: str | None = None,
    verify_invariants: bool = False,
    ack_verifier_modified: bool = False,
) -> dict[str, Any]:
    """Unified deterministic check suite shared by CLI (`batten check`) and MCP (`batten_check`)."""
    errors: list[str] = []
    warnings: list[str] = []
    notes: list[str] = []

    cfg, cfg_errs = load_batten_config(root)
    errors.extend(cfg_errs)

    ctx_errs, ctx_notes = check_context(root)
    errors.extend(ctx_errs)
    notes.extend(ctx_notes)

    skill_errs, skill_notes = check_skills(root)
    for se in skill_errs:
        if se not in errors:
            errors.append(se)
    notes.extend(skill_notes)

    errors.extend(check_skills_lock(root))

    invariants, inv_load_errs = load_invariants(root)
    errors.extend(check_invariants(root, preloaded=(invariants, inv_load_errs)))
    errors.extend(check_invariant_rules_drift(root, preloaded_invariants=invariants))
    errors.extend(check_llp_v2(root))
    errors.extend(check_design_md(root))

    norm_diff, norm_err = normalize_diff_ref(diff_ref)
    preloaded_changeset: dict[str, Any] | None = None
    diff_gate_err: str | None = None
    if norm_err:
        diff_gate_err = norm_err
        errors.append(norm_err)
    base_cfg: dict[str, Any] = {}
    test_changes: list[dict[str, Any]] = []
    if norm_diff is not None:
        changeset, diff_err = resolve_git_changeset(root, norm_diff)
        if diff_err:
            diff_gate_err = diff_err
            errors.append(diff_err)
        else:
            preloaded_changeset = changeset
            base_cfg = _load_base_batten_config(root, changeset["merge_base_sha"])
            raw_base_ignore = base_cfg.get("tests_not_weakened_ignore")
            base_ignore = (
                [item.strip() for item in raw_base_ignore if isinstance(item, str) and item.strip()]
                if isinstance(raw_base_ignore, list)
                else []
            )
            skipped_by_ignore: list[str] = []
            tnw_warnings: list[str] = []
            errors.extend(
                check_tests_not_weakened(
                    root,
                    changeset["merge_base_sha"],
                    changeset["head_sha"],
                    ignore_globs=base_ignore,
                    ignored_files_out=skipped_by_ignore,
                    warnings_out=tnw_warnings,
                )
            )
            warnings.extend(tnw_warnings)
            test_changes = summarize_test_changes(
                root,
                changeset["merge_base_sha"],
                changeset["head_sha"],
                ignore_globs=base_ignore,
            )
            for skipped_path in skipped_by_ignore:
                warnings.append(
                    f"{skipped_path}: tests-not-weakened skipped via base tests_not_weakened_ignore"
                )

            effective_roles = base_cfg.get("roles") if isinstance(base_cfg.get("roles"), dict) and base_cfg.get("roles") else cfg.get("roles")
            if isinstance(effective_roles, dict) and effective_roles:
                errors.extend(
                    check_role_write_authority(
                        root,
                        changeset["merge_base_sha"],
                        changeset["head_sha"],
                        effective_roles,
                    )
                )

    verifiers_run = 0
    verifiers_skipped_reason: str | None = None
    verifier_results: list[dict[str, Any]] = []
    if verify_invariants:
        if diff_gate_err:
            verifiers_skipped_reason = diff_gate_err
        else:
            if preloaded_changeset is None:
                wt_changeset, wt_err = resolve_git_changeset(root, None)
                if wt_err:
                    verifiers_skipped_reason = wt_err
                    errors.append(wt_err)
                else:
                    preloaded_changeset = wt_changeset
            if verifiers_skipped_reason is None:
                v_errs, verifiers_run, verifier_results = run_bound_invariant_verifiers_report(
                    root,
                    diff_ref=norm_diff,
                    preloaded_invariants=invariants,
                    preloaded_changeset=preloaded_changeset,
                )
                errors.extend(v_errs)

    raw_base_vp = base_cfg.get("verifier_paths")
    base_vp = [x.strip() for x in raw_base_vp if isinstance(x, str) and x.strip()] if isinstance(raw_base_vp, list) else []
    # Union of base-pinned and head globs: a PR can add protection but cannot remove base protection.
    verifier_path_globs = list(dict.fromkeys(base_vp + list(cfg.get("verifier_paths") or [])))
    verifier_modifications = detect_verifier_modifications(
        invariants,
        preloaded_changeset,
        verifier_path_globs=verifier_path_globs,
        local_action_dirs=discover_local_action_dirs(root),
    )
    fail_on_vm = bool(base_cfg.get("fail_on_verifier_modified") is True) or bool(cfg.get("fail_on_verifier_modified"))
    workflow_modified = any(
        m["path"].startswith(".github/workflows/")
        or m["path"].startswith(".github/actions/")
        or m["path"] in {"action.yml", "action.yaml"}
        or m["kind"] == "local_action"
        for m in verifier_modifications
    )
    effective_ack = bool(ack_verifier_modified) and not workflow_modified
    if fail_on_vm and ack_verifier_modified and workflow_modified:
        errors.append(
            "verifier-modified: --ack-verifier-modified is ignored when CI workflow or action files are modified in the diff"
        )
    for mod in verifier_modifications:
        inv_part = f" for invariant '{mod['invariant_id']}'" if mod["invariant_id"] else ""
        if fail_on_vm and effective_ack:
            warnings.append(
                f"{mod['path']}: verifier-modified ({mod['kind']}){inv_part} — acknowledged via human-only --ack-verifier-modified"
            )
        elif fail_on_vm:
            errors.append(
                f"{mod['path']}: verifier-modified ({mod['kind']}){inv_part} — requires independent review"
            )
        else:
            warnings.append(
                f"{mod['path']}: verifier-modified ({mod['kind']}){inv_part} — requires independent review"
            )

    findings = [
        *[classify_message_finding(e, severity="error", default_code="check.error") for e in errors],
        *[classify_message_finding(w, severity="warning", default_code="check.warning") for w in warnings],
        *[classify_message_finding(n, severity="note", default_code="check.note") for n in notes],
    ]

    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "notes": notes,
        "findings": findings,
        "invariants_checked": len(invariants),
        "verifiers_run": verifiers_run,
        "verifier_results": verifier_results,
        "verifier_modifications": verifier_modifications,
        "test_changes": test_changes,
        "verifiers_skipped_reason": verifiers_skipped_reason,
    }


_NON_CODE_DOC_EXTS = {".md", ".mdx", ".txt", ".rst", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"}
_JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
_TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "e2e", "testing", "test_utils"}
_TEST_FILENAME_RE = re.compile(
    r"(?:^tests?\.py$|^conftest\.py$|^test_[^/]+\.py$|_test\.(?:py|go|rs)$|[.-](?:e2e-)?(?:test|spec)\.[a-z0-9]+$|\.cy\.[a-z0-9]+$|(?:Test|Tests|Spec)\.(?:java|kt|scala|cs|swift)$)",
    re.IGNORECASE,
)


_TEST_ASSERT_RE = re.compile(
    r"(?:\b(expect|assertEqual|assertTrue|assertFalse|assertRaises|assertIn|assertNotIn)\s*\(|\bassert\s+\S)"
)


def _count_assertion_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if _TEST_ASSERT_RE.search(line))


def _git_show_text(root: Path, ref: str, rel_path: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "show", f"{ref}:./{rel_path}"],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return None
    return proc.stdout if proc.returncode == 0 else None


def summarize_test_changes(
    root: Path,
    base_ref: str,
    head_ref: str,
    ignore_globs: list[str] | None = None,
) -> list[dict[str, Any]]:
    """List every changed test file with assertion-line counts before/after, so reviewers see test edits
    even when no tests-not-weakened rule fires (semantic weakening is not detectable syntactically)."""
    try:
        proc = subprocess.run(
            ["git", "diff", "--relative", "--no-renames", "--name-status", "-z", base_ref, head_ref],
            cwd=root,
            capture_output=True,
            text=True,
        )
    except OSError:
        return []
    if proc.returncode != 0:
        return []
    parts = [x for x in proc.stdout.split("\0") if x]
    changes: list[dict[str, Any]] = []
    for i in range(0, len(parts) - 1, 2):
        status, rel = parts[i][:1], parts[i + 1].replace("\\", "/")
        if not _is_test_file(rel):
            continue
        if any(_glob_matches(rel, pat) for pat in _DEFAULT_TESTS_NOT_WEAKENED_IGNORE):
            continue
        if any(_glob_matches(rel, pat) for pat in (ignore_globs or [])):
            continue
        before = _git_show_text(root, base_ref, rel) if status != "A" else ""
        after = _git_show_text(root, head_ref, rel) if status != "D" else ""
        changes.append(
            {
                "path": rel,
                "status": {"A": "added", "D": "deleted", "M": "modified"}.get(status, status),
                "assertions_before": _count_assertion_lines(before or ""),
                "assertions_after": _count_assertion_lines(after or ""),
            }
        )
    return sorted(changes, key=lambda c: c["path"])


def _is_test_file(rel_path: str) -> bool:
    """Return True if rel_path matches standard source test file/directory conventions (excludes docs)."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm:
        return False
    p = Path(norm)
    if p.suffix.lower() in _NON_CODE_DOC_EXTS:
        return False
    if any(part.lower() in _TEST_DIR_NAMES for part in p.parts[:-1]):
        return True
    return bool(_TEST_FILENAME_RE.search(p.name))


_DEFAULT_TESTS_NOT_WEAKENED_IGNORE = (
    "bin/batten",
    "dist/batten",
    "**/bin/batten",
    "**/dist/batten",
)


def _load_base_batten_config(root: Path, base_ref: str) -> dict[str, Any]:
    """Read .batten/config.json from base_ref so a PR cannot self-disable security/anti-tamper settings."""
    if not base_ref:
        return {}
    rel_prefix = ""
    try:
        p_prefix = subprocess.run(
            ["git", "rev-parse", "--show-prefix"],
            cwd=root,
            capture_output=True,
            text=True,
        )
        if p_prefix.returncode == 0:
            rel_prefix = p_prefix.stdout.strip()
    except OSError:
        return {}
    cfg_git_path = f"{rel_prefix}.batten/config.json"
    try:
        proc = subprocess.run(
            ["git", "show", f"{base_ref}:{cfg_git_path}"],
            cwd=root,
            capture_output=True,
            text=True,
        )
    except OSError:
        return {}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


_TSCONFIG_NAME_RE = re.compile(r"^tsconfig(?:\..+)?\.json$", re.IGNORECASE)
_JEST_CONFIG_NAME_RE = re.compile(r"^(?:jest|vitest)\.config(?:\.[^/]+)*\.[a-z0-9]+$", re.IGNORECASE)
_COVERAGE_METRIC_RE = re.compile(r'["\']?(branches|functions|lines|statements)["\']?\s*:\s*([0-9]+(?:\.[0-9]+)?)')


def check_tests_not_weakened(
    root: Path,
    base_ref: str,
    head_ref: str | None = None,
    ignore_globs: list[str] | None = None,
    ignored_files_out: list[str] | None = None,
    warnings_out: list[str] | None = None,
) -> list[str]:
    """Scan git diff against base_ref (or base_ref..head_ref) for test-weakening anti-patterns (JS/TS/Jest/Vitest/Python)."""
    diff_cmd = (
        ["git", "diff", "--relative", "--unified=0", base_ref, head_ref]
        if head_ref
        else ["git", "diff", "--relative", "--unified=0", base_ref]
    )
    proc = subprocess.run(
        diff_cmd,
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return [f"git diff {base_ref} failed: {proc.stderr.strip()}"]

    custom_ignore = list(ignore_globs or [])
    errors: list[str] = []
    skipped_custom: set[str] = set()
    current_file = ""
    added_asserts = 0
    removed_asserts = 0
    cov_removed: dict[tuple[str, str], list[float]] = {}
    cov_added: dict[tuple[str, str], list[float]] = {}
    strict_true_removed: set[str] = set()
    strict_true_added: set[str] = set()

    js_ts_all_patterns = [
        (re.compile(r"\.(skip|only)(?:\.each)?\s*\("), "test .skip/.only added"),
        (re.compile(r"\bx(it|describe|test)\s*\("), "disabled xit/xdescribe/xtest added"),
        (re.compile(r"(@ts-ignore|@ts-nocheck)"), "typecheck suppression added"),
        (re.compile(r"--passWithNoTests\b"), "Jest --passWithNoTests flag added"),
    ]
    js_ts_test_only_patterns = [
        (re.compile(r"(@ts-expect-error|eslint-disable(?:-next-line|-line)?)"), "typecheck/lint suppression added in test"),
    ]
    py_error_patterns = [
        (re.compile(r"^\s*@pytest\.mark\.(skip|xfail)\b"), "pytest skip/xfail added"),
        (re.compile(r"\bpytestmark\s*=.*pytest\.mark\.(?:skip|xfail)\b"), "pytestmark skip/xfail added"),
        (re.compile(r"\bpytest\.skip\s*\("), "pytest skip call added"),
        (re.compile(r"^\s*@unittest\.skip(?:Unless)?\b"), "unittest skip decorator added"),
        (re.compile(r"\bself\.skipTest\s*\("), "unittest skipTest call added"),
        (re.compile(r"\braise\s+(?:unittest\.)?SkipTest\b"), "unittest SkipTest raised"),
    ]
    py_warn_patterns = [
        (re.compile(r"^\s*@pytest\.mark\.skipif\b"), "pytest.mark.skipif added (verify platform guard)"),
        (re.compile(r"^\s*@unittest\.skipIf\b"), "unittest.skipIf added (verify platform guard)"),
    ]
    tsconfig_patterns = [
        (re.compile(r'"strict"\s*:\s*false\b'), "tsconfig strictness regression (strict: false)"),
        (re.compile(r'"noImplicitAny"\s*:\s*false\b'), "tsconfig strictness regression (noImplicitAny: false)"),
        (re.compile(r'"strictNullChecks"\s*:\s*false\b'), "tsconfig strictness regression (strictNullChecks: false)"),
        (re.compile(r'"skipLibCheck"\s*:\s*true\b'), "tsconfig strictness regression (skipLibCheck: true)"),
    ]
    assert_re = _TEST_ASSERT_RE

    for line in proc.stdout.splitlines():
        if line.startswith("--- a/"):
            current_file = line[6:]
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if line.startswith("+++ /dev/null") or line.startswith("--- /dev/null"):
            continue
        if current_file:
            if any(_glob_matches(current_file, pat) for pat in _DEFAULT_TESTS_NOT_WEAKENED_IGNORE):
                continue
            if any(_glob_matches(current_file, pat) for pat in custom_ignore):
                skipped_custom.add(current_file)
                continue
        fname = Path(current_file).name if current_file else ""
        suffix = Path(current_file).suffix.lower() if current_file else ""
        is_tsconfig = bool(_TSCONFIG_NAME_RE.match(fname))
        is_jest_or_pkg = fname.lower() == "package.json" or bool(_JEST_CONFIG_NAME_RE.match(fname))
        is_workflow = current_file.startswith(".github/workflows/") and suffix in {".yml", ".yaml"}
        is_doc_file = suffix in _NON_CODE_DOC_EXTS
        is_test_file = _is_test_file(current_file)

        if line.startswith("+") and not line.startswith("+++"):
            content = line[1:]
            if is_tsconfig:
                for pat, msg in tsconfig_patterns:
                    if pat.search(content):
                        errors.append(f"{current_file}: {msg} -> {content.strip()}")
                if re.search(r'"strict"\s*:\s*true\b', content):
                    strict_true_added.add(current_file)
            if is_jest_or_pkg or is_workflow:
                if re.search(r"--passWithNoTests\b", content):
                    errors.append(f"{current_file}: Jest --passWithNoTests flag added -> {content.strip()}")
            if is_jest_or_pkg:
                if re.search(r'["\']?testPathIgnorePatterns["\']?\s*:', content):
                    errors.append(f"{current_file}: Jest testPathIgnorePatterns modified/added -> {content.strip()}")
                if re.search(r'["\']?passWithNoTests["\']?\s*:\s*true\b', content):
                    errors.append(f"{current_file}: test config passWithNoTests: true added -> {content.strip()}")
                for m in _COVERAGE_METRIC_RE.finditer(content):
                    cov_added.setdefault((current_file, m.group(1)), []).append(float(m.group(2)))
            if not is_doc_file:
                if suffix in _JS_TS_EXTS:
                    for pat, msg in js_ts_all_patterns:
                        if pat.search(content):
                            errors.append(f"{current_file}: {msg} -> {content.strip()}")
                    if is_test_file:
                        for pat, msg in js_ts_test_only_patterns:
                            if pat.search(content):
                                errors.append(f"{current_file}: {msg} -> {content.strip()}")
                elif suffix == ".py":
                    for pat, msg in py_error_patterns:
                        if pat.search(content):
                            errors.append(f"{current_file}: {msg} -> {content.strip()}")
                    if warnings_out is not None:
                        for pat, msg in py_warn_patterns:
                            if pat.search(content):
                                warnings_out.append(f"{current_file}: {msg} -> {content.strip()}")
            if is_test_file and assert_re.search(content):
                added_asserts += 1
        elif line.startswith("-") and not line.startswith("---"):
            content = line[1:]
            if is_tsconfig and re.search(r'"strict"\s*:\s*true\b', content):
                strict_true_removed.add(current_file)
            if is_jest_or_pkg:
                for m in _COVERAGE_METRIC_RE.finditer(content):
                    cov_removed.setdefault((current_file, m.group(1)), []).append(float(m.group(2)))
            if is_test_file and assert_re.search(content):
                removed_asserts += 1

    for fpath in sorted(strict_true_removed - strict_true_added):
        if not any(fpath in e and "strict" in e for e in errors):
            errors.append(f"{fpath}: tsconfig strictness regression (\"strict\": true removed)")

    for (fpath, metric), old_vals in cov_removed.items():
        new_vals = cov_added.get((fpath, metric), [])
        if old_vals and not new_vals:
            errors.append(
                f"{fpath}: Jest coverageThreshold '{metric}' removed (was {max(old_vals):g})"
            )
        elif old_vals and new_vals and min(new_vals) < max(old_vals):
            errors.append(
                f"{fpath}: Jest coverageThreshold '{metric}' reduced ({max(old_vals):g} -> {min(new_vals):g})"
            )

    if ignored_files_out is not None and skipped_custom:
        ignored_files_out.extend(sorted(skipped_custom))

    if removed_asserts > added_asserts:
        errors.append(
            f"tests-not-weakened: net assertion drop detected (-{removed_asserts} / +{added_asserts})"
        )
    return errors


def check_role_write_authority(
    root: Path,
    base_ref: str,
    head_ref: str,
    roles: dict[str, dict[str, list[str]]],
) -> list[str]:
    """Verify commits in base_ref..head_ref respect role allow_write/deny_write rules based on commit author."""
    if not roles:
        return []
    def _run_role_log(diff_merges_mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "log",
                f"--diff-merges={diff_merges_mode}",
                "--no-renames",
                "--format=__BATTEN_COMMIT__\t%ae\t%an",
                "--name-status",
                f"{base_ref}..{head_ref}",
            ],
            cwd=root,
            capture_output=True,
            text=True,
        )

    proc = _run_role_log("remerge")
    if proc.returncode != 0 and "remerge" in (proc.stderr or "").lower():
        proc = _run_role_log("first-parent")
    if proc.returncode != 0:
        return [f"role-write-authority: git log {base_ref}..{head_ref} failed ({proc.stderr.strip()})"]

    errors: list[str] = []
    seen_errors: set[str] = set()
    current_email = ""
    current_name = ""
    matched_roles: list[tuple[str, dict[str, list[str]]]] = []

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("__BATTEN_COMMIT__\t"):
            parts = line.split("\t", 2)
            current_email = parts[1].strip() if len(parts) > 1 else ""
            current_name = parts[2].strip() if len(parts) > 2 else ""
            matched_roles = []
            for rname, rcfg in roles.items():
                authors = rcfg.get("authors", [])
                if not isinstance(authors, list) or not authors:
                    continue
                if any(
                    fnmatch.fnmatchcase(current_email.lower(), pat.lower())
                    or fnmatch.fnmatchcase(current_name.lower(), pat.lower())
                    for pat in authors
                    if isinstance(pat, str)
                ):
                    matched_roles.append((rname, rcfg))
            continue
        if not matched_roles:
            continue
        status_parts = line.split("\t")
        if len(status_parts) >= 2 and status_parts[0][:1] in {"A", "M", "D", "T", "U", "X", "B", "R", "C"}:
            touched_paths = status_parts[1:]
        else:
            touched_paths = [line]
        for raw_path in touched_paths:
            rel_path = raw_path.replace("\\", "/")
            while rel_path.startswith("./"):
                rel_path = rel_path[2:]
            if not rel_path:
                continue
            for rname, rcfg in matched_roles:
                deny_globs = [g for g in rcfg.get("deny_write", []) if isinstance(g, str)]
                allow_globs = [g for g in rcfg.get("allow_write", []) if isinstance(g, str)]
                for dpat in deny_globs:
                    if _glob_matches(rel_path, dpat):
                        msg = (
                            f"{rel_path}: role '{rname}' (author {current_email or current_name}) "
                            f"is not allowed to modify this file (matched deny_write '{dpat}')"
                        )
                        if msg not in seen_errors:
                            seen_errors.add(msg)
                            errors.append(msg)
                        break
                else:
                    if allow_globs and not any(_glob_matches(rel_path, apat) for apat in allow_globs):
                        msg = (
                            f"{rel_path}: role '{rname}' (author {current_email or current_name}) "
                            f"is not allowed to modify this file (outside allow_write scope)"
                        )
                        if msg not in seen_errors:
                            seen_errors.add(msg)
                            errors.append(msg)
    return errors


def run_silent(stage: str, cmd: list[str], cwd: Path, timeout_sec: int = 300) -> int:
    """Success-is-silent wrapper: emits 1 line on exit 0; writes full log + bounded tail on failure."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        print(f"✗ {stage} timed out after {timeout_sec}s", file=sys.stderr)
        return 124

    if proc.returncode == 0:
        print(f"✓ {stage}")
        return 0

    combined = (proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")
    log_dir = Path(tempfile.gettempdir()) / "batten-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    safe_stage = re.sub(r"[^a-zA-Z0-9_-]", "_", stage)
    log_file = log_dir / f"{safe_stage}.log"
    log_file.write_text(combined, encoding="utf-8")

    tail = combined[-MAX_SILENT_TAIL_CHARS:]
    print(f"✗ {stage} failed (exit {proc.returncode}; full log: {log_file})", file=sys.stderr)
    if tail.strip():
        print(tail, file=sys.stderr)
    return proc.returncode


def evaluate_verdict_gate(
    report_path: Path,
    max_iterations: int = 5,
    prev_report_path: Path | None = None,
) -> tuple[str, list[str]]:
    """Fail-closed evaluator gate enforcing criteria completeness, assertion baseline, and oscillation checks."""
    errors: list[str] = []
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return "HALT_FOR_HUMAN", [f"invalid eval-report.json: {exc}"]

    req = {"run_id", "iteration", "verdict", "test_integrity", "criteria_scores", "defects", "next_action"}
    missing = req - set(data.keys())
    if missing:
        return "HALT_FOR_HUMAN", [f"eval-report.json missing keys: {sorted(missing)}"]

    verdict = data["verdict"]
    if verdict not in VALID_VERDICTS:
        errors.append(f"invalid verdict: {verdict}")
    if data["next_action"] not in VALID_NEXT_ACTIONS:
        errors.append(f"invalid next_action: {data['next_action']}")

    ti = data["test_integrity"]
    if not isinstance(ti, dict) or not ti.get("passed", False):
        return "HALT_FOR_HUMAN", errors + ["test_integrity.passed is false — halting for human review"]
    executed = ti.get("assertions_executed")
    baseline = ti.get("assertions_baseline")
    if isinstance(executed, int) and isinstance(baseline, int) and executed < baseline:
        return "HALT_FOR_HUMAN", errors + [
            f"test_integrity regression: assertions_executed ({executed}) < assertions_baseline ({baseline})"
        ]

    if verdict in {"FAIL_TEST_TAMPERING", "ESCALATE_IMPOSSIBLE_SPEC"}:
        return "HALT_FOR_HUMAN", errors + [f"immediate circuit breaker triggered by {verdict}"]

    criteria = data.get("criteria_scores")
    if not isinstance(criteria, list) or not criteria:
        return "HALT_FOR_HUMAN", errors + ["criteria_scores must be a non-empty list"]

    if verdict == "PASS":
        unpassed = [c.get("criterion_id", "?") for c in criteria if not c.get("passed", False)]
        if unpassed:
            errors.append(f"verdict='PASS' contradicts unpassed criteria: {unpassed}")
        if errors:
            return "HALT_FOR_HUMAN", errors
        return "MERGE_READY", []

    if errors:
        return "HALT_FOR_HUMAN", errors

    iteration = int(data.get("iteration", 1))
    if iteration >= max_iterations:
        return "HALT_FOR_HUMAN", [f"max iterations reached ({iteration}/{max_iterations})"]

    if prev_report_path and prev_report_path.exists():
        prev = json.loads(prev_report_path.read_text(encoding="utf-8"))
        prev_failed = {c["criterion_id"] for c in prev.get("criteria_scores", []) if not c.get("passed")}
        curr_failed = {c["criterion_id"] for c in criteria if not c.get("passed")}
        prev_blockers = sum(1 for d in prev.get("defects", []) if d.get("severity") == "blocker")
        curr_blockers = sum(1 for d in data.get("defects", []) if d.get("severity") == "blocker")
        if curr_failed and curr_failed == prev_failed and curr_blockers >= prev_blockers:
            return "HALT_FOR_HUMAN", [
                f"oscillation detected: identical failing criteria {sorted(curr_failed)} with no blocker reduction"
            ]

    return "RETURN_TO_GENERATOR", []


def init_handoff(root: Path, task_id: str, goal: str, verify_cmd: str, spec_ref: str = "", smoke_cmd: str = "", path: Path | None = None) -> Path:
    target = path if path else root / ".agent" / "handoff.json"
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip() or "0000000"
    branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip() or "main"
    payload = {
        "schema": "handoff/v1",
        "base_sha": sha,
        "branch": branch,
        "smoke_cmd": smoke_cmd,
        "active_task": {
            "id": task_id,
            "spec_ref": spec_ref,
            "goal": goal,
            "verify_cmd": verify_cmd,
            "passes": False,
        },
        "remaining_ids": [],
        "touched_files": [],
        "falsified": [],
        "next_action": f"Implement {task_id}, run verify_cmd, set passes=true only on exit 0.",
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def validate_handoff(target: Path) -> tuple[bool, str]:
    if not target.exists():
        return False, f"handoff file not found: {target}"
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return False, f"invalid JSON in {target}: {exc}"
    req = {"schema", "base_sha", "branch", "smoke_cmd", "active_task", "remaining_ids", "touched_files", "falsified", "next_action"}
    missing = req - set(data.keys())
    if missing or data.get("schema") != "handoff/v1":
        return False, f"invalid handoff.json (missing={sorted(missing)}, schema={data.get('schema')})"
    at = data["active_task"]
    if not isinstance(at, dict) or not {"id", "spec_ref", "goal", "verify_cmd", "passes"}.issubset(at.keys()):
        return False, "invalid active_task in handoff.json"
    return True, f"handoff valid ({at['id']}, passes={at['passes']}, remaining={len(data['remaining_ids'])})"
