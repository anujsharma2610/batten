"""Part 1c: Executable Invariants — semantic domain contracts, strict POSIX globs, @batten#anchor validation, superseded_by chains, and verify: bindings."""
from __future__ import annotations

import ast
import functools
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .context import _fence_open_marker, _is_fence_close, normalize_text
from .findings import make_verifier_result

VALID_INTENT_STATUSES = {"active", "draft", "superseded", "deprecated"}
INTENT_ID_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
# Built by concatenation so this file never self-matches its own anchor regex
_BATTEN_TAG = "@" + "batten"
ANCHOR_LINE_RE = re.compile(
    r"(?:^|\s)(?:#|//|/\*|--)\s*" + re.escape(_BATTEN_TAG) + r"\s+(\S+)"
)
MD_ANCHOR_RE = re.compile(
    r"<!--\s*" + re.escape(_BATTEN_TAG) + r"\s+(\S+?)\s*-->"
)
INTENT_SOURCE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".sh", ".swift", ".kt"}
INTENT_SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv",
    "Pods", ".expo", ".next", ".turbo", ".gradle", ".cache", "coverage", "DerivedData",
}
MAX_INTENT_SCAN_BYTES = 2_000_000


def _build_fence_mask(lines: list[str]) -> list[bool]:
    """CommonMark-compliant per-line fenced-code mask (matches OpenSpec code-fence.ts)."""
    mask = [False] * len(lines)
    active: tuple[str, int] | None = None
    for idx, line in enumerate(lines):
        if active is None:
            opened = _fence_open_marker(line)
            if opened is not None:
                active = opened
                mask[idx] = True
        else:
            mask[idx] = True
            if _is_fence_close(line, active):
                active = None
    return mask


def _unquote_yaml_scalar(val: str) -> str:
    """Strip outer matching YAML quotes without mangling unquoted values that end with a quote (e.g. cmd: ... -c "ok")."""
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _parse_intent_frontmatter(md_path: Path) -> tuple[dict[str, Any] | None, str, list[str]]:
    """Parse YAML frontmatter supporting inline lists and multiline '- item' lists."""
    text = normalize_text(md_path.read_text(encoding="utf-8"))
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text, [f"{md_path}: missing YAML frontmatter starting with '---' on line 1"]
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, text, [f"{md_path}: unterminated YAML frontmatter"]

    fm: dict[str, Any] = {}
    errors: list[str] = []
    list_key: str | None = None

    for raw in lines[1:end_idx]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        stripped = raw.lstrip()
        if stripped.startswith("- ") and list_key is not None:
            fm.setdefault(list_key, []).append(_unquote_yaml_scalar(stripped[2:]))
            continue
        list_key = None
        if ":" not in raw:
            errors.append(f"{md_path}: malformed YAML line '{stripped}'")
            continue
        k, v = raw.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k in fm:
            errors.append(f"{md_path}: duplicate YAML key '{k}'")
            continue
        if not v:
            fm[k] = []
            list_key = k
        elif v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            fm[k] = [_unquote_yaml_scalar(item) for item in inner.split(",") if item.strip()] if inner else []
        else:
            fm[k] = _unquote_yaml_scalar(v)

    body = "\n".join(lines[end_idx + 1 :]).strip()
    return fm, body, errors


def _strip_dot_slash(p: str) -> str:
    while p.startswith("./"):
        p = p[2:]
    return p


@functools.lru_cache(maxsize=512)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX path glob into a regex where '*' does NOT cross '/' and '**' matches across directories."""
    pat = _strip_dot_slash(pattern)
    i = 0
    n = len(pat)
    out = ["^"]
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                if i + 2 < n and pat[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _glob_matches(rel_posix: str, pattern: str) -> bool:
    """Match repo-relative POSIX path against strict POSIX glob ('*' stays within one dir; '**' is recursive)."""
    return bool(_glob_to_regex(pattern).match(_strip_dot_slash(rel_posix)))


def _extract_heading_slugs(body: str) -> set[str]:
    slugs: set[str] = set()
    lines = body.splitlines()
    mask = _build_fence_mask(lines)
    for idx, line in enumerate(lines):
        if mask[idx]:
            continue
        hm = re.match(r"^#{1,6}\s+(.+)$", line)
        if hm:
            raw_heading = hm.group(1).replace("`", "").strip().lower()
            slug = re.sub(r"[^a-z0-9\s_-]", "", raw_heading)
            slug = re.sub(r"\s+", "-", slug).strip("-")
            if slug:
                slugs.add(slug)
    return slugs


def _has_bare_inferred(body: str) -> bool:
    """Return True if bare [inferred] appears outside fenced code blocks and inline backticks."""
    lines = body.splitlines()
    mask = _build_fence_mask(lines)
    for idx, line in enumerate(lines):
        if mask[idx]:
            continue
        low = line.lower()
        if low.count("[inferred]") - low.count("`[inferred]") > 0:
            return True
    return False


def _is_nested_batten_root(dirpath: Path, root: Path) -> bool:
    return dirpath != root and (dirpath / "batten" / "invariants").is_dir()


def _iter_repo_files(root: Path) -> list[str]:
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        dirnames[:] = [d for d in dirnames if d not in INTENT_SKIP_DIRS]
        if _is_nested_batten_root(dp, root):
            dirnames[:] = []
            continue
        for fn in filenames:
            fp = dp / fn
            if not fp.is_symlink():
                files.append(fp.relative_to(root).as_posix())
    return files


def load_invariants(root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Single canonical walker for batten/invariants/**/*.md (shared by check, context, status, and verifiers)."""
    inv_dir = root / "batten" / "invariants"
    if not inv_dir.exists():
        return {}, []

    invariants: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    for md in sorted(inv_dir.rglob("*.md")):
        if md.is_symlink():
            errors.append(f"symlink forbidden in batten/invariants: {md.relative_to(root).as_posix()}")
            continue
        fm, body, fm_errs = _parse_intent_frontmatter(md)
        errors.extend(fm_errs)
        if fm is None:
            continue

        rel = md.relative_to(root).as_posix()
        inv_id = str(fm.get("id", ""))
        status = str(fm.get("status", "")).lower()
        applies_to = fm.get("applies_to", [])
        verify_list = fm.get("verify", [])
        verify_deps = fm.get("verify_deps", [])
        verify_cwd = str(fm.get("verify_cwd", "") or "").strip()
        superseded_by = str(fm.get("superseded_by", "") or "")

        if not inv_id or not INTENT_ID_RE.match(inv_id):
            errors.append(f"{rel}: invalid 'id' ({inv_id!r}); expected semantic domain.slug (e.g., auth.rotate-token)")
            continue
        if inv_id in invariants:
            errors.append(f"{rel}: duplicate invariant id '{inv_id}' (already defined in {invariants[inv_id]['file']})")
            continue
        if status not in VALID_INTENT_STATUSES:
            errors.append(f"{rel}: invalid status '{status}' (allowed: {sorted(VALID_INTENT_STATUSES)})")
        if not isinstance(applies_to, list) or not applies_to:
            errors.append(f"{rel}: 'applies_to' must be a non-empty list of file globs")
        if not isinstance(verify_list, list):
            errors.append(f"{rel}: 'verify' must be a list of executable test/sensor targets")
            verify_list = []
        if not isinstance(verify_deps, list):
            errors.append(f"{rel}: 'verify_deps' must be a list of repo-relative file paths or globs")
            verify_deps = []
        if status == "active":
            if _has_bare_inferred(body):
                errors.append(f"{rel}: '[inferred]' claim forbidden in active invariant")
            if not verify_list:
                errors.append(f"{rel}: active invariant '{inv_id}' must declare at least one 'verify' target")
        if status == "superseded" and not superseded_by:
            errors.append(f"{rel}: superseded invariant '{inv_id}' must declare 'superseded_by: <replacement.id>'")

        summary = ""
        m_contract = re.search(r"##\s+Contract\s*\n+([^\n#]+)", body)
        if m_contract:
            summary = m_contract.group(1).strip()
        else:
            for ln in body.splitlines():
                if ln.strip() and not ln.lstrip().startswith("#"):
                    summary = ln.strip()
                    break

        invariants[inv_id] = {
            "id": inv_id,
            "file": rel,
            "status": status,
            "applies_to": applies_to if isinstance(applies_to, list) else [],
            "verify": verify_list,
            "verify_deps": verify_deps,
            "verify_cwd": verify_cwd,
            "superseded_by": superseded_by,
            "anchors": sorted(_extract_heading_slugs(body)),
            "summary": summary,
            "body": body,
        }

    return invariants, errors


def _has_symlink_ancestor_intent(path: Path, root: Path) -> bool:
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


def _is_in_nested_batten_root(path: Path, root: Path) -> bool:
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    cur = root
    for part in rel.parts[:-1]:
        cur = cur / part
        if _is_nested_batten_root(cur, root):
            return True
    if path.is_dir() and _is_nested_batten_root(path, root):
        return True
    return False


def _validate_verify_cwd(root: Path, inv_file: str, verify_cwd: str) -> tuple[Path | None, str | None]:
    if not verify_cwd:
        return root, None
    p = Path(verify_cwd)
    if p.is_absolute():
        return None, f"{inv_file}: verify_cwd must be a relative path inside the repo ('{verify_cwd}')"
    target = root / p
    if _has_symlink_ancestor_intent(target, root):
        return None, f"{inv_file}: verify_cwd must not traverse symlinks ('{verify_cwd}')"
    try:
        resolved = target.resolve()
        if not resolved.is_relative_to(root.resolve()):
            return None, f"{inv_file}: verify_cwd escapes repository root ('{verify_cwd}')"
    except OSError as exc:
        return None, f"{inv_file}: unreadable verify_cwd '{verify_cwd}' ({exc})"
    if not target.is_dir():
        return None, f"{inv_file}: verify_cwd directory not found ('{verify_cwd}')"
    return target, None


def _resolve_python_unittest_targets(fp: Path, symbol: str) -> tuple[list[str], str | None]:
    """Use AST to resolve exact Python test symbol ('test_name' or 'ClassName.test_name') in fp."""
    try:
        tree = ast.parse(fp.read_text(encoding="utf-8", errors="replace"), filename=str(fp))
    except SyntaxError as exc:
        return [], f"syntax error in '{fp.name}': {exc}"
    if "." in symbol:
        cls_name, method_name = symbol.split(".", 1)
        matches: list[str] = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                        matches.append(f"{cls_name}.{method_name}")
        return matches, None
    class_matches: list[str] = []
    top_matches: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == symbol:
                    class_matches.append(f"{node.name}.{symbol}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == symbol:
            top_matches.append(symbol)
    return (class_matches or top_matches), None


def _check_verify_target_exists(root: Path, inv_file: str, target: str) -> str | None:
    """Verify that a bound test or file target actually exists on disk (blocks silent test deletion)."""
    if target.startswith("cmd:"):
        return None
    if "::" in target:
        file_part, symbol = target.split("::", 1)
        fp = root / file_part
        if not fp.is_file():
            return f"{inv_file}: bound verify file not found '{file_part}'"
        if file_part.endswith(".py"):
            matches, parse_err = _resolve_python_unittest_targets(fp, symbol)
            if parse_err:
                return f"{inv_file}: {parse_err}"
            if not matches:
                return f"{inv_file}: bound verify symbol '{symbol}' not found in '{file_part}'"
            if len(matches) > 1:
                return f"{inv_file}: ambiguous bound verify symbol '{symbol}' in '{file_part}' (matches {matches}; qualify as ClassName.method)"
            return None
        content = fp.read_text(encoding="utf-8", errors="replace")
        if not re.search(rf"\b{re.escape(symbol)}\b", content):
            return f"{inv_file}: bound verify symbol '{symbol}' not found in '{file_part}'"
        return None
    fp = root / target
    if not fp.exists():
        return f"{inv_file}: bound verify path not found '{target}'"
    return None


def _collect_file_anchors(fp: Path, content: str) -> list[tuple[int, str]]:
    """Collect (lineno, raw_token) for @batten anchors in code comments or Markdown HTML comments outside code fences."""
    found: list[tuple[int, str]] = []
    lines = content.splitlines()
    if fp.suffix.lower() == ".md":
        mask = _build_fence_mask(lines)
        for lineno, line in enumerate(lines, 1):
            if mask[lineno - 1]:
                continue
            for m in MD_ANCHOR_RE.finditer(line):
                found.append((lineno, m.group(1)))
    else:
        for lineno, line in enumerate(lines, 1):
            m = ANCHOR_LINE_RE.search(line)
            if m:
                token = m.group(1).rstrip(",;)")
                found.append((lineno, token))
    return found


def _collect_working_tree_files(root: Path) -> tuple[list[str], list[str], bool]:
    """Return (all_regular_files, untracked_regular_files, used_git) excluding symlinks & nested Batten corpora."""
    try:
        chk = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
    except OSError:
        chk = None
    if chk is not None and chk.returncode == 0 and chk.stdout.strip() == "true":
        p_all = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=str(root),
            capture_output=True,
        )
        p_untracked = subprocess.run(
            ["git", "ls-files", "-z", "--others", "--exclude-standard"],
            cwd=str(root),
            capture_output=True,
        )
        if p_all.returncode == 0 and p_untracked.returncode == 0:
            root_str = str(root)
            dir_bad_cache: dict[str, bool] = {}

            def _dir_is_excluded(rel_dir: str) -> bool:
                if not rel_dir:
                    return False
                cached = dir_bad_cache.get(rel_dir)
                if cached is not None:
                    return cached
                parent, _, _ = rel_dir.rpartition("/")
                if parent and _dir_is_excluded(parent):
                    dir_bad_cache[rel_dir] = True
                    return True
                full_dir = os.path.join(root_str, rel_dir)
                bad = os.path.islink(full_dir) or os.path.isdir(os.path.join(full_dir, "batten", "invariants"))
                dir_bad_cache[rel_dir] = bad
                return bad

            def _filter_paths(raw: bytes) -> list[str]:
                out: list[str] = []
                seen: set[str] = set()
                for chunk in raw.split(b"\x00"):
                    if not chunk:
                        continue
                    rel = chunk.decode("utf-8", errors="surrogateescape")
                    if rel in seen:
                        continue
                    seen.add(rel)
                    parent, _, _ = rel.rpartition("/")
                    if parent and _dir_is_excluded(parent):
                        continue
                    full_path = os.path.join(root_str, rel)
                    if os.path.islink(full_path) or not os.path.isfile(full_path):
                        continue
                    out.append(rel)
                return out

            return _filter_paths(p_all.stdout), _filter_paths(p_untracked.stdout), True

    all_walk = _iter_repo_files(root)
    return all_walk, all_walk, False


def _git_anchor_candidates(root: Path, all_files: list[str], untracked_files: list[str], used_git: bool) -> list[str]:
    """Return repo-relative source/Markdown paths that may contain @batten anchors."""
    if used_git:
        try:
            gp = subprocess.run(
                ["git", "grep", "-Ilz", "--fixed-strings", _BATTEN_TAG],
                cwd=str(root),
                capture_output=True,
            )
        except OSError:
            gp = None
        if gp is not None and gp.returncode in (0, 1):
            candidates: list[str] = []
            seen: set[str] = set()
            if gp.returncode == 0:
                for chunk in gp.stdout.split(b"\x00"):
                    if not chunk:
                        continue
                    rel = chunk.decode("utf-8", errors="surrogateescape")
                    if rel not in seen:
                        seen.add(rel)
                        candidates.append(rel)
            for rel in untracked_files:
                if rel not in seen:
                    seen.add(rel)
                    candidates.append(rel)
            return candidates
    return all_files


def check_invariants(
    root: Path,
    preloaded: tuple[dict[str, dict[str, Any]], list[str]] | None = None,
) -> list[str]:
    """Validate batten/invariants/, superseded_by chains, rotted applies_to globs, verify: sensors, and @batten#anchor links."""
    if preloaded is not None:
        invariants, load_errs = preloaded
        errors = list(load_errs)
    else:
        invariants, errors = load_invariants(root)

    # 1. Validate superseded_by chains, bound verify targets, and pre-compile active applies_to globs
    unmatched_globs: list[tuple[dict[str, Any], str, re.Pattern[str]]] = []
    for inv in invariants.values():
        sup = inv.get("superseded_by")
        if sup:
            if sup == inv["id"]:
                errors.append(f"{inv['file']}: invariant '{inv['id']}' cannot supersede itself")
            elif sup not in invariants:
                errors.append(f"{inv['file']}: superseded_by '{sup}' does not exist under batten/invariants/")
            else:
                seen_chain = {inv["id"]}
                cur_id = sup
                while cur_id and cur_id in invariants:
                    if cur_id in seen_chain:
                        errors.append(f"{inv['file']}: superseded_by cycle detected involving '{inv['id']}' and '{cur_id}'")
                        break
                    seen_chain.add(cur_id)
                    cur_id = invariants[cur_id].get("superseded_by") or ""

        if inv["status"] != "active":
            continue
        if inv.get("verify_cwd"):
            _, cwd_err = _validate_verify_cwd(root, inv["file"], inv["verify_cwd"])
            if cwd_err:
                errors.append(cwd_err)
        for target in inv["verify"]:
            err = _check_verify_target_exists(root, inv["file"], target)
            if err:
                errors.append(err)

        for dep in inv.get("verify_deps", []):
            dep_clean = str(dep).strip()
            if not dep_clean or Path(dep_clean).is_absolute() or ".." in Path(dep_clean).parts:
                errors.append(f"{inv['file']}: verify_deps entry '{dep}' must be a repo-relative path or glob")
                continue
            unmatched_globs.append((inv, f"verify_deps:{dep_clean}", _glob_to_regex(dep_clean)))

        for g in inv["applies_to"]:
            unmatched_globs.append((inv, g, _glob_to_regex(g)))

    # 2. Working-tree file set (Git fast-path preserving untracked files, symlinks, and nested corpora; pruned walk fallback)
    all_files, untracked_files, used_git = _collect_working_tree_files(root)
    all_files_set = set(all_files)
    if unmatched_globs:
        for rel in all_files:
            norm_rel = _strip_dot_slash(rel)
            unmatched_globs = [item for item in unmatched_globs if not item[2].match(norm_rel)]
            if not unmatched_globs:
                break

    # 3. Scan anchor candidates with authoritative Batten parser, fence mask, and size cap
    for rel in _git_anchor_candidates(root, all_files, untracked_files, used_git):
        if rel not in all_files_set:
            continue
        ext = os.path.splitext(rel)[1]
        if ext not in INTENT_SOURCE_EXTS and ext.lower() != ".md":
            continue
        fp = root / rel
        try:
            if fp.stat().st_size > MAX_INTENT_SCAN_BYTES:
                continue
            raw_text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if _BATTEN_TAG not in raw_text:
            continue
        content = normalize_text(raw_text)
        for lineno, token in _collect_file_anchors(fp, content):
            ref_id, sep, heading_slug = token.partition("#")
            where = f"{rel}:{lineno}"
            if sep and not heading_slug:
                errors.append(
                    f"{where}: malformed @batten target '{token}' (empty '#heading' anchor)."
                )
                continue
            if not INTENT_ID_RE.match(ref_id):
                errors.append(
                    f"{where}: malformed @batten target '{token}' (expected domain.slug[#heading])."
                )
                continue
            if ref_id not in invariants:
                errors.append(
                    f"{where}: broken @batten {ref_id} (no invariant with id '{ref_id}' under batten/invariants/). Fix: create batten/invariants/... or update the anchor."
                )
                continue
            target_inv = invariants[ref_id]
            if target_inv["status"] == "superseded":
                rep = target_inv.get("superseded_by") or "replacement"
                errors.append(
                    f"{where}: @batten {ref_id} points to superseded invariant ({target_inv['file']}). Fix: migrate anchor to @batten {rep}."
                )
            elif target_inv["status"] == "deprecated":
                errors.append(
                    f"{where}: @batten {ref_id} points to deprecated invariant ({target_inv['file']})."
                )
            elif heading_slug and heading_slug not in set(target_inv.get("anchors", [])):
                errors.append(
                    f"{where}: broken @batten {ref_id}#{heading_slug} (heading '#{heading_slug}' not found in {target_inv['file']})."
                )

    for inv, g, _ in unmatched_globs:
        if g.startswith("verify_deps:"):
            dep_pat = g[len("verify_deps:") :]
            errors.append(
                f"{inv['file']}: active invariant '{inv['id']}' verify_deps '{dep_pat}' matches 0 files in repo. Fix: update verify_deps or restore the verifier file."
            )
        else:
            errors.append(
                f"{inv['file']}: active invariant '{inv['id']}' applies_to glob '{g}' matches 0 files in repo. Fix: update applies_to globs or deprecate/supersede the invariant."
            )

    return errors


def normalize_diff_ref(diff_ref: Any) -> tuple[str | None, str | None]:
    """Normalize optional --diff argument; reject explicit blank or non-string values."""
    if diff_ref is None:
        return None, None
    if not isinstance(diff_ref, str) or not diff_ref.strip():
        return None, "invalid --diff ref: must be a non-empty Git commit ref"
    cleaned = diff_ref.strip()
    if cleaned.startswith("-"):
        return None, f"invalid --diff ref '{cleaned}': cannot start with '-'"
    return cleaned, None


def _parse_git_name_status_z(raw: bytes) -> tuple[list[str], list[str], list[str], list[dict[str, str]], list[str]]:
    """Parse `git diff --name-status -z` into (added, modified, deleted, renamed, all_changed)."""
    tokens = [t.decode("utf-8", errors="surrogateescape") for t in raw.split(b"\x00") if t]
    added: list[str] = []
    modified: list[str] = []
    deleted: list[str] = []
    renamed: list[dict[str, str]] = []
    all_changed: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        status = tokens[i]
        i += 1
        code = status[:1]
        if code in ("R", "C") and i + 1 < n:
            old_p, new_p = tokens[i], tokens[i + 1]
            i += 2
            if code == "R":
                renamed.append({"from": old_p, "to": new_p})
                all_changed.extend([old_p, new_p])
            else:
                added.append(new_p)
                all_changed.append(new_p)
        elif i < n:
            p = tokens[i]
            i += 1
            if code == "A":
                added.append(p)
            elif code == "D":
                deleted.append(p)
            else:
                modified.append(p)
            all_changed.append(p)
    return sorted(set(added)), sorted(set(modified)), sorted(set(deleted)), renamed, sorted(set(all_changed))


def resolve_git_changeset(root: Path, diff_ref: str | None) -> tuple[dict[str, Any], str | None]:
    """Resolve explicit base/merge-base/head changeset with fail-closed Git error propagation."""
    if diff_ref is not None:
        cleaned, norm_err = normalize_diff_ref(diff_ref)
        if norm_err or not cleaned:
            return {}, norm_err or "invalid --diff ref"
        try:
            p_base = subprocess.run(
                ["git", "rev-parse", "--verify", f"{cleaned}^{{commit}}"],
                cwd=str(root), capture_output=True, text=True,
            )
            if p_base.returncode != 0:
                detail = (p_base.stderr or p_base.stdout or "invalid commit revision").strip()
                return {}, f"invalid --diff ref '{cleaned}': {detail}"
            base_sha = p_base.stdout.strip()
            p_head = subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD^{commit}"],
                cwd=str(root), capture_output=True, text=True,
            )
            if p_head.returncode != 0:
                detail = (p_head.stderr or p_head.stdout or "HEAD is not a valid commit").strip()
                return {}, f"invalid --diff ref '{cleaned}': {detail}"
            head_sha = p_head.stdout.strip()
            p_mb = subprocess.run(
                ["git", "merge-base", base_sha, head_sha],
                cwd=str(root), capture_output=True, text=True,
            )
            if p_mb.returncode != 0 or not p_mb.stdout.strip():
                return {}, f"invalid --diff ref '{cleaned}': no common merge base with HEAD"
            merge_base_sha = p_mb.stdout.strip()
            p_diff = subprocess.run(
                ["git", "diff", "--relative", "--name-status", "-z", merge_base_sha, head_sha],
                cwd=str(root), capture_output=True,
            )
            if p_diff.returncode != 0:
                detail = p_diff.stderr.decode("utf-8", errors="replace").strip()
                return {}, f"git diff failed for '{cleaned}': {detail}"
        except OSError as exc:
            return {}, f"git unavailable for --diff '{cleaned}': {exc}"
        added, modified, deleted, renamed, all_changed = _parse_git_name_status_z(p_diff.stdout)
        return {
            "schema_version": 1,
            "mode": "diff",
            "base_ref": cleaned,
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "head_sha": head_sha,
            "added": added,
            "modified": modified,
            "deleted": deleted,
            "renamed": renamed,
            "all_changed": all_changed,
        }, None

    try:
        p_head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=str(root), capture_output=True, text=True,
        )
    except OSError:
        p_head = None
    if p_head is None or p_head.returncode != 0:
        return {
            "schema_version": 1,
            "mode": "full",
            "base_ref": "",
            "base_sha": "",
            "merge_base_sha": "",
            "head_sha": "",
            "added": [],
            "modified": [],
            "deleted": [],
            "renamed": [],
            "all_changed": [],
        }, None
    head_sha = p_head.stdout.strip()
    p_diff = subprocess.run(["git", "diff", "--relative", "--name-status", "-z", "HEAD"], cwd=str(root), capture_output=True)
    if p_diff.returncode != 0:
        detail = p_diff.stderr.decode("utf-8", errors="replace").strip()
        return {}, f"git diff HEAD failed: {detail or 'non-zero exit'}"
    added, modified, deleted, renamed, all_changed = _parse_git_name_status_z(p_diff.stdout)
    p_untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=str(root), capture_output=True,
    )
    if p_untracked.returncode != 0:
        detail = p_untracked.stderr.decode("utf-8", errors="replace").strip()
        return {}, f"git ls-files --others failed: {detail or 'non-zero exit'}"
    untracked = [p.decode("utf-8", errors="surrogateescape") for p in p_untracked.stdout.split(b"\x00") if p]
    added = sorted(set(added) | set(untracked))
    all_changed = sorted(set(all_changed) | set(untracked))
    return {
        "schema_version": 1,
        "mode": "working_tree" if all_changed else "full",
        "base_ref": "HEAD",
        "base_sha": head_sha,
        "merge_base_sha": head_sha,
        "head_sha": head_sha,
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "renamed": renamed,
        "all_changed": all_changed,
    }, None


def validate_diff_ref(root: Path, diff_ref: str) -> str | None:
    """Verify that diff_ref resolves to a valid Git commit with a common merge base with HEAD."""
    _, err = resolve_git_changeset(root, diff_ref)
    return err


def _git_changed_paths(root: Path, diff_ref: str | None) -> list[str]:
    changeset, err = resolve_git_changeset(root, diff_ref)
    if err:
        return []
    return list(changeset.get("all_changed", []))


def _format_failure_excerpt(stdout: str, stderr: str, max_lines: int = 10, max_chars: int = 800) -> str:
    """Return a concise tail excerpt budgeting stderr first, then stdout with any remaining space."""
    err_lines = [ln.rstrip() for ln in (stderr or "").splitlines() if ln.strip()][-max_lines:]
    err_text = "\n".join(err_lines)
    if len(err_text) > max_chars:
        return "..." + err_text[-(max_chars - 3) :]
    remaining_lines = max_lines - len(err_lines)
    remaining_chars = max_chars - len(err_text) - (1 if err_text else 0)
    if remaining_lines <= 0 or remaining_chars <= 4:
        return err_text
    out_lines = [ln.rstrip() for ln in (stdout or "").splitlines() if ln.strip()][-remaining_lines:]
    out_text = "\n".join(out_lines)
    if not out_text:
        return err_text
    if len(out_text) > remaining_chars:
        out_text = "..." + out_text[-(remaining_chars - 3) :]
    return f"{err_text}\n{out_text}" if err_text else out_text


def resolve_context_invariants(
    root: Path,
    paths: list[str] | None = None,
    diff_ref: str | None = None,
    preloaded_invariants: dict[str, dict[str, Any]] | None = None,
    preloaded_changeset: dict[str, Any] | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Return (resolved_paths, matching_active_invariants) for progressive-disclosure agent orientation."""
    invariants = preloaded_invariants if preloaded_invariants is not None else load_invariants(root)[0]
    active = [inv for inv in invariants.values() if inv["status"] == "active"]
    root_resolved = root.resolve()

    target_paths: list[str] = []
    if paths:
        for p in paths:
            is_trailing_dir = p.endswith("/") or p.endswith("\\")
            candidate = Path(p)
            full_candidate = candidate if candidate.is_absolute() else (root / candidate)
            if _has_symlink_ancestor_intent(full_candidate, root):
                continue
            try:
                resolved = full_candidate.resolve()
                rel_p = resolved.relative_to(root_resolved).as_posix()
            except (OSError, ValueError):
                continue
            if _is_in_nested_batten_root(root / rel_p, root):
                continue
            if is_trailing_dir and rel_p and not rel_p.endswith("/") and rel_p != ".":
                rel_p += "/"
            target_paths.append(rel_p)
        if not target_paths:
            return [], []
    else:
        if preloaded_changeset is not None:
            target_paths = list(preloaded_changeset.get("all_changed", []))
        else:
            target_paths = _git_changed_paths(root, diff_ref)
        if not target_paths:
            # Explicit diff_ref with empty diff matches 0 invariants; absent scope returns all active invariants
            return [], ([] if diff_ref is not None else active)

    repo_files_cache: list[str] | None = None
    expanded_files: list[str] = []
    for rel in target_paths:
        clean_rel = _strip_dot_slash(rel).rstrip("/")
        candidate_path = root / clean_rel if clean_rel not in ("", ".") else root
        if clean_rel in ("", ".") or candidate_path.is_dir():
            if repo_files_cache is None:
                repo_files_cache = _collect_working_tree_files(root)[0]
            if clean_rel in ("", "."):
                expanded_files.extend(repo_files_cache)
            else:
                prefix = clean_rel + "/"
                expanded_files.extend(rf for rf in repo_files_cache if rf.startswith(prefix))
        elif not rel.endswith("/"):
            expanded_files.append(clean_rel)

    matched_ids: set[str] = set()
    for rel in dict.fromkeys(expanded_files):
        norm_rel = _strip_dot_slash(rel)
        for inv in active:
            if inv["id"] in matched_ids:
                continue
            if norm_rel == inv["file"]:
                matched_ids.add(inv["id"])
                continue
            if any(_glob_matches(norm_rel, g) for g in inv["applies_to"]):
                matched_ids.add(inv["id"])
                continue
            if any(_glob_matches(norm_rel, d) for d in inv.get("verify_deps", [])):
                matched_ids.add(inv["id"])
                continue
            for v in inv["verify"]:
                if not v.startswith("cmd:") and _strip_dot_slash(v.split("::", 1)[0]) == norm_rel:
                    matched_ids.add(inv["id"])
                    break
        fp = root / rel
        if (
            fp.is_file()
            and not _has_symlink_ancestor_intent(fp, root)
            and not _is_in_nested_batten_root(fp, root)
            and (fp.suffix in INTENT_SOURCE_EXTS or fp.suffix.lower() == ".md")
        ):
            try:
                if fp.stat().st_size > MAX_INTENT_SCAN_BYTES:
                    continue
                raw_text = fp.read_text(encoding="utf-8")
                if _BATTEN_TAG not in raw_text:
                    continue
                content = normalize_text(raw_text)
                for _, token in _collect_file_anchors(fp, content):
                    ref_id = token.partition("#")[0]
                    if ref_id in invariants and invariants[ref_id]["status"] == "active":
                        matched_ids.add(ref_id)
            except (OSError, UnicodeDecodeError):
                pass

    matched = [invariants[i] for i in sorted(matched_ids)]
    return target_paths, matched


_EXACT_UNITTEST_RUNNER = (
    "import importlib, importlib.util, pathlib, sys, unittest\n"
    "fp = pathlib.Path(sys.argv[1]).resolve()\n"
    "target = sys.argv[2]\n"
    "root = pathlib.Path(sys.argv[3]).resolve()\n"
    "if str(root) not in sys.path:\n"
    "    sys.path.insert(0, str(root))\n"
    "mod = None\n"
    "try:\n"
    "    rel_parts = fp.relative_to(root).with_suffix('').parts\n"
    "except ValueError:\n"
    "    rel_parts = ()\n"
    "if rel_parts and all(p.isidentifier() for p in rel_parts):\n"
    "    mod = importlib.import_module('.'.join(rel_parts))\n"
    "else:\n"
    "    spec = importlib.util.spec_from_file_location('_batten_bound_test', fp)\n"
    "    if spec is None or spec.loader is None:\n"
    "        sys.stderr.write(f'could not load module from {fp}\\n')\n"
    "        sys.exit(2)\n"
    "    mod = importlib.util.module_from_spec(spec)\n"
    "    spec.loader.exec_module(mod)\n"
    "suite = unittest.defaultTestLoader.loadTestsFromName(target, module=mod)\n"
    "res = unittest.TextTestRunner(verbosity=2).run(suite)\n"
    "if res.testsRun != 1 or res.failures or res.errors or res.skipped or res.expectedFailures or res.unexpectedSuccesses:\n"
    "    sys.exit(1)\n"
)


_LOCAL_USES_RE = re.compile(r"""^\s*-?\s*uses:\s*['"]?\./([^'"\s#@]*)""")


def discover_local_action_dirs(root: Path) -> list[str]:
    """Return repo-relative dirs of local actions referenced as `uses: ./<dir>` by workflows or other local actions.

    Root (`uses: ./`) and `.github/` paths are excluded because they are already protected as workflow files.
    """
    dirs: set[str] = set()
    scan: list[Path] = []
    gh = root / ".github"
    for sub in ("workflows", "actions"):
        base = gh / sub
        if base.is_dir() and not base.is_symlink():
            for fp in sorted(base.rglob("*")):
                if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in {".yml", ".yaml"}:
                    scan.append(fp)
    queue = list(scan)
    visited: set[Path] = set()
    while queue:
        fp = queue.pop(0)
        if fp in visited:
            continue
        visited.add(fp)
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for line in text.splitlines():
            m = _LOCAL_USES_RE.match(line)
            if not m:
                continue
            rel = _strip_dot_slash(m.group(1).replace("\\", "/")).strip("/")
            if not rel or rel == "." or rel.startswith(".github/") or ".." in rel.split("/"):
                continue
            if rel not in dirs:
                dirs.add(rel)
                for name in ("action.yml", "action.yaml"):
                    nested = root / rel / name
                    if nested.is_file() and not nested.is_symlink():
                        queue.append(nested)
    return sorted(dirs)


def detect_verifier_modifications(
    invariants: dict[str, dict[str, Any]],
    changeset: dict[str, Any] | None,
    verifier_path_globs: list[str] | None = None,
    local_action_dirs: list[str] | None = None,
) -> list[dict[str, str]]:
    """Detect changes to invariant contracts, bound verify targets, verify_deps files, declared
    `verifier_paths`, workflows/actions, and local actions referenced via `uses: ./<dir>` in a changeset."""
    if not changeset:
        return []
    changed = [_strip_dot_slash(p.replace("\\", "/")) for p in changeset.get("all_changed", []) if p]
    if not changed:
        return []
    mods: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(inv_id: str, path: str, kind: str) -> None:
        key = (inv_id, path, kind)
        if key not in seen:
            seen.add(key)
            mods.append({"invariant_id": inv_id, "path": path, "kind": kind})

    _PROTECTED_HOOK_FILES = {
        "hooks.yaml",
        "action.yml",
        "action.yaml",
        "bin/batten",
        "dist/batten",
        ".claude/settings.json",
        ".codex/hooks.json",
        ".gemini/settings.json",
        ".cursor/hooks.json",
        ".github/hooks/batten.json",
        ".windsurf/hooks.json",
        ".kiro/hooks/batten.json",
        "lefthook.yml",
    }

    for rel in sorted(set(changed)):
        if rel in {".batten/config.json", ".batten/audit-baseline.json"}:
            _add("", rel, "batten_config")
        if (
            rel in _PROTECTED_HOOK_FILES
            or rel.startswith(".github/workflows/")
            or rel.startswith(".github/actions/")
        ):
            _add("", rel, "workflow_or_hooks")
        for adir in local_action_dirs or []:
            if rel == adir or rel.startswith(adir.rstrip("/") + "/"):
                _add("", rel, "local_action")
                break
        for glob in verifier_path_globs or []:
            if _glob_matches(rel, glob):
                _add("", rel, "verifier_path")
                break
        matched_contract = False
        for inv in invariants.values():
            if rel == _strip_dot_slash(inv["file"]):
                _add(inv["id"], rel, "invariant_contract")
                matched_contract = True
            for v in inv.get("verify", []):
                if not v.startswith("cmd:") and _strip_dot_slash(v.split("::", 1)[0]) == rel:
                    _add(inv["id"], rel, "verify_target")
            for dep in inv.get("verify_deps", []):
                if _glob_matches(rel, str(dep)):
                    _add(inv["id"], rel, "verify_dep")
        if not matched_contract and rel.startswith("batten/invariants/"):
            _add("", rel, "invariant_contract")
    return mods


def run_bound_invariant_verifiers_report(
    root: Path,
    paths: list[str] | None = None,
    diff_ref: str | None = None,
    preloaded_invariants: dict[str, dict[str, Any]] | None = None,
    preloaded_changeset: dict[str, Any] | None = None,
) -> tuple[list[str], int, list[dict[str, Any]]]:
    """Execute bound verify: targets serially and return (errors, verifiers_run, verifier_results)."""
    if preloaded_changeset is not None:
        changeset = preloaded_changeset
    else:
        changeset, cs_err = resolve_git_changeset(root, diff_ref)
        if cs_err:
            return [cs_err], 0, []
    _, matched = resolve_context_invariants(
        root,
        paths=paths,
        diff_ref=diff_ref,
        preloaded_invariants=preloaded_invariants,
        preloaded_changeset=changeset,
    )
    errors: list[str] = []
    results: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str]] = set()
    verifiers_run = 0
    changeset_file: Path | None = None
    run_env = dict(os.environ)

    if matched:
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="batten-changeset-", suffix=".json", delete=False
            ) as tf:
                json.dump(changeset, tf, indent=2)
                tf.write("\n")
                changeset_file = Path(tf.name)
            run_env["BATTEN_CHANGESET_FILE"] = str(changeset_file)
            merge_base_sha = changeset.get("merge_base_sha") or changeset.get("base_sha") or ""
            if merge_base_sha:
                run_env["BATTEN_BASE_REF"] = str(merge_base_sha)
                run_env["BATTEN_MERGE_BASE"] = str(merge_base_sha)
            if changeset.get("head_sha"):
                run_env["BATTEN_HEAD_SHA"] = str(changeset["head_sha"])
        except OSError as exc:
            return [f"failed to write BATTEN_CHANGESET_FILE: {exc}"], 0, []

    try:
        for inv in matched:
            run_cwd, cwd_err = _validate_verify_cwd(root, inv["file"], inv.get("verify_cwd", ""))
            if cwd_err or run_cwd is None:
                msg = cwd_err or f"{inv['file']}: invalid verify_cwd"
                errors.append(msg)
                results.append(make_verifier_result(inv["id"], inv.get("verify_cwd", ""), "error", excerpt=msg))
                continue
            cwd_label = inv.get("verify_cwd", "")
            for target in inv["verify"]:
                dedup_key = (str(run_cwd), target)
                if dedup_key in seen_targets:
                    continue
                seen_targets.add(dedup_key)
                if target.startswith("cmd:"):
                    cmd_str = target[4:].strip()
                    verifiers_run += 1
                    t0 = time.monotonic()
                    try:
                        proc = subprocess.run(
                            cmd_str,
                            cwd=str(run_cwd),
                            env=run_env,
                            shell=True,
                            capture_output=True,
                            text=True,
                            timeout=180,
                        )
                    except subprocess.TimeoutExpired:
                        dur_ms = int((time.monotonic() - t0) * 1000)
                        msg = f"invariant {inv['id']}: verify command timed out after 180s [{cmd_str}]"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "timeout", duration_ms=dur_ms, excerpt=msg, cwd=cwd_label))
                        continue
                    except OSError as exc:
                        dur_ms = int((time.monotonic() - t0) * 1000)
                        msg = f"invariant {inv['id']}: failed to launch verify command ({exc}) [{cmd_str}]"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", duration_ms=dur_ms, excerpt=msg, cwd=cwd_label))
                        continue
                    dur_ms = int((time.monotonic() - t0) * 1000)
                    if proc.returncode != 0:
                        excerpt = _format_failure_excerpt(proc.stdout or "", proc.stderr or "")
                        cwd_note = f" in {cwd_label}" if cwd_label else ""
                        msg = f"invariant {inv['id']}: verify command failed (exit {proc.returncode}) [{cmd_str}{cwd_note}]"
                        if excerpt:
                            msg += f"\n{excerpt}"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "fail", exit_code=proc.returncode, duration_ms=dur_ms, excerpt=excerpt, cwd=cwd_label))
                    else:
                        results.append(make_verifier_result(inv["id"], target, "pass", exit_code=0, duration_ms=dur_ms, cwd=cwd_label))
                elif "::" in target and target.split("::", 1)[0].endswith(".py"):
                    file_part, test_name = target.split("::", 1)
                    fp = root / file_part
                    if not fp.is_file():
                        msg = f"invariant {inv['id']}: bound test file not found '{file_part}'"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", excerpt=msg, cwd=cwd_label))
                        continue
                    matches, parse_err = _resolve_python_unittest_targets(fp, test_name)
                    if parse_err:
                        msg = f"invariant {inv['id']}: {parse_err}"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", excerpt=msg, cwd=cwd_label))
                        continue
                    if not matches:
                        msg = f"invariant {inv['id']}: bound test symbol '{test_name}' not found in '{file_part}'"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", excerpt=msg, cwd=cwd_label))
                        continue
                    if len(matches) > 1:
                        msg = (
                            f"invariant {inv['id']}: ambiguous bound test symbol '{test_name}' in '{file_part}' "
                            f"(matches {matches}; qualify as ClassName.method)"
                        )
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", excerpt=msg, cwd=cwd_label))
                        continue
                    exact_id = matches[0]
                    cmd_list = [sys.executable, "-c", _EXACT_UNITTEST_RUNNER, str(fp), exact_id, str(root)]
                    cmd_display = f"{sys.executable} -m unittest {exact_id} ({file_part})"
                    verifiers_run += 1
                    t0 = time.monotonic()
                    try:
                        proc = subprocess.run(
                            cmd_list,
                            cwd=str(run_cwd),
                            env=run_env,
                            capture_output=True,
                            text=True,
                            timeout=180,
                        )
                    except subprocess.TimeoutExpired:
                        dur_ms = int((time.monotonic() - t0) * 1000)
                        msg = f"invariant {inv['id']}: bound test '{target}' timed out after 180s [{cmd_display}]"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "timeout", duration_ms=dur_ms, excerpt=msg, cwd=cwd_label))
                        continue
                    except OSError as exc:
                        dur_ms = int((time.monotonic() - t0) * 1000)
                        msg = f"invariant {inv['id']}: failed to launch bound test '{target}' ({exc})"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "error", duration_ms=dur_ms, excerpt=msg, cwd=cwd_label))
                        continue
                    dur_ms = int((time.monotonic() - t0) * 1000)
                    stderr = proc.stderr or ""
                    stdout = proc.stdout or ""
                    if re.search(r"\b(skipped|expected failures|unexpected successes)=", stderr):
                        excerpt = _format_failure_excerpt(stdout, stderr)
                        msg = (
                            f"invariant {inv['id']}: bound test '{target}' did not produce a clean passing outcome "
                            f"(skipped/expectedFailure cannot clear verification) [{cmd_display}]"
                        )
                        if excerpt:
                            msg += f"\n{excerpt}"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "fail", exit_code=proc.returncode, duration_ms=dur_ms, excerpt=excerpt, cwd=cwd_label))
                    elif proc.returncode != 0 or "Ran 0 tests" in stderr:
                        excerpt = _format_failure_excerpt(stdout, stderr)
                        msg = f"invariant {inv['id']}: bound test '{target}' failed or ran 0 tests [{cmd_display}]"
                        if excerpt:
                            msg += f"\n{excerpt}"
                        errors.append(msg)
                        results.append(make_verifier_result(inv["id"], target, "fail", exit_code=proc.returncode, duration_ms=dur_ms, excerpt=excerpt, cwd=cwd_label))
                    else:
                        results.append(make_verifier_result(inv["id"], target, "pass", exit_code=0, duration_ms=dur_ms, cwd=cwd_label))
                else:
                    msg = (
                        f"invariant {inv['id']}: bound verify target '{target}' is not executable (use 'tests/file.py::test_name' or 'cmd: <command>')"
                    )
                    errors.append(msg)
                    results.append(make_verifier_result(inv["id"], target, "error", excerpt=msg, cwd=cwd_label))
    finally:
        if changeset_file is not None:
            try:
                changeset_file.unlink(missing_ok=True)
            except OSError:
                pass
    return errors, verifiers_run, results


def run_bound_invariant_verifiers_detailed(
    root: Path,
    paths: list[str] | None = None,
    diff_ref: str | None = None,
    preloaded_invariants: dict[str, dict[str, Any]] | None = None,
    preloaded_changeset: dict[str, Any] | None = None,
) -> tuple[list[str], int]:
    """Execute bound verify: targets serially with BATTEN_CHANGESET_FILE and normalized timeout/spawn errors."""
    errors, verifiers_run, _ = run_bound_invariant_verifiers_report(
        root,
        paths=paths,
        diff_ref=diff_ref,
        preloaded_invariants=preloaded_invariants,
        preloaded_changeset=preloaded_changeset,
    )
    return errors, verifiers_run


def run_bound_invariant_verifiers(
    root: Path,
    paths: list[str] | None = None,
    diff_ref: str | None = None,
) -> list[str]:
    """Execute bound verify: tests/commands for all matching active invariants (fails on skipped or non-executable targets)."""
    errors, _, _ = run_bound_invariant_verifiers_report(root, paths=paths, diff_ref=diff_ref)
    return errors


def create_invariant(
    root: Path,
    inv_id: str,
    applies_to: list[str],
    verify: list[str] | None = None,
    summary: str = "",
    status: str = "draft",
    verify_cwd: str | None = None,
    verify_deps: list[str] | None = None,
) -> Path:
    """Scaffold a new batten/invariants/<domain>/<slug>.md file without overwriting existing invariants."""
    if not INTENT_ID_RE.match(inv_id):
        raise ValueError(f"invalid invariant id '{inv_id}' (expected semantic domain.slug, e.g., auth.rotate-token)")
    if status not in VALID_INTENT_STATUSES:
        raise ValueError(f"invalid status '{status}' (allowed: {sorted(VALID_INTENT_STATUSES)})")
    if not applies_to:
        raise ValueError("at least one --applies glob is required")

    existing, _ = load_invariants(root)
    if inv_id in existing:
        raise FileExistsError(f"invariant '{inv_id}' already exists at {existing[inv_id]['file']}")

    domain, slug = inv_id.split(".", 1)
    slug_file = slug.replace(".", "-") + ".md"
    target = root / "batten" / "invariants" / domain / slug_file
    if target.exists():
        raise FileExistsError(f"file already exists: {target.relative_to(root).as_posix()}")

    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "---",
        f"id: {inv_id}",
        f"status: {status}",
        "applies_to:",
    ]
    for g in applies_to:
        lines.append(f"  - {g}")
    if verify_cwd:
        lines.append(f'verify_cwd: "{verify_cwd}"')
    lines.append("verify:")
    for v in (verify or []):
        lines.append(f"  - {v}")
    if verify_deps:
        lines.append("verify_deps:")
        for d in verify_deps:
            lines.append(f"  - {d}")
    lines.extend(
        [
            "---",
            "",
            f"# {inv_id}",
            "",
            "## Contract",
            summary or "Describe the non-negotiable invariant that must hold for the scoped files.",
            "",
            "## Why",
            "Record the failure mode or architectural rationale that motivated this invariant.",
            "",
        ]
    )
    target.write_text("\n".join(lines), encoding="utf-8")
    return target


def supersede_invariant(root: Path, old_id: str, new_id: str) -> Path:
    """Mark an existing invariant as superseded and link superseded_by: <new_id>."""
    if old_id == new_id:
        raise ValueError("an invariant cannot supersede itself")
    invariants, _ = load_invariants(root)
    if old_id not in invariants:
        raise FileNotFoundError(f"invariant '{old_id}' not found under batten/invariants/")
    if new_id not in invariants:
        raise FileNotFoundError(f"replacement invariant '{new_id}' not found under batten/invariants/")

    old_path = root / invariants[old_id]["file"]
    text = normalize_text(old_path.read_text(encoding="utf-8"))
    lines = text.splitlines()
    end_idx = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end_idx is None:
        raise ValueError(f"{invariants[old_id]['file']}: unterminated YAML frontmatter")

    new_fm: list[str] = []
    replaced_status = False
    replaced_sup = False
    for ln in lines[1:end_idx]:
        if re.match(r"^\s*status\s*:", ln):
            new_fm.append("status: superseded")
            replaced_status = True
        elif re.match(r"^\s*superseded_by\s*:", ln):
            new_fm.append(f"superseded_by: {new_id}")
            replaced_sup = True
        else:
            new_fm.append(ln)
    if not replaced_status:
        new_fm.append("status: superseded")
    if not replaced_sup:
        new_fm.append(f"superseded_by: {new_id}")

    updated = ["---", *new_fm, "---", *lines[end_idx + 1 :]]
    old_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    return old_path


def format_context_markdown(paths: list[str], invariants: list[dict[str, Any]]) -> str:
    scope = ", ".join(paths) if paths else "all active invariants"
    lines = [f"# Batten Context ({scope})", ""]
    if not invariants:
        lines.append("No active invariants matched the target scope.")
        return "\n".join(lines)
    for inv in invariants:
        lines.append(f"## `{inv['id']}` (`{inv['file']}`)")
        if inv["summary"]:
            lines.append(inv["summary"])
        lines.append(f"- **Applies to:** {', '.join(f'`{g}`' for g in inv['applies_to'])}")
        lines.append(f"- **Verify:** {', '.join(f'`{v}`' for v in inv['verify'])}")
        lines.append("")
    return "\n".join(lines).rstrip()
