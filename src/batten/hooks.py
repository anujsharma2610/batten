"""Part 5: Portable hooks.yaml IR parser, 8-target compiler (Claude, Codex, Gemini, Cursor, Copilot, Windsurf, Kiro, Lefthook), and fail-closed Python hook dispatcher."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .intent import format_context_markdown, resolve_context_invariants

VALID_PHASES = {"pre_shell", "pre_write", "post_edit", "pre_stop", "git_pre_commit"}
VALID_TARGETS = {"claude", "codex", "gemini", "cursor", "copilot", "windsurf", "kiro", "git"}

DANGEROUS_SHELL_RE = re.compile(
    r"((?:\b(?:ba|z|da|k)?sh|\bsource|(?:^|[\s;|&(])\.)\s+<\(\s*(?:curl|wget)\b|\bdd\s+if=|\bmkfs\.|\bprisma\s+(?:migrate\s+reset|db\s+push\s+[^;&|\n]*--force-reset)\b)",
    re.IGNORECASE,
)
_RM_EXACT_DANGEROUS_TARGETS = {"/", "/*", "~", "~/", "~/*", ".", "./", "./*", ".*", "*", "*/", "..", ".git", "./.git"}
_SAFE_TEMP_PREFIXES = (
    "/tmp/",
    "/private/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "$TMPDIR/",
    "${TMPDIR}/",
)
_GIT_GLOBAL_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
_WRAPPER_VALUE_OPTS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"},
    "doas": {"-u"},
    "nice": {"-n"},
    "env": {"-u", "-C", "-S"},
    "xargs": {"-I", "-J", "-L", "-n", "-P", "-s", "-E", "-d", "-a"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
}
_WRAPPER_CMDS = {"sudo", "doas", "command", "env", "nohup", "time", "nice", "exec", "xargs", "timeout"}
_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh"}
_DANGEROUS_HEADS = {"rm", "git", "find", "eval", "su"} | _SHELL_INTERPRETERS
_TEXT_DATA_CMDS = {
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk",
    "cat", "head", "tail", "less", "more", "wc", "cut", "tr", "sort", "uniq", "diff",
}
_MAX_SHELL_PARSE_DEPTH = 4


def _is_dangerous_rm_target(raw_target: str) -> bool:
    t = raw_target.strip()
    if (t.startswith("$'") and t.endswith("'")) or (t.startswith('$"') and t.endswith('"')):
        t = t[2:-1]
    t = t.strip("\"'")
    if t.startswith("$") and len(t) > 1 and t[1] in ("/", "~", ".", "*"):
        t = t[1:]
    if not t:
        return False
    if t in _RM_EXACT_DANGEROUS_TARGETS:
        return True
    if t.rstrip("/") in ("$TMPDIR", "${TMPDIR}"):
        return True
    if t.startswith("~") or t.startswith("$HOME") or t.startswith("${HOME"):
        return True
    parts = [p for p in t.split("/") if p]
    if ".." in parts:
        return True
    if t == ".git" or t.startswith(".git/") or t.endswith("/.git"):
        return True
    for safe_prefix in _SAFE_TEMP_PREFIXES:
        if t.startswith(safe_prefix):
            rest = t[len(safe_prefix):].strip("/")
            if rest and rest not in ("*", ".", ".."):
                return False
            return True
    if t.startswith("/"):
        return True
    return False


def _tokenize_segment(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _unwrap_cmd_prefix_with_extras(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Unwrap known command prefixes and also collect embedded command strings (e.g., `env -S '...'`)."""
    extras: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        base = os.path.basename(tok).lower()
        if base in _WRAPPER_CMDS:
            val_opts = _WRAPPER_VALUE_OPTS.get(base, set())
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                opt = tokens[i]
                i += 1
                if base == "env":
                    if opt == "-S" and i < len(tokens):
                        extras.append(tokens[i])
                        i += 1
                        continue
                    if opt.startswith("-S") and len(opt) > 2:
                        extras.append(opt[2:])
                        continue
                if opt in val_opts and i < len(tokens):
                    i += 1
            if base == "timeout" and i < len(tokens) and re.match(r"^[0-9]+(?:\.[0-9]+)?[smhd]?$", tokens[i]):
                i += 1
            continue
        if "=" in tok and not tok.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        break
    return tokens[i:], extras


def _unwrap_cmd_prefix(tokens: list[str]) -> list[str]:
    unwrapped, _ = _unwrap_cmd_prefix_with_extras(tokens)
    return unwrapped


def _split_shell_commands_with_ops(cmd: str) -> list[tuple[str, str]]:
    """Split a shell command string on top-level operators (||, &&, ;, |, &, newline) preserving the following operator."""
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "(":
                paren_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")" and paren_depth > 0:
                paren_depth -= 1
                buf.append(ch)
                i += 1
                continue
            if paren_depth == 0:
                # Preserve fd redirections like 2>&1 or >&2
                if ch == "&" and i > 0 and cmd[i - 1] in (">", "<"):
                    buf.append(ch)
                    i += 1
                    continue
                if ch in (";", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((seg, ch))
                    buf = []
                    i += 1
                    continue
                if ch in ("|", "&"):
                    seg = "".join(buf).strip()
                    if i + 1 < n and cmd[i + 1] == ch:
                        op = ch + ch
                        i += 2
                    else:
                        op = ch
                        i += 1
                    if seg:
                        segments.append((seg, op))
                    buf = []
                    continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append((tail, ""))
    return segments


def _split_shell_commands(cmd: str) -> list[str]:
    """Split a shell command string on top-level operators (||, &&, ;, |, &, newline) respecting quotes and grouping."""
    return [seg for seg, _ in _split_shell_commands_with_ops(cmd)]


def _extract_shell_substitutions(cmd: str) -> list[str]:
    """Extract inner commands from $(...), <(...), and `...` outside single quotes."""
    subs: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single:
            if ch == "`":
                j = i + 1
                esc_bt = False
                while j < n:
                    if esc_bt:
                        esc_bt = False
                    elif cmd[j] == "\\":
                        esc_bt = True
                    elif cmd[j] == "`":
                        break
                    j += 1
                inner = cmd[i + 1 : j].strip()
                if inner:
                    subs.append(inner)
                i = j + 1
                continue
            if (ch == "$" or (ch in ("<", ">") and not in_double)) and i + 1 < n and cmd[i + 1] == "(":
                depth = 1
                j = i + 2
                s_q = False
                d_q = False
                esc_p = False
                while j < n and depth > 0:
                    c2 = cmd[j]
                    if esc_p:
                        esc_p = False
                    elif c2 == "\\" and not s_q:
                        esc_p = True
                    elif c2 == "'" and not d_q:
                        s_q = not s_q
                    elif c2 == '"' and not s_q:
                        d_q = not d_q
                    elif not s_q and not d_q:
                        if c2 == "(":
                            depth += 1
                        elif c2 == ")":
                            depth -= 1
                    j += 1
                inner = cmd[i + 2 : j - 1 if depth == 0 else j].strip()
                if inner:
                    subs.append(inner)
                i = j
                continue
        i += 1
    return subs


def _check_tokens_dangerous(tokens: list[str], depth: int) -> bool:
    """Inspect a single unwrapped command token list for destructive actions."""
    if not tokens:
        return False
    head = os.path.basename(tokens[0]).lower()
    args = tokens[1:]

    if head in _SHELL_INTERPRETERS:
        i = 0
        while i < len(args):
            a = args[i]
            if a == "<<<" and i + 1 < len(args):
                if _check_shell_ast(args[i + 1], depth + 1):
                    return True
                i += 2
                continue
            if a.startswith("<<<") and len(a) > 3:
                if _check_shell_ast(a[3:], depth + 1):
                    return True
                i += 1
                continue
            if a == "--":
                break
            if a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]):
                if i + 1 < len(args) and _check_shell_ast(args[i + 1], depth + 1):
                    return True
                break
            i += 1
        return False

    if head == "su":
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-c", "--command") and i + 1 < len(args):
                if _check_shell_ast(args[i + 1], depth + 1):
                    return True
                break
            if a.startswith("--command="):
                if _check_shell_ast(a[len("--command="):], depth + 1):
                    return True
                break
            i += 1
        return False

    if head == "eval":
        eval_str = " ".join(args).strip()
        if eval_str and _check_shell_ast(eval_str, depth + 1):
            return True
        return False

    if head == "git":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            opt = args[idx]
            idx += 1
            if opt in _GIT_GLOBAL_VALUE_OPTS and idx < len(args):
                idx += 1
        if idx >= len(args):
            return False
        subcmd = args[idx].lower()
        subargs = args[idx + 1 :]
        if subcmd == "reset":
            if any(a == "--hard" for a in subargs):
                return True
        elif subcmd == "push":
            for a in subargs:
                if a in ("--force", "--delete", "--mirror"):
                    return True
                if a.startswith("-") and not a.startswith("--") and ("f" in a[1:] or "d" in a[1:]):
                    return True
                if a.startswith("+") and len(a) > 1:
                    return True
                if a.startswith(":") and len(a) > 1:
                    return True
        elif subcmd == "clean":
            has_f = False
            has_d = False
            has_x = False
            for a in subargs:
                if a == "--":
                    break
                if a == "--force":
                    has_f = True
                elif a.startswith("-") and not a.startswith("--"):
                    flags = a[1:]
                    if "f" in flags:
                        has_f = True
                    if "d" in flags:
                        has_d = True
                    if "x" in flags or "X" in flags:
                        has_x = True
            if has_f and has_d and has_x:
                return True
        elif subcmd == "branch":
            has_d = False
            has_f = False
            for a in subargs:
                if a == "--":
                    break
                if a == "--delete":
                    has_d = True
                elif a == "--force":
                    has_f = True
                elif a.startswith("-") and not a.startswith("--"):
                    flags = a[1:]
                    if "D" in flags:
                        return True
                    if "d" in flags:
                        has_d = True
                    if "f" in flags:
                        has_f = True
            if has_d and has_f:
                return True
        elif subcmd == "checkout":
            positional = [a for a in subargs if a != "--" and not a.startswith("-")]
            if any(p in (".", "./") for p in positional):
                return True
        elif subcmd == "restore":
            positional = [a for a in subargs if a != "--" and not a.startswith("-")]
            if any(p in (".", "./") for p in positional):
                return True
        return False

    if head == "rm":
        has_r = False
        has_f = False
        targets: list[str] = []
        parsing_opts = True
        for tok in args:
            if parsing_opts and tok == "--":
                parsing_opts = False
                continue
            if parsing_opts and tok.startswith("--"):
                if tok == "--recursive":
                    has_r = True
                elif tok == "--force":
                    has_f = True
            elif parsing_opts and tok.startswith("-") and len(tok) > 1:
                flags = tok[1:]
                if "r" in flags or "R" in flags:
                    has_r = True
                if "f" in flags:
                    has_f = True
            else:
                targets.append(tok)
        if has_r and has_f and any(_is_dangerous_rm_target(t) for t in targets):
            return True
        return False

    if head == "find":
        if "-delete" in args:
            roots: list[str] = []
            for tok in args:
                if tok.startswith("-") or tok in ("(", ")", "!", ","):
                    break
                roots.append(tok)
            if not roots or any(_is_dangerous_rm_target(r) for r in roots):
                return True
        return False

    # Unknown wrapper fallback (e.g., stdbuf, caffeinate, ionice, flock, chroot, watch, script):
    # inspect from the first later token that is a recognized dangerous command head, without triggering on text tools.
    if head not in _TEXT_DATA_CMDS:
        if head in ("watch", "script"):
            for i, a in enumerate(args):
                if a == "-c" and i + 1 < len(args):
                    if _check_shell_ast(args[i + 1], depth + 1):
                        return True
                elif not a.startswith("-") and (" " in a or os.path.basename(a).lower() in _DANGEROUS_HEADS):
                    if _check_shell_ast(a, depth + 1):
                        return True
        for idx, tok in enumerate(args):
            if os.path.basename(tok).lower() in _DANGEROUS_HEADS:
                sub_tokens, sub_extras = _unwrap_cmd_prefix_with_extras(args[idx:])
                for ex in sub_extras:
                    if _check_shell_ast(ex, depth + 1):
                        return True
                if _check_tokens_dangerous(sub_tokens, depth):
                    return True
                break
    return False


def _check_shell_ast(cmd: str, depth: int = 0) -> bool:
    """Recursively detect destructive shell commands across subshells, substitutions, pipelines, bash -c, and eval."""
    if not cmd.strip():
        return False
    if depth > _MAX_SHELL_PARSE_DEPTH:
        return True
    for sub in _extract_shell_substitutions(cmd):
        if _check_shell_ast(sub, depth + 1):
            return True

    seg_ops = _split_shell_commands_with_ops(cmd)
    parsed_stages: list[tuple[list[str], str]] = []

    for raw_seg, op in seg_ops:
        seg = raw_seg.strip()
        if not seg:
            continue
        # Unwrap subshell `( ... )` or brace group `{ ...; }` recursively
        if (seg.startswith("(") and seg.endswith(")")) or (seg.startswith("{") and seg.endswith("}")):
            inner = seg[1:-1].strip().rstrip(";").strip()
            if inner and _check_shell_ast(inner, depth + 1):
                return True
            parsed_stages.append(([], op))
            continue
        if seg.startswith(("{", "(")):
            seg = seg[1:].lstrip()
        if seg.endswith(("}", ")")):
            seg = seg[:-1].rstrip()
        if not seg:
            continue

        raw_tokens = _tokenize_segment(seg)
        tokens, extras = _unwrap_cmd_prefix_with_extras(raw_tokens)
        for ex in extras:
            if _check_shell_ast(ex, depth + 1):
                return True
        if not tokens:
            parsed_stages.append(([], op))
            continue

        head = os.path.basename(tokens[0]).lower()
        if head not in _TEXT_DATA_CMDS and DANGEROUS_SHELL_RE.search(seg):
            return True
        if _check_tokens_dangerous(tokens, depth):
            return True
        parsed_stages.append((tokens, op))

    # Inspect adjacent pipeline stages (`left | right`) for remote curl/wget or echo/printf piped to a shell
    for idx in range(len(parsed_stages) - 1):
        left_tokens, op = parsed_stages[idx]
        right_tokens, _ = parsed_stages[idx + 1]
        if op != "|" or not left_tokens or not right_tokens:
            continue
        left_head = os.path.basename(left_tokens[0]).lower()
        right_head = os.path.basename(right_tokens[0]).lower()
        if right_head in _SHELL_INTERPRETERS:
            if left_head in ("curl", "wget"):
                return True
            if left_head in ("echo", "printf"):
                payload_args = [a for a in left_tokens[1:] if not a.startswith("-")]
                payload_str = " ".join(payload_args).strip()
                if payload_str and _check_shell_ast(payload_str, depth + 1):
                    return True
    return False


def _is_dangerous_shell_command(cmd: str) -> bool:
    """Detect destructive shell commands using quote-aware, recursive shell parsing."""
    return _check_shell_ast(cmd, depth=0)
SENSITIVE_FILE_BASENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
    ".npmrc",
    ".pypirc",
}
SENSITIVE_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
SECRET_CONTENT_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("API secret key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
]
SHELL_TOOL_NAMES = {
    "bash",
    "shell",
    "powershell",
    "pwsh",
    "cmd",
    "run_shell_command",
    "terminal",
    "execute_bash",
    "executebash",
    "execute_pwsh",
    "executepwsh",
    "execute_command",
    "run_command",
}
WRITE_TOOL_NAMES = {
    "edit",
    "create",
    "write",
    "write_file",
    "writefile",
    "replace",
    "str_replace_editor",
    "apply_patch",
    "file_write",
    "fs_write",
    "create_file",
    "edit_file",
    "multi_edit",
    "multiedit",
    "notebookedit",
}

LEFTHOOK_HEADER = "# Generated by batten compile — do not edit directly"
NATIVE_HOOK_EVENTS = {
    "claude": {
        "pre_shell": ("PreToolUse", "Bash"),
        "pre_write": ("PreToolUse", "Edit|Write"),
        "post_edit": ("PostToolUse", "Edit|Write"),
        "pre_stop": ("Stop", None),
    },
    "gemini": {
        "pre_shell": ("BeforeTool", "run_shell_command"),
        "pre_write": ("BeforeTool", "write_file|replace"),
        "post_edit": ("AfterTool", "write_file|replace"),
        "pre_stop": ("AfterAgent", None),
    },
}


def _strip_unquoted_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx].rstrip()
    return line.rstrip()


def parse_simple_hooks_yaml(text: str) -> list[dict[str, Any]]:
    """Strict zero-dep parser for hooks.yaml IR (preserves '#' inside quotes, validates phases & targets)."""
    hooks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = _strip_unquoted_comment(raw)
        if not line.strip():
            continue
        s = line.lstrip()
        if s.startswith("- "):
            if current is not None:
                hooks.append(current)
            current = {}
            s = s[2:].strip()
        if current is not None and ":" in s:
            k, v = s.split(":", 1)
            k = k.strip()
            v = v.strip()
            if v.startswith("[") and v.endswith("]"):
                items = [i.strip().strip("\"'") for i in v[1:-1].split(",") if i.strip()]
                current[k] = items
            elif v.lower() in {"true", "false"}:
                current[k] = v.lower() == "true"
            else:
                current[k] = v.strip("\"'")
    if current is not None:
        hooks.append(current)

    for idx, h in enumerate(hooks):
        phase = h.get("phase", "")
        if phase not in VALID_PHASES:
            raise ValueError(f"hooks.yaml[{idx}]: unknown phase '{phase}' (allowed: {sorted(VALID_PHASES)})")
        targets = h.get("targets", [])
        if not isinstance(targets, list) or not targets:
            raise ValueError(f"hooks.yaml[{idx}]: targets must be a non-empty list")
        unknown_t = set(targets) - VALID_TARGETS
        if unknown_t:
            raise ValueError(f"hooks.yaml[{idx}]: unknown target(s) {sorted(unknown_t)} (allowed: {sorted(VALID_TARGETS)})")
        if phase == "pre_stop" and "windsurf" in targets:
            raise ValueError(f"hooks.yaml[{idx}]: target 'windsurf' does not support phase 'pre_stop'")
        if not h.get("command"):
            raise ValueError(f"hooks.yaml[{idx}]: missing 'command'")
    return hooks


def _is_batten_owned_json(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("_generated_by") == "batten"


def _is_batten_owned_lefthook(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        first_line = path.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, IndexError):
        return False
    return first_line.strip() == LEFTHOOK_HEADER


def _resolve_runner_prefix(root: Path, runner: str | None = None) -> str:
    if runner:
        return runner
    if (root / "bin" / "batten").is_file():
        return "python3 ./bin/batten"
    return "batten"


def _resolve_inner_command(cmd: str, prefix: str) -> str:
    stripped = cmd.strip()
    if stripped == "batten":
        return prefix
    if stripped.startswith("batten "):
        return prefix + stripped[len("batten") :]
    if prefix == "batten":
        for local_prefix in ("python3 ./bin/batten ", "./bin/batten "):
            if stripped.startswith(local_prefix):
                return "batten " + stripped[len(local_prefix) :]
        if stripped in ("python3 ./bin/batten", "./bin/batten"):
            return "batten"
    return stripped


def _to_powershell_command(cmd: str) -> str:
    """Convert POSIX python3 ./bin/batten prefix to PowerShell-compatible invocation."""
    if cmd.startswith("python3 ./bin/batten "):
        return "python ./bin/batten " + cmd[len("python3 ./bin/batten ") :]
    return cmd


def _native_hook_group(matcher: str | None, command: str) -> dict[str, Any]:
    group: dict[str, Any] = {}
    if matcher is not None:
        group["matcher"] = matcher
    group["hooks"] = [{"type": "command", "command": command}]
    return group


def _legacy_native_hook_groups(
    adapter: str, existing: dict[str, Any], marker: bool | list[Any]
) -> dict[str, list[dict[str, Any]]]:
    """Recover ownership only for the native event/matcher and handler shape Batten emitted."""
    recorded_commands = {item for item in marker if isinstance(item, str)} if isinstance(marker, list) else None
    owned: dict[str, list[dict[str, Any]]] = {}
    for phase, (event, matcher) in NATIVE_HOOK_EVENTS[adapter].items():
        groups = existing.get(event)
        if not isinstance(groups, list):
            continue
        runner = r"(?:batten|python3 \./bin/batten|\./bin/batten)" if recorded_commands is None else r".+"
        command_pattern = re.compile(rf"{runner} hook --adapter {adapter} {phase} -- .+")
        group_fields = set(_native_hook_group(matcher, ""))
        seen_commands: set[str] = set()
        for group in groups:
            if not isinstance(group, dict) or set(group) != group_fields or group.get("matcher") != matcher:
                continue
            for handler in group["hooks"] if isinstance(group["hooks"], list) else []:
                if not isinstance(handler, dict) or set(handler) != {"type", "command"} or handler["type"] != "command":
                    continue
                command = handler["command"]
                if not isinstance(command, str) or command in seen_commands or not command_pattern.fullmatch(command):
                    continue
                if recorded_commands is not None and command not in recorded_commands:
                    continue
                owned.setdefault(event, []).append(_native_hook_group(matcher, command))
                seen_commands.add(command)
    return owned


def _strip_owned_settings_hooks(existing: dict[str, Any], owned: dict[str, Any]) -> dict[str, Any]:
    """Remove one occurrence of each recorded handler, preserving manual groups and siblings."""
    remaining = dict(existing)
    for event, owned_groups in owned.items():
        existing_groups = remaining.get(event)
        if not isinstance(existing_groups, list) or not isinstance(owned_groups, list):
            continue
        groups = list(existing_groups)
        for owned_group in owned_groups:
            if not isinstance(owned_group, dict):
                continue
            owned_handlers = owned_group.get("hooks")
            if not isinstance(owned_handlers, list) or len(owned_handlers) != 1:
                continue
            if owned_group in groups:
                groups.remove(owned_group)
                continue
            owned_options = {key: value for key, value in owned_group.items() if key != "hooks"}
            for index, group in enumerate(groups):
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    continue
                if {key: value for key, value in group.items() if key != "hooks"} != owned_options:
                    continue
                handlers = list(group["hooks"])
                if owned_handlers[0] not in handlers:
                    continue
                handlers.remove(owned_handlers[0])
                if handlers:
                    groups[index] = {**group, "hooks": handlers}
                else:
                    groups.pop(index)
                break
        if groups:
            remaining[event] = groups
        else:
            remaining.pop(event, None)
    return remaining


def compile_hooks(root: Path, out_dir: Path, runner: str | None = None) -> list[str]:
    hooks_file = root / "hooks.yaml"
    hooks = parse_simple_hooks_yaml(hooks_file.read_text(encoding="utf-8")) if hooks_file.exists() else []
    written: list[str] = []
    prefix = _resolve_runner_prefix(root, runner=runner)

    claude_hooks: dict[str, list[dict[str, Any]]] = {}
    codex_hooks: dict[str, list[dict[str, Any]]] = {}
    gemini_hooks: dict[str, list[dict[str, Any]]] = {}
    cursor_hooks: dict[str, list[dict[str, Any]]] = {}
    copilot_hooks: dict[str, list[dict[str, Any]]] = {}
    windsurf_hooks: dict[str, list[dict[str, Any]]] = {}
    kiro_hooks: list[dict[str, Any]] = []
    lefthook_pre_commit: dict[str, dict[str, Any]] = {}
    lefthook_pre_push: dict[str, dict[str, Any]] = {}

    for h in hooks:
        hid = h.get("id", "unnamed")
        phase = h["phase"]
        cmd = _resolve_inner_command(h["command"], prefix)
        targets = h["targets"]
        glob_pat = h.get("glob")
        fail_closed = bool(h.get("fail_closed", False))

        for adapter, native_hooks in (("claude", claude_hooks), ("gemini", gemini_hooks)):
            if adapter in targets and phase in NATIVE_HOOK_EVENTS[adapter]:
                event, matcher = NATIVE_HOOK_EVENTS[adapter][phase]
                dispatch = f"{prefix} hook --adapter {adapter} {phase} -- {cmd}"
                native_hooks.setdefault(event, []).append(_native_hook_group(matcher, dispatch))

        if "codex" in targets:
            disp = f"{prefix} hook --adapter codex {phase} -- {cmd}"
            if phase == "pre_shell":
                codex_hooks.setdefault("PreToolUse", []).append({"matcher": "Bash", "hooks": [{"type": "command", "command": disp}]})
            elif phase == "pre_write":
                codex_hooks.setdefault("PreToolUse", []).append({"matcher": "apply_patch", "hooks": [{"type": "command", "command": disp}]})
            elif phase == "post_edit":
                codex_hooks.setdefault("PostToolUse", []).append({"matcher": "apply_patch", "hooks": [{"type": "command", "command": disp}]})
            elif phase == "pre_stop":
                codex_hooks.setdefault("Stop", []).append({"hooks": [{"type": "command", "command": disp}]})

        if "cursor" in targets:
            disp = f"{prefix} hook --adapter cursor {phase} -- {cmd}"
            if phase == "pre_shell":
                entry: dict[str, Any] = {"command": disp}
                if fail_closed:
                    entry["failClosed"] = True
                cursor_hooks.setdefault("beforeShellExecution", []).append(entry)
            elif phase == "pre_write":
                entry = {"command": disp}
                if fail_closed:
                    entry["failClosed"] = True
                cursor_hooks.setdefault("beforeFileEdit", []).append(entry)
            elif phase == "post_edit":
                cursor_hooks.setdefault("afterFileEdit", []).append({"command": disp})
            elif phase == "pre_stop":
                cursor_hooks.setdefault("stop", []).append({"command": disp})

        if "copilot" in targets:
            disp = f"{prefix} hook --adapter copilot {phase} -- {cmd}"
            ps_disp = _to_powershell_command(disp)
            cop_entry: dict[str, Any] = {"type": "command", "bash": disp, "powershell": ps_disp}
            if phase in {"pre_shell", "pre_write"}:
                copilot_hooks.setdefault("preToolUse", []).append(cop_entry)
            elif phase == "post_edit":
                copilot_hooks.setdefault("postToolUse", []).append(cop_entry)
            elif phase == "pre_stop":
                copilot_hooks.setdefault("agentStop", []).append(cop_entry)

        if "windsurf" in targets:
            disp = f"{prefix} hook --adapter windsurf {phase} -- {cmd}"
            ps_disp = _to_powershell_command(disp)
            ws_entry: dict[str, Any] = {"command": disp, "powershell": ps_disp, "show_output": True}
            if phase == "pre_shell":
                windsurf_hooks.setdefault("pre_run_command", []).append(ws_entry)
            elif phase == "pre_write":
                windsurf_hooks.setdefault("pre_write_code", []).append(ws_entry)
            elif phase == "post_edit":
                windsurf_hooks.setdefault("post_write_code", []).append(ws_entry)

        if "kiro" in targets:
            disp = f"{prefix} hook --adapter kiro {phase} -- {cmd}"
            if phase == "pre_shell":
                kiro_hooks.append(
                    {
                        "name": hid,
                        "trigger": "PreToolUse",
                        "matcher": "execute_bash|executeBash|execute_pwsh|executePwsh|bash|shell|powershell",
                        "action": {"type": "command", "command": disp},
                    }
                )
            elif phase == "pre_write":
                kiro_hooks.append(
                    {
                        "name": hid,
                        "trigger": "PreToolUse",
                        "matcher": "fs_write|writeFile|edit|write",
                        "action": {"type": "command", "command": disp},
                    }
                )
            elif phase == "post_edit":
                kiro_hooks.append(
                    {
                        "name": hid,
                        "trigger": "PostToolUse",
                        "matcher": "fs_write|writeFile|edit|write",
                        "action": {"type": "command", "command": disp},
                    }
                )
            elif phase == "pre_stop":
                kiro_hooks.append(
                    {
                        "name": hid,
                        "trigger": "Stop",
                        "action": {"type": "command", "command": disp},
                    }
                )

        if "git" in targets:
            if phase in {"post_edit", "git_pre_commit"}:
                entry = {"run": f"{cmd} {{staged_files}}"}
                if glob_pat:
                    entry["glob"] = glob_pat
                lefthook_pre_commit[hid] = entry
            elif phase == "pre_stop":
                lefthook_pre_push[hid] = {"run": cmd}

    settings_targets = [
        ("claude", out_dir / ".claude" / "settings.json", claude_hooks),
        ("gemini", out_dir / ".gemini" / "settings.json", gemini_hooks),
    ]
    json_targets: list[tuple[Path, dict[str, Any] | None]] = [
        (out_dir / ".codex" / "hooks.json", {"hooks": codex_hooks} if codex_hooks else None),
        (out_dir / ".cursor" / "hooks.json", {"version": 1, "hooks": cursor_hooks} if cursor_hooks else None),
        (out_dir / ".github" / "hooks" / "batten.json", {"version": 1, "hooks": copilot_hooks} if copilot_hooks else None),
        (out_dir / ".windsurf" / "hooks.json", {"hooks": windsurf_hooks} if windsurf_hooks else None),
        (out_dir / ".kiro" / "hooks" / "batten.json", {"version": "v1", "hooks": kiro_hooks} if kiro_hooks else None),
    ]
    legacy_sidecars = [
        out_dir / ".claude" / "settings.hooks.json",
        out_dir / ".gemini" / "settings.hooks.json",
    ]
    lh_path = out_dir / "lefthook.yml"
    has_lefthook = bool(lefthook_pre_commit or lefthook_pre_push)

    # Validate ownership across ALL targets BEFORE writing any file so hand-authored configs are never clobbered
    parsed_settings: dict[Path, dict[str, Any]] = {}
    for _, path, hooks_payload in settings_targets:
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_file():
                if hooks_payload:
                    raise ValueError(f"Refusing to overwrite non-regular settings file '{path.relative_to(out_dir).as_posix()}'.")
                continue
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                if hooks_payload:
                    raise ValueError(f"Refusing to modify unreadable JSON settings '{path.relative_to(out_dir).as_posix()}': {exc}")
                continue
            if not isinstance(existing, dict):
                if hooks_payload:
                    raise ValueError(f"Refusing to modify non-object JSON settings '{path.relative_to(out_dir).as_posix()}'.")
                continue
            if "hooks" in existing and not isinstance(existing["hooks"], dict):
                if hooks_payload:
                    raise ValueError(f"Refusing to modify non-object 'hooks' field in '{path.relative_to(out_dir).as_posix()}'.")
                continue
            marker = existing.get("_batten_managed_hooks")
            if "hooks" in existing and not (marker is True or isinstance(marker, (list, dict))):
                if hooks_payload:
                    raise ValueError(
                        f"Refusing to overwrite hand-authored hooks in '{path.relative_to(out_dir).as_posix()}' (missing '_batten_managed_hooks')."
                    )
                continue
            existing_hooks = existing.get("hooks", {})
            for event in hooks_payload:
                if event in existing_hooks and not isinstance(existing_hooks[event], list):
                    raise ValueError(
                        f"Refusing to modify non-list hook event '{event}' in '{path.relative_to(out_dir).as_posix()}'."
                    )
            parsed_settings[path] = existing

    for path, payload in json_targets:
        if payload is not None and (path.exists() or path.is_symlink()) and not _is_batten_owned_json(path):
            raise ValueError(
                f"Refusing to overwrite hand-authored hook file '{path.relative_to(out_dir).as_posix()}' (missing '_generated_by': 'batten')."
            )
    if has_lefthook and (lh_path.exists() or lh_path.is_symlink()) and not _is_batten_owned_lefthook(lh_path):
        raise ValueError("Refusing to overwrite hand-authored 'lefthook.yml' (missing Batten generated header).")

    # Merge or clean Batten-managed hook entries per-entry in default Claude & Gemini project settings files
    for adapter, path, hooks_payload in settings_targets:
        existing = parsed_settings.get(path, {})
        existing_hooks = existing.get("hooks", {})
        marker = existing.get("_batten_managed_hooks")
        owned = marker if isinstance(marker, dict) else {}
        if marker is True or isinstance(marker, list):
            owned = _legacy_native_hook_groups(adapter, existing_hooks, marker)
        preserved_hooks = _strip_owned_settings_hooks(existing_hooks, owned)

        if hooks_payload:
            for event_name, groups in hooks_payload.items():
                preserved_hooks[event_name] = preserved_hooks.get(event_name, []) + groups
            written.append(path.relative_to(out_dir).as_posix())
        elif marker is None:
            continue

        remaining = {k: v for k, v in existing.items() if k not in ("hooks", "_batten_managed_hooks")}
        if preserved_hooks:
            remaining.update(_batten_managed_hooks=hooks_payload, hooks=preserved_hooks)
        if remaining:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(remaining, indent=2) + "\n", encoding="utf-8")
        else:
            path.unlink()

    # Clean up any legacy Batten-owned settings.hooks.json sidecars
    for legacy in legacy_sidecars:
        if _is_batten_owned_json(legacy):
            legacy.unlink()

    for path, payload in json_targets:
        if payload is not None:
            tagged = {"_generated_by": "batten", **payload}
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(tagged, indent=2) + "\n", encoding="utf-8")
            written.append(path.relative_to(out_dir).as_posix())
        elif _is_batten_owned_json(path):
            path.unlink()

    if has_lefthook:
        lines = [LEFTHOOK_HEADER]
        if lefthook_pre_commit:
            lines.append("pre-commit:")
            lines.append("  commands:")
            for hid, cfg in lefthook_pre_commit.items():
                lines.append(f"    {hid}:")
                if "glob" in cfg:
                    lines.append(f"      glob: {json.dumps(cfg['glob'])}")
                lines.append(f"      run: {json.dumps(cfg['run'])}")
        if lefthook_pre_push:
            lines.append("pre-push:")
            lines.append("  commands:")
            for hid, cfg in lefthook_pre_push.items():
                lines.append(f"    {hid}:")
                lines.append(f"      run: {json.dumps(cfg['run'])}")
        lh_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append("lefthook.yml")
    elif _is_batten_owned_lefthook(lh_path):
        lh_path.unlink()

    return written


def _extract_payload_input(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize tool input across Claude/Codex/Gemini (`tool_input`), Copilot (`toolArgs`), Windsurf (`tool_info`), and flat payloads."""
    for key in ("tool_input", "toolArgs", "tool_info", "input"):
        sub = payload.get(key)
        if isinstance(sub, dict):
            return sub
        if isinstance(sub, str):
            try:
                parsed = json.loads(sub)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
    return payload


def _strip_dot_slash(raw: str) -> str:
    while raw.startswith("./"):
        raw = raw[2:]
    return raw


def _extract_target_path(tool_input: dict[str, Any], payload: dict[str, Any], cwd: Path) -> str | None:
    for container in (tool_input, payload):
        for key in ("file_path", "path", "target_file", "filename", "file"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                raw = val.strip().replace("\\", "/")
                try:
                    p = Path(val.strip())
                    if p.is_absolute():
                        return p.resolve().relative_to(cwd.resolve()).as_posix()
                except ValueError:
                    pass
                return _strip_dot_slash(raw)
    return None


def _extract_write_content(tool_input: dict[str, Any], payload: dict[str, Any]) -> str:
    parts: list[str] = []
    content_keys = ("content", "new_string", "new_str", "new_text", "text", "patch", "diff", "replacement")
    for container in (tool_input, payload):
        for key in content_keys:
            val = container.get(key)
            if isinstance(val, str) and val:
                parts.append(val)
        edits = container.get("edits")
        if isinstance(edits, list):
            for item in edits:
                if isinstance(item, dict):
                    for key in content_keys:
                        val = item.get(key)
                        if isinstance(val, str) and val:
                            parts.append(val)
    return "\n".join(parts)


def _check_secret_guard(target_path: str | None, content: str) -> str | None:
    if target_path:
        norm = target_path.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        base_low = base.lower()
        if (
            base_low in SENSITIVE_FILE_BASENAMES
            or base_low.startswith(".env.")
            or base_low.endswith(SENSITIVE_FILE_SUFFIXES)
        ):
            return f"Blocked write to sensitive file: {target_path}"
    for label, pat in SECRET_CONTENT_PATTERNS:
        if pat.search(content):
            return f"Blocked secret material ({label}) in file write"
    return None


def _is_case_insensitive_fs(cwd: Path) -> bool:
    if os.path.normcase("A") == "a":
        return True
    try:
        resolved = cwd.resolve()
        for candidate in (resolved, *resolved.parents):
            name = candidate.name
            if name and any(ch.isalpha() for ch in name):
                swapped = candidate.with_name(name.swapcase())
                if swapped != candidate and swapped.exists() and candidate.samefile(swapped):
                    return True
                return False
    except OSError:
        return False
    return False


def _check_frozen_files(target_path: str, patterns: list[str], cwd: Path | None = None) -> str | None:
    norm = _strip_dot_slash(target_path.replace("\\", "/"))
    case_insensitive = _is_case_insensitive_fs(cwd) if cwd is not None else (os.path.normcase("A") == "a")
    target_disk = (cwd / norm) if cwd is not None else None
    target_exists = False
    if target_disk is not None:
        try:
            target_exists = target_disk.exists()
        except OSError:
            target_exists = False
    for pat in patterns:
        norm_pat = _strip_dot_slash(pat.replace("\\", "/"))
        if fnmatch.fnmatchcase(norm, norm_pat) or norm == norm_pat:
            return f"Blocked edit to frozen file '{norm}' (matched '{norm_pat}')"
        if case_insensitive and (fnmatch.fnmatchcase(norm.lower(), norm_pat.lower()) or norm.lower() == norm_pat.lower()):
            return f"Blocked edit to frozen file '{norm}' (matched '{norm_pat}')"
        if target_exists and cwd is not None and target_disk is not None:
            try:
                if any(ch in norm_pat for ch in "*?["):
                    for matched_path in cwd.glob(norm_pat):
                        if matched_path.exists() and target_disk.samefile(matched_path):
                            return f"Blocked edit to frozen file '{norm}' (matched '{norm_pat}')"
                else:
                    literal_path = cwd / norm_pat
                    if literal_path.exists() and target_disk.samefile(literal_path):
                        return f"Blocked edit to frozen file '{norm}' (matched '{norm_pat}')"
            except OSError:
                pass
    return None


# @batten hooks.fail-closed-dispatch
def dispatch_hook(adapter: str, phase: str, command: list[str], stdin_text: str, cwd: Path) -> tuple[int, str, str]:
    """Zero-dependency, fail-closed Python hook dispatcher (no Bash/jq required)."""
    payload: dict[str, Any] = {}
    if stdin_text.strip():
        try:
            parsed = json.loads(stdin_text)
            if not isinstance(parsed, dict):
                return _deny(adapter, "Hook payload must be a JSON object.", phase=phase)
            payload = parsed
        except json.JSONDecodeError as exc:
            return _deny(adapter, f"Malformed hook JSON payload (fail-closed): {exc}", phase=phase)
    elif phase in {"pre_shell", "pre_write"}:
        return _deny(adapter, f"Empty {phase} hook payload (fail-closed).", phase=phase)

    raw_tool_name = payload.get("toolName") if isinstance(payload.get("toolName"), str) else payload.get("tool_name")
    tool_name = raw_tool_name.strip().lower() if isinstance(raw_tool_name, str) and raw_tool_name.strip() else ""
    if tool_name:
        if phase == "pre_shell" and tool_name not in SHELL_TOOL_NAMES:
            return _allow(adapter, phase=phase)
        if phase in {"pre_write", "post_edit"} and tool_name not in WRITE_TOOL_NAMES:
            return _allow(adapter, phase=phase)

    tool_input = _extract_payload_input(payload)

    # Built-in fail-closed shell guard when phase == pre_shell
    if phase == "pre_shell":
        shell_cmd = (
            tool_input.get("command")
            if "command" in tool_input
            else tool_input.get("cmd")
            if "cmd" in tool_input
            else tool_input.get("command_line")
        )
        if not isinstance(shell_cmd, str) or not shell_cmd.strip():
            return _deny(adapter, "Missing shell command in pre_shell payload (fail-closed).", phase=phase)
        if _is_dangerous_shell_command(shell_cmd):
            return _deny(adapter, f"Blocked dangerous shell command: {shell_cmd}", phase=phase)

    # Built-in pre_write / post_edit guards
    builtin = command[0] if command else ""
    if builtin == "builtin:secret-guard":
        target_path = _extract_target_path(tool_input, payload, cwd)
        content = _extract_write_content(tool_input, payload)
        if phase == "pre_write" and not target_path and not content:
            return _deny(adapter, "Missing file path or content in pre_write payload (fail-closed).", phase=phase)
        reason = _check_secret_guard(target_path, content)
        if reason:
            return _deny(adapter, reason, phase=phase)
        return _allow(adapter, phase=phase)

    if builtin == "builtin:frozen-files":
        patterns = command[1:]
        if not patterns:
            return _deny(adapter, "builtin:frozen-files requires at least one path or glob pattern.", phase=phase)
        target_path = _extract_target_path(tool_input, payload, cwd)
        if not target_path:
            return _deny(adapter, "Missing file path in pre_write payload for frozen-files check (fail-closed).", phase=phase)
        reason = _check_frozen_files(target_path, patterns, cwd=cwd)
        if reason:
            return _deny(adapter, reason, phase=phase)
        return _allow(adapter, phase=phase)

    if builtin == "builtin:context-inject":
        target_path = _extract_target_path(tool_input, payload, cwd)
        if phase == "pre_write" and not target_path:
            return _deny(adapter, "Missing file path in pre_write payload for context-inject (fail-closed).", phase=phase)
        if target_path:
            paths, matched = resolve_context_invariants(cwd, paths=[target_path])
            if matched:
                md = format_context_markdown(paths, matched)
                return _allow(adapter, extra_context=md, phase=phase)
        return _allow(adapter, phase=phase)

    # Run user-configured verifier command (skip if command is just built-in shell guard)
    if command and command != ["builtin:shell-guard"]:
        try:
            proc = subprocess.run(
                command,
                cwd=str(cwd),
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=120,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return _deny(adapter, f"Hook verifier failed to execute (fail-closed): {exc}", phase=phase)
        if proc.returncode != 0:
            reason = (proc.stderr or proc.stdout or f"hook exited with {proc.returncode}").strip()
            return _deny(adapter, reason, phase=phase)

    return _allow(adapter, phase=phase)


def _allow(adapter: str, extra_context: str = "", phase: str = "") -> tuple[int, str, str]:
    if adapter == "gemini":
        out: dict[str, Any] = {"decision": "allow"}
        if extra_context:
            out["hookSpecificOutput"] = {"additionalContext": extra_context}
        return 0, json.dumps(out), ""
    if adapter == "cursor":
        out = {"permission": "allow"}
        if extra_context:
            out["additionalContext"] = extra_context
        return 0, json.dumps(out), ""
    if adapter == "copilot":
        if phase == "pre_stop":
            return 0, "{}", extra_context
        return 0, json.dumps({"permissionDecision": "allow"}), extra_context
    return 0, extra_context, ""


def _deny(adapter: str, reason: str, phase: str = "") -> tuple[int, str, str]:
    if adapter == "gemini":
        return 2, json.dumps({"decision": "deny", "reason": reason}), ""
    if adapter == "cursor":
        return 2, json.dumps({"permission": "deny", "userMessage": reason}), ""
    if adapter == "copilot":
        if phase == "pre_stop":
            return 2, json.dumps({"decision": "block", "reason": reason or "Stop hook check failed."}), ""
        return 2, json.dumps({"permissionDecision": "deny", "permissionDecisionReason": reason}), ""
    # Claude Code, Codex CLI, Windsurf, Kiro: exit 2 + stderr message blocks execution
    return 2, "", f"batten hook denied: {reason}"
