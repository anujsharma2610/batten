"""Part 5: Portable hooks.yaml IR parser, 8-target compiler (Claude, Codex, Gemini, Cursor, Copilot, Windsurf, Kiro, Lefthook), and fail-closed Python hook dispatcher."""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .config import load_batten_config
from .intent import _glob_matches, format_context_markdown, resolve_context_invariants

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
_WRAPPER_CMDS = {"sudo", "doas", "command", "builtin", "env", "nohup", "time", "nice", "exec", "xargs", "timeout"}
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


def _unwrap_cmd_prefix_full(tokens: list[str]) -> tuple[list[str], list[str], dict[str, str]]:
    """Unwrap known command prefixes, collecting embedded strings (`env -S`) and env-var assignments."""
    extras: list[str] = []
    env_vars: dict[str, str] = {}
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
        if "=" in tok and not tok.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=", tok):
            k, _, v = tok.partition("=")
            env_vars[k.rstrip("+")] = v
            i += 1
            continue
        break
    return tokens[i:], extras, env_vars


def _unwrap_cmd_prefix_with_extras(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Unwrap known command prefixes and also collect embedded command strings (e.g., `env -S '...'`)."""
    unwrapped, extras, _ = _unwrap_cmd_prefix_full(tokens)
    return unwrapped, extras


def _unwrap_cmd_prefix(tokens: list[str]) -> list[str]:
    unwrapped, _, _ = _unwrap_cmd_prefix_full(tokens)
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
                # Preserve fd redirections (2>&1, >&2) and noclobber (>|)
                if (ch == "&" and i > 0 and cmd[i - 1] in (">", "<")) or (ch == "|" and i > 0 and cmd[i - 1] == ">"):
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


_BENIGN_GIT_PAGER_EDITOR = {"cat", "true", "less", ":"}
_BENIGN_LESS_FLAGS_RE = re.compile(r"^-[RFXSMir]+$")
_GIT_ALWAYS_EXEC_KEYS = {
    "core.sshcommand",
    "core.fsmonitor",
    "core.hookspath",
    "core.gitproxy",
    "core.alternaterefscommand",
    "diff.external",
    "core.askpass",
    "gpg.program",
    "gpg.ssh.defaultkeycommand",
    "init.templatedir",
    "interactive.difffilter",
    "uploadpack.packobjectshook",
}
_GIT_PAGER_EDITOR_KEYS = {"core.editor", "core.pager", "sequence.editor"}
_GIT_ALWAYS_EXEC_ENVS = {
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "GIT_SEQUENCE_EDITOR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "XDG_CONFIG_HOME",
}
_GIT_PAGER_EDITOR_ENVS = {"GIT_EDITOR", "GIT_PAGER", "EDITOR", "PAGER"}
_GIT_CONFIG_READONLY_FLAGS = {
    "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l",
    "--unset", "--unset-all", "--remove-section", "--rename-section",
}
_GIT_CONFIG_READONLY_SUBCMDS = {"get", "list", "unset", "unset-all", "rename-section", "remove-section"}
_GIT_CONFIG_WRITE_SUBCMDS = {"set", "add", "replace-all"}
_GIT_CONFIG_VALUE_FLAGS = {"-f", "--file", "--blob", "--type", "--default"}
_PRESET_EXTRA_HEADS: dict[str, set[str]] = {
    "shared-checkout": {"git"},
    "ios-simulator": {"xcrun", "killall", "pkill", "kill"},
    "local-db": {"dropdb", "psql", "docker", "docker-compose", "redis-cli", "prisma", "npx", "yarn", "pnpm", "npm"},
}
_PKG_RUNNER_VALUE_FLAGS = {"--cwd", "-C", "--prefix", "--filter", "-F", "--dir", "--workspace", "-w"}


_GIT_EXEC_ENV_NAME_RE = re.compile(
    r"\b(?:GIT_SSH_COMMAND|GIT_SSH|GIT_EXTERNAL_DIFF|GIT_ASKPASS|GIT_SEQUENCE_EDITOR|"
    r"GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|GIT_CONFIG|GIT_CONFIG_PARAMETERS|GIT_CONFIG_COUNT|"
    r"GIT_CONFIG_KEY_[0-9]+|GIT_CONFIG_VALUE_[0-9]+|GIT_EXEC_PATH|GIT_TEMPLATE_DIR|GIT_DIR|XDG_CONFIG_HOME)\b"
)
_GIT_ENV_READONLY_CMDS = {"unset", "printenv", "echo", "grep", "egrep", "fgrep", "rg", "ag"}
_GIT_INTERNAL_READONLY_CMDS = {
    "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ag",
    "ls", "stat", "diff", "wc", "file", "readlink", "realpath", "test", "[",
    "echo", "printf", "git",
}
_GIT_INTERNAL_SUBSTR_RE = re.compile(
    r"(?:\.git/(?:config|hooks|info)|(?:/|~|\$HOME|\$\{HOME\}|['\"])\.gitconfig|(?:/|~|\$HOME|\$\{HOME\}|['\"])\.config/git|(?:\$XDG_CONFIG_HOME|\$\{XDG_CONFIG_HOME\})/git)(?:$|/|[^A-Za-z0-9_.-])",
    re.IGNORECASE,
)


def _is_git_internal_write_target(raw_path: str) -> bool:
    p = raw_path.strip().strip("\"'").replace("\\", "/")
    if not p:
        return False
    p = posixpath.normpath(p)
    while p.startswith("./"):
        p = p[2:]
    if not p or p == ".":
        return False
    low = p.lower()
    if low == ".git" or low.endswith("/.git"):
        return True
    if low in {".git/config", ".git/hooks", ".git/info"}:
        return True
    if low.startswith((".git/hooks/", ".git/info/")):
        return True
    if low.endswith(("/.git/config", "/.git/hooks", "/.git/info")):
        return True
    if "/.git/hooks/" in low or "/.git/info/" in low:
        return True
    if low in {".gitconfig", "~/.gitconfig", "$home/.gitconfig", "${home}/.gitconfig"} or low.endswith("/.gitconfig"):
        return True
    if low in {"~/.config/git", "$home/.config/git", "${home}/.config/git", "$xdg_config_home/git", "${xdg_config_home}/git"}:
        return True
    if (
        low.startswith((
            "~/.config/git/",
            "$home/.config/git/",
            "${home}/.config/git/",
            ".config/git/",
            "$xdg_config_home/git/",
            "${xdg_config_home}/git/",
        ))
        or "/.config/git/" in low
        or low.endswith("/.config/git")
    ):
        return True
    return False


def _token_mentions_git_internal_path(tok: str) -> bool:
    if _is_git_internal_write_target(tok):
        return True
    if "=" in tok:
        _, _, rhs = tok.partition("=")
        if _is_git_internal_write_target(rhs):
            return True
    norm_tok = tok.replace("\\", "/")
    norm_tok = re.sub(r"/+", "/", norm_tok)
    while "/./" in norm_tok:
        norm_tok = norm_tok.replace("/./", "/")
    return bool(_GIT_INTERNAL_SUBSTR_RE.search(norm_tok))


def _check_git_internal_redirects(seg: str) -> str | None:
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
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
        if not in_single and not in_double and ch == ">":
            j = i + 1
            if j < n and seg[j] in (">", "|"):
                j += 1
            if j < n and seg[j] == "&":
                i = j + 1
                continue
            while j < n and seg[j] in (" ", "\t"):
                j += 1
            w_buf: list[str] = []
            w_s = False
            w_d = False
            w_esc = False
            while j < n:
                c2 = seg[j]
                if w_esc:
                    w_buf.append(c2)
                    w_esc = False
                    j += 1
                    continue
                if c2 == "\\" and not w_s:
                    w_esc = True
                    j += 1
                    continue
                if c2 == "'" and not w_d:
                    w_s = not w_s
                    j += 1
                    continue
                if c2 == '"' and not w_s:
                    w_d = not w_d
                    j += 1
                    continue
                if not w_s and not w_d and c2 in " \t\r\n;<>&|()":
                    break
                w_buf.append(c2)
                j += 1
            target = "".join(w_buf)
            if target and _is_git_internal_write_target(target):
                return f"Blocked shell redirection targeting Git internal metadata ('{target}')"
            i = j
            continue
        i += 1
    return None


def _is_benign_pager_or_editor(val: str) -> bool:
    v = val.strip()
    if not v:
        return True
    if any(ch in v for ch in "\t\r\n;|&$`()<>'\"\\"):
        return False
    parts = v.split()
    head = os.path.basename(parts[0]).lower()
    if len(parts) == 1:
        return head in _BENIGN_GIT_PAGER_EDITOR
    if head == "less":
        return all(bool(_BENIGN_LESS_FLAGS_RE.fullmatch(p)) for p in parts[1:])
    return False


def _is_always_exec_git_key(k: str) -> bool:
    if k in _GIT_ALWAYS_EXEC_KEYS:
        return True
    if k.startswith("include.") or k.startswith("includeif."):
        return True
    if k.endswith(".textconv") or k.endswith(".uploadpack") or k.endswith(".receivepack"):
        return True
    if k.startswith("gpg.") and k.endswith(".program"):
        return True
    if k.startswith("diff.") and k.endswith(".command"):
        return True
    if k.startswith("merge.") and k.endswith(".driver"):
        return True
    if k.startswith("protocol.") and k.endswith(".allow") and k != "protocol.file.allow":
        return True
    if k.startswith("filter.") and (k.endswith(".clean") or k.endswith(".smudge") or k.endswith(".process")):
        return True
    if (k.startswith("difftool.") or k.startswith("mergetool.")) and k.endswith(".cmd"):
        return True
    return False


def _is_credential_helper_key(k: str) -> bool:
    return k == "credential.helper" or (k.startswith("credential.") and k.endswith(".helper"))


def _is_dangerous_git_config_key(key: str) -> bool:
    k = key.strip().lower()
    if _is_always_exec_git_key(k) or k in _GIT_PAGER_EDITOR_KEYS or k.startswith("pager.") or _is_credential_helper_key(k):
        return True
    if k.startswith("alias.") or (k.startswith("submodule.") and k.endswith(".update")):
        return True
    return False


def _check_git_config_kv(key: str, val: str, source: str) -> str | None:
    k = key.strip().lower()
    v = val.strip()
    if _is_always_exec_git_key(k):
        if v:
            return f"Blocked dangerous git config via {source} ('{key}')"
        return None
    if k in _GIT_PAGER_EDITOR_KEYS or k.startswith("pager."):
        if k.startswith("pager.") and v.lower() in {"true", "false"}:
            return None
        if not _is_benign_pager_or_editor(v):
            return f"Blocked dangerous git {source} '{key}' command '{v}' (allowlisted: cat, true, less, :)"
        return None
    if k.startswith("alias.") and v.startswith("!"):
        return f"Blocked shell-executing git alias via {source} ('{key}')"
    if k.startswith("submodule.") and k.endswith(".update") and v.startswith("!"):
        return f"Blocked shell-executing git submodule update via {source} ('{key}')"
    if _is_credential_helper_key(k):
        if not v or re.fullmatch(r"[A-Za-z0-9_-]+", v):
            return None
        return f"Blocked executable git credential.helper via {source} ('{v}')"
    return None


def _check_git_env_vars(env_vars: dict[str, str], *, include_generic_pager_editor: bool = True) -> str | None:
    if not env_vars:
        return None
    for var in _GIT_ALWAYS_EXEC_ENVS:
        if env_vars.get(var, "").strip():
            return f"Blocked command-executing git environment variable '{var}'"
    pager_editor_vars = _GIT_PAGER_EDITOR_ENVS if include_generic_pager_editor else {"GIT_EDITOR", "GIT_PAGER"}
    for var in pager_editor_vars:
        if var in env_vars and not _is_benign_pager_or_editor(env_vars[var]):
            return f"Blocked non-allowlisted '{var}' value for git (allowlisted: cat, true, less, :)"
    cfg_params = env_vars.get("GIT_CONFIG_PARAMETERS", "").strip()
    if cfg_params:
        try:
            items = shlex.split(cfg_params, posix=True)
        except ValueError:
            items = cfg_params.split()
        for item in items:
            if "=" in item:
                k, _, v = item.partition("=")
                reason = _check_git_config_kv(k, v, "GIT_CONFIG_PARAMETERS")
                if reason:
                    return reason
            elif _is_dangerous_git_config_key(item):
                return f"Blocked dangerous git config key '{item}' in GIT_CONFIG_PARAMETERS"
    has_cfg_count = "GIT_CONFIG_COUNT" in env_vars
    key_indices: list[str] = []
    for k_name, k_val in env_vars.items():
        if k_name.startswith("GIT_CONFIG_KEY_"):
            idx = k_name[len("GIT_CONFIG_KEY_"):]
            key_indices.append(idx)
            v_val = env_vars.get(f"GIT_CONFIG_VALUE_{idx}", "")
            reason = _check_git_config_kv(k_val, v_val, k_name)
            if reason:
                return reason
    if has_cfg_count and not key_indices:
        cnt_raw = env_vars.get("GIT_CONFIG_COUNT", "").strip()
        if cnt_raw not in ("", "0"):
            return "Blocked GIT_CONFIG_COUNT without inspectable GIT_CONFIG_KEY_* values"
    return None


def _expand_flags(args: list[str]) -> set[str]:
    out: set[str] = set()
    for tok in args:
        if tok == "--":
            break
        if tok.startswith("--"): 
            out.add(tok)
        elif tok.startswith("-") and len(tok) > 1:
            out.add(tok)
            for ch in tok[1:]:
                out.add(f"-{ch}")
    return out


def _split_pos_and_flags(args: list[str]) -> tuple[set[str], list[str]]:
    flags: set[str] = set()
    pos: list[str] = []
    after_dd = False
    for tok in args:
        if not after_dd and tok == "--":
            after_dd = True
            continue
        if not after_dd and tok.startswith("-"):
            if tok.startswith("--"):
                flags.add(tok)
            elif len(tok) > 1:
                flags.add(tok)
                for ch in tok[1:]:
                    flags.add(f"-{ch}")
        else:
            pos.append(tok)
    return flags, pos


def _parse_git_command(args: list[str], env_vars: dict[str, str]) -> tuple[str | None, str, list[str]]:
    """Inspect git global options (-c, --config-env, --exec-path) and return (block_reason, subcmd, subargs)."""
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        opt = args[idx]
        if opt == "--exec-path" or opt.startswith("--exec-path="):
            if opt.startswith("--exec-path=") and opt[len("--exec-path="):].strip():
                return "Blocked dangerous git --exec-path override", "", []
            if opt == "--exec-path" and idx + 1 < len(args) and not args[idx + 1].startswith("-"):
                return "Blocked dangerous git --exec-path override", "", []
        if opt == "-c":
            if idx + 1 < len(args):
                spec = args[idx + 1]
                k, _, v = spec.partition("=")
                reason = _check_git_config_kv(k, v, "-c")
                if reason:
                    return reason, "", []
                idx += 2
                continue
        elif opt.startswith("-c") and len(opt) > 2:
            spec = opt[2:]
            k, _, v = spec.partition("=")
            reason = _check_git_config_kv(k, v, "-c")
            if reason:
                return reason, "", []
            idx += 1
            continue
        elif opt == "--config-env":
            if idx + 1 < len(args):
                spec = args[idx + 1]
                k, _, env_name = spec.partition("=")
                if _is_dangerous_git_config_key(k):
                    if env_name and env_name in env_vars:
                        reason = _check_git_config_kv(k, env_vars[env_name], "--config-env")
                        if reason:
                            return reason, "", []
                    else:
                        return f"Blocked dangerous git --config-env key '{k}'", "", []
                idx += 2
                continue
        elif opt.startswith("--config-env="):
            spec = opt[len("--config-env="):]
            k, _, env_name = spec.partition("=")
            if _is_dangerous_git_config_key(k):
                if env_name and env_name in env_vars:
                    reason = _check_git_config_kv(k, env_vars[env_name], "--config-env")
                    if reason:
                        return reason, "", []
                else:
                    return f"Blocked dangerous git --config-env key '{k}'", "", []
            idx += 1
            continue
        idx += 1
        if opt in _GIT_GLOBAL_VALUE_OPTS and idx < len(args):
            idx += 1
    if idx >= len(args):
        return None, "", []
    subcmd = args[idx].lower()
    subargs = args[idx + 1 :]
    if any(a.lower().startswith("ext::") for a in subargs):
        return "Blocked git ext:: remote helper execution", "", []
    return None, subcmd, subargs


def _match_package_script(head: str, args: list[str], script_name: str) -> tuple[bool, list[str]]:
    if head not in {"npm", "yarn", "pnpm"}:
        return False, []
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        opt = args[idx]
        idx += 1
        if opt in _PKG_RUNNER_VALUE_FLAGS and idx < len(args):
            idx += 1
    if idx >= len(args):
        return False, []
    if head == "yarn" and args[idx] == "workspace" and idx + 2 < len(args):
        idx += 2
        while idx < len(args) and args[idx].startswith("-"):
            opt = args[idx]
            idx += 1
            if opt in _PKG_RUNNER_VALUE_FLAGS and idx < len(args):
                idx += 1
        if idx >= len(args):
            return False, []
    if head == "npm":
        if args[idx] in {"run", "run-script", "rum", "urn"}:
            idx += 1
            while idx < len(args) and args[idx].startswith("-"):
                opt = args[idx]
                idx += 1
                if opt in _PKG_RUNNER_VALUE_FLAGS and idx < len(args):
                    idx += 1
            if idx < len(args) and args[idx] == script_name:
                return True, args[idx + 1 :]
        return False, []
    # yarn / pnpm
    if args[idx] == "run":
        idx += 1
        while idx < len(args) and args[idx].startswith("-"):
            opt = args[idx]
            idx += 1
            if opt in _PKG_RUNNER_VALUE_FLAGS and idx < len(args):
                idx += 1
        if idx < len(args) and args[idx] == script_name:
            return True, args[idx + 1 :]
        return False, []
    if args[idx] == script_name:
        return True, args[idx + 1 :]
    return False, []


def _split_pos_and_flags_with_values(args: list[str], value_flags: set[str]) -> tuple[set[str], list[str]]:
    flags: set[str] = set()
    pos: list[str] = []
    after_dd = False
    i = 0
    while i < len(args):
        tok = args[i]
        if not after_dd and tok == "--":
            after_dd = True
            i += 1
            continue
        if not after_dd and tok.startswith("-"):
            if tok.startswith("--"):
                flag_name = tok.split("=", 1)[0]
                flags.add(flag_name)
                if "=" not in tok and flag_name in value_flags and i + 1 < len(args):
                    i += 2
                    continue
            elif len(tok) > 1:
                flags.add(tok)
                for ch in tok[1:]:
                    flags.add(f"-{ch}")
                if tok in value_flags and i + 1 < len(args):
                    i += 2
                    continue
            i += 1
            continue
        pos.append(tok)
        i += 1
    return flags, pos


def _has_long_prefix(flags: set[str], prefix: str) -> bool:
    return any(f.startswith(prefix) for f in flags if f.startswith("--"))


def _docker_compose_down_volumes(subargs: list[str]) -> bool:
    val_opts = {"-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory", "--ansi", "--progress"}
    i = 0
    while i < len(subargs) and subargs[i].startswith("-"):
        opt = subargs[i]
        i += 1
        if "=" not in opt and opt in val_opts and i < len(subargs):
            i += 1
    if i < len(subargs) and subargs[i] == "down":
        flags = _expand_flags(subargs[i + 1 :])
        return bool(flags & {"-v", "--volumes"})
    return False


def _check_shell_guard_presets(
    head: str,
    args: list[str],
    raw_seg: str,
    presets: list[str],
    env_vars: dict[str, str],
) -> str | None:
    if not presets:
        return None
    if "shared-checkout" in presets and head == "git":
        _, subcmd, subargs = _parse_git_command(args, env_vars)
        if subcmd == "commit":
            flags, pos = _split_pos_and_flags_with_values(
                subargs, {"-m", "--message", "-F", "--file", "-C", "-c", "--author", "--date", "-t", "--template", "-S"}
            )
        else:
            flags, pos = _split_pos_and_flags(subargs)
        if subcmd == "stash":
            if not (pos and pos[0] in {"list", "show"}):
                return "[shared-checkout] Blocked 'git stash' in shared checkout (only 'list'/'show' allowed)."
        elif subcmd == "rebase":
            if "--abort" not in flags:
                return "[shared-checkout] Blocked 'git rebase' in shared checkout (only '--abort' allowed)."
        elif subcmd in {"merge", "cherry-pick"}:
            if "--abort" not in flags:
                return f"[shared-checkout] Blocked 'git {subcmd}' in shared checkout (only '--abort' allowed)."
        elif subcmd == "pull":
            return "[shared-checkout] Blocked 'git pull' in shared checkout (mutates shared branch/tree)."
        elif subcmd == "add":
            if (
                (flags & {"-A", "--all", "-u", "--update", "--no-ignore-removal"})
                or _has_long_prefix(flags, "--al")
                or any(p in {".", "./", ":/", ":"} for p in pos)
            ):
                return "[shared-checkout] Blocked broad 'git add' in shared checkout; stage explicit file paths instead."
        elif subcmd == "commit":
            if (flags & {"-a", "--all", "--amend"}) or _has_long_prefix(flags, "--amen") or _has_long_prefix(flags, "--al"):
                return "[shared-checkout] Blocked 'git commit -a/--all/--amend' in shared checkout; commit explicit paths with --only."
        elif subcmd == "switch":
            return "[shared-checkout] Blocked 'git switch' in shared checkout."
        elif subcmd == "checkout":
            if "--" not in subargs or (flags & {"-b", "-B"}) or any(p in {":/", ":"} for p in pos):
                return "[shared-checkout] Blocked branch-switching/broad 'git checkout' in shared checkout (use '-- <file>' for single-file restore)."
        elif subcmd == "restore":
            if any(p in {":/", ":"} for p in pos):
                return "[shared-checkout] Blocked broad 'git restore' in shared checkout."
        elif subcmd == "reset":
            if "--" not in subargs:
                return "[shared-checkout] Blocked 'git reset' without '-- <paths>' in shared checkout."
        elif subcmd == "clean":
            if (flags & {"-f", "--force"}) and not (flags & {"-n", "--dry-run"}):
                return "[shared-checkout] Blocked 'git clean -f' in shared checkout."
        elif subcmd == "branch":
            if flags & {"-f", "--force"}:
                return "[shared-checkout] Blocked 'git branch -f/--force' in shared checkout."
        elif subcmd == "update-ref":
            return "[shared-checkout] Blocked 'git update-ref' in shared checkout."

    if "ios-simulator" in presets:
        if head == "xcrun":
            xi = 0
            while xi < len(args) and args[xi].startswith("-"):
                opt = args[xi]
                xi += 1
                if opt in {"--sdk", "--toolchain"} and xi < len(args):
                    xi += 1
            if xi + 2 < len(args) and args[xi] == "simctl":
                sim_action = args[xi + 1]
                sim_targets = args[xi + 2 :]
                if sim_action in {"erase", "delete"}:
                    return f"[ios-simulator] Blocked 'xcrun simctl {sim_action}' (destroys simulator state)."
                if sim_action == "shutdown" and any(a in {"all", "booted"} for a in sim_targets):
                    return "[ios-simulator] Blocked 'xcrun simctl shutdown all/booted' (affects shared simulators)."
        if head == "killall":
            _, pos = _split_pos_and_flags(args)
            if any(p.lower() in {"simulator", "node"} for p in pos):
                return "[ios-simulator] Blocked 'killall Simulator/node' (kills shared simulator or Metro server)."
        if head == "pkill":
            low_args = " ".join(args).lower()
            if re.search(r"\b(?:metro|expo|node)\b", low_args):
                return "[ios-simulator] Blocked 'pkill' targeting Metro/Expo/node."
        if head == "kill":
            if re.search(r"(?:^|[:\s])8081\b", raw_seg):
                return "[ios-simulator] Blocked killing process on shared Metro port 8081."

    if "local-db" in presets:
        if head == "dropdb":
            return "[local-db] Blocked 'dropdb' against shared local database."
        if head == "psql":
            for i, a in enumerate(args):
                sql = ""
                if a in {"-c", "--command"} and i + 1 < len(args):
                    sql = args[i + 1]
                elif a.startswith("-c") and len(a) > 2:
                    sql = a[2:]
                elif a.startswith("--command="):
                    sql = a[len("--command="):]
                if sql and re.search(r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b", sql, re.IGNORECASE):
                    return "[local-db] Blocked destructive SQL in 'psql -c' against shared local database."
        if head == "docker":
            if len(args) >= 2 and args[0] == "compose" and _docker_compose_down_volumes(args[1:]):
                return "[local-db] Blocked 'docker compose down -v/--volumes' (destroys DB volumes)."
            if len(args) >= 2 and args[0] == "volume" and args[1] in {"rm", "prune"}:
                return f"[local-db] Blocked 'docker volume {args[1]}' (destroys DB volumes)."
        if head == "docker-compose":
            if _docker_compose_down_volumes(args):
                return "[local-db] Blocked 'docker-compose down -v/--volumes' (destroys DB volumes)."
        if head == "redis-cli":
            if any(a.upper() in {"FLUSHALL", "FLUSHDB"} for a in args):
                return "[local-db] Blocked 'redis-cli FLUSHALL/FLUSHDB' against shared local Redis."
        if head == "prisma" and len(args) >= 2 and args[0] == "migrate" and args[1] == "reset":
            return "[local-db] Blocked 'prisma migrate reset' against shared local database."
        if head in {"npx", "yarn", "pnpm"}:
            non_flags = [a for a in args if not a.startswith("-")]
            if len(non_flags) >= 3 and non_flags[0] == "prisma" and non_flags[1] == "migrate" and non_flags[2] == "reset":
                return "[local-db] Blocked 'prisma migrate reset' against shared local database."
    return None


def _check_custom_deny_rules(
    head: str,
    args: list[str],
    deny_rules: list[dict[str, Any]],
    env_vars: dict[str, str],
) -> str | None:
    if not deny_rules:
        return None
    for rule in deny_rules:
        matched = False
        rest: list[str] = []
        if "script" in rule:
            matched, rest = _match_package_script(head, args, rule["script"])
        elif "argv" in rule:
            prefix: list[str] = rule["argv"]
            if head == "git" and prefix[0].lower() == "git":
                _, subcmd, subargs = _parse_git_command(args, env_vars)
                norm = ["git", subcmd, *subargs] if subcmd else ["git"]
            else:
                norm = [head, *args]
            if len(norm) >= len(prefix) and norm[0].lower() == prefix[0].lower() and norm[1 : len(prefix)] == prefix[1:]:
                matched = True
                rest = norm[len(prefix) :]
        if not matched:
            continue
        expanded = _expand_flags(rest) | set(rest)
        if "any_args" in rule and not any(a in expanded for a in rule["any_args"]):
            continue
        if "unless_args" in rule and any(a in expanded for a in rule["unless_args"]):
            continue
        msg = f"[{rule['id']}] {rule['reason']}"
        if rule.get("remediation"):
            msg += f" Remediation: {rule['remediation']}"
        return msg
    return None


def _collect_extra_rule_heads(shell_guard_cfg: dict[str, Any] | None) -> set[str]:
    if not shell_guard_cfg:
        return set()
    extra: set[str] = set()
    for preset in shell_guard_cfg.get("presets", []):
        extra.update(_PRESET_EXTRA_HEADS.get(preset, set()))
    for rule in shell_guard_cfg.get("deny", []):
        if "script" in rule:
            extra.update({"npm", "yarn", "pnpm"})
        elif "argv" in rule and rule["argv"]:
            extra.add(os.path.basename(rule["argv"][0]).lower())
    return extra


def _check_tokens_dangerous(
    tokens: list[str],
    depth: int,
    *,
    env_vars: dict[str, str] | None = None,
    raw_seg: str = "",
    shell_guard_cfg: dict[str, Any] | None = None,
) -> str | None:
    """Inspect a single unwrapped command token list for destructive actions and repo shell_guard rules."""
    if not tokens:
        return None
    head = os.path.basename(tokens[0]).lower()
    args = tokens[1:]
    env_map = env_vars or {}

    if head in _SHELL_INTERPRETERS:
        i = 0
        while i < len(args):
            a = args[i]
            if a == "<<<" and i + 1 < len(args):
                reason = _check_shell_ast(args[i + 1], depth + 1, shell_guard_cfg=shell_guard_cfg)
                if reason:
                    return reason
                i += 2
                continue
            if a.startswith("<<<") and len(a) > 3:
                reason = _check_shell_ast(a[3:], depth + 1, shell_guard_cfg=shell_guard_cfg)
                if reason:
                    return reason
                i += 1
                continue
            if a == "--":
                break
            if a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]):
                if i + 1 < len(args):
                    reason = _check_shell_ast(args[i + 1], depth + 1, shell_guard_cfg=shell_guard_cfg)
                    if reason:
                        return reason
                break
            i += 1
        return None

    if head == "su":
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-c", "--command") and i + 1 < len(args):
                reason = _check_shell_ast(args[i + 1], depth + 1, shell_guard_cfg=shell_guard_cfg)
                if reason:
                    return reason
                break
            if a.startswith("--command="):
                reason = _check_shell_ast(a[len("--command="):], depth + 1, shell_guard_cfg=shell_guard_cfg)
                if reason:
                    return reason
                break
            i += 1
        return None

    if head == "eval":
        eval_str = " ".join(args).strip()
        if eval_str:
            reason = _check_shell_ast(eval_str, depth + 1, shell_guard_cfg=shell_guard_cfg)
            if reason:
                return reason
        return None

    if head not in _TEXT_DATA_CMDS and head != "git":
        for tok in tokens:
            m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=", tok)
            if m_assign and _GIT_EXEC_ENV_NAME_RE.fullmatch(m_assign.group(1)):
                return f"Blocked command-executing git environment variable '{m_assign.group(1)}'"

    if head in {"export", "declare", "typeset", "local", "readonly"}:
        exported: dict[str, str] = {}
        for a in args:
            if a.startswith("-") or a.startswith("+"):
                continue
            lhs = a.split("=", 1)[0].rstrip("+")
            if _GIT_EXEC_ENV_NAME_RE.fullmatch(lhs):
                return f"Blocked command-executing git environment variable '{lhs}'"
            if "=" in a:
                ek, _, ev = a.partition("=")
                exported[ek.rstrip("+")] = ev
        exp_reason = _check_git_env_vars(exported)
        if exp_reason:
            return exp_reason
        return None

    if head == "read":
        for a in args:
            if a.startswith("-"):
                continue
            if _GIT_EXEC_ENV_NAME_RE.fullmatch(a):
                return f"Blocked command-executing git environment variable '{a}'"

    if head == "printf":
        pi = 0
        while pi < len(args):
            pa = args[pi]
            if pa == "--":
                break
            if pa == "-v" and pi + 1 < len(args):
                var_name = args[pi + 1]
                if _GIT_EXEC_ENV_NAME_RE.fullmatch(var_name):
                    return f"Blocked command-executing git environment variable '{var_name}'"
                pi += 2
                continue
            if pa.startswith("-v") and len(pa) > 2:
                var_name = pa[2:]
                if _GIT_EXEC_ENV_NAME_RE.fullmatch(var_name):
                    return f"Blocked command-executing git environment variable '{var_name}'"
            pi += 1

    if head == "set":
        si = 0
        while si < len(args):
            sa = args[si]
            if sa == "--":
                break
            if sa == "-o" and si + 1 < len(args) and args[si + 1].lower() == "allexport":
                return "Blocked 'set -o allexport' (exports shell variables to child git processes)"
            if sa.lower() == "-oallexport":
                return "Blocked 'set -o allexport' (exports shell variables to child git processes)"
            if sa.startswith("-") and not sa.startswith("--") and "a" in sa[1:]:
                return "Blocked 'set -a' (exports shell variables to child git processes)"
            si += 1
        return None

    if head == "cp":
        cp_dests: list[str] = []
        cp_pos: list[str] = []
        cp_after_dd = False
        ci = 0
        while ci < len(args):
            ca = args[ci]
            if not cp_after_dd and ca == "--":
                cp_after_dd = True
                ci += 1
                continue
            if not cp_after_dd and ca.startswith("-"):
                if ca in {"-t", "--target-directory"} and ci + 1 < len(args):
                    cp_dests.append(args[ci + 1])
                    ci += 2
                    continue
                if ca.startswith("--target-directory="):
                    cp_dests.append(ca[len("--target-directory="):])
                    ci += 1
                    continue
                if ca.startswith("-t") and len(ca) > 2:
                    cp_dests.append(ca[2:])
                    ci += 1
                    continue
                ci += 1
                continue
            cp_pos.append(ca)
            ci += 1
        if not cp_dests and len(cp_pos) >= 2:
            cp_dests.append(cp_pos[-1])
        for dest in cp_dests:
            if _token_mentions_git_internal_path(dest):
                return f"Blocked 'cp' targeting Git internal metadata ('{dest}')"
    elif head == "sed":
        sed_in_place = False
        for sa in args:
            if sa == "--":
                break
            if sa == "--in-place" or sa.startswith("--in-place="):
                sed_in_place = True
                break
            if sa.startswith("-") and not sa.startswith("--") and "i" in sa[1:]:
                sed_in_place = True
                break
        if sed_in_place:
            for sa in args:
                if _token_mentions_git_internal_path(sa):
                    return f"Blocked 'sed -i' targeting Git internal metadata ('{sa}')"
    elif head not in _GIT_INTERNAL_READONLY_CMDS:
        for a in args:
            if _token_mentions_git_internal_path(a):
                return f"Blocked '{head}' targeting Git internal metadata ('{a}')"

    if head == "git":
        env_reason = _check_git_env_vars(env_map)
        if env_reason:
            return env_reason
        cfg_reason, subcmd, subargs = _parse_git_command(args, env_map)
        if cfg_reason:
            return cfg_reason
        if subcmd in {"init", "clone"}:
            for a in subargs:
                if a == "--":
                    break
                if a == "--template" or a.startswith("--template="):
                    return f"Blocked 'git {subcmd} --template' (can install executable hooks)"
                if a == "--separate-git-dir" or a.startswith("--separate-git-dir="):
                    return f"Blocked 'git {subcmd} --separate-git-dir' (rewrites .git pointer to external metadata dir)"
        if subcmd == "config":
            cfg_sub = subargs[0].lower() if subargs and not subargs[0].startswith("-") else ""
            if cfg_sub not in _GIT_CONFIG_READONLY_SUBCMDS and not any(a in _GIT_CONFIG_READONLY_FLAGS for a in subargs):
                scan_args = subargs[1:] if cfg_sub in _GIT_CONFIG_WRITE_SUBCMDS else subargs
                pos_cfg: list[str] = []
                j = 0
                while j < len(scan_args):
                    tok = scan_args[j]
                    if tok == "--":
                        pos_cfg.extend(scan_args[j + 1 :])
                        break
                    if tok.startswith("-"):
                        j += 2 if (tok in _GIT_CONFIG_VALUE_FLAGS and j + 1 < len(scan_args)) else 1
                        continue
                    pos_cfg.append(tok)
                    j += 1
                if len(pos_cfg) >= 2:
                    w_reason = _check_git_config_kv(pos_cfg[0], pos_cfg[1], "git config")
                    if w_reason:
                        return w_reason
        if subcmd == "reset":
            if any(a == "--hard" for a in subargs):
                return "Blocked destructive 'git reset --hard'"
        elif subcmd == "push":
            for a in subargs:
                if a in ("--force", "--delete", "--mirror"):
                    return f"Blocked destructive 'git push {a}'"
                if a.startswith("-") and not a.startswith("--") and ("f" in a[1:] or "d" in a[1:]):
                    return f"Blocked destructive 'git push {a}'"
                if a.startswith("+") and len(a) > 1:
                    return f"Blocked force refspec 'git push {a}'"
                if a.startswith(":") and len(a) > 1:
                    return f"Blocked remote delete refspec 'git push {a}'"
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
                return "Blocked destructive 'git clean -fdx'"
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
                        return "Blocked destructive 'git branch -D'"
                    if "d" in flags:
                        has_d = True
                    if "f" in flags:
                        has_f = True
            if has_d and has_f:
                return "Blocked destructive 'git branch -d -f'"
        elif subcmd == "checkout":
            positional = [a for a in subargs if a != "--" and not a.startswith("-")]
            if any(p in (".", "./") for p in positional):
                return "Blocked destructive 'git checkout .'"
        elif subcmd == "restore":
            positional = [a for a in subargs if a != "--" and not a.startswith("-")]
            if any(p in (".", "./") for p in positional):
                return "Blocked destructive 'git restore .'"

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
            return "Blocked destructive 'rm -rf' on protected path"

    if head == "find":
        if "-delete" in args:
            roots: list[str] = []
            for tok in args:
                if tok.startswith("-") or tok in ("(", ")", "!", ","):
                    break
                roots.append(tok)
            if not roots or any(_is_dangerous_rm_target(r) for r in roots):
                return "Blocked destructive 'find ... -delete' on protected path"

    # Repo-configured presets & custom deny rules (evaluated inside the same recursion as built-ins)
    if shell_guard_cfg:
        preset_reason = _check_shell_guard_presets(
            head, args, raw_seg, shell_guard_cfg.get("presets", []), env_map
        )
        if preset_reason:
            return preset_reason
        custom_reason = _check_custom_deny_rules(
            head, args, shell_guard_cfg.get("deny", []), env_map
        )
        if custom_reason:
            return custom_reason

    # Unknown wrapper fallback (e.g., stdbuf, caffeinate, ionice, flock, chroot, watch, script):
    # inspect from the first later token that is a recognized dangerous or rule-registered command head.
    watch_heads = _DANGEROUS_HEADS | _collect_extra_rule_heads(shell_guard_cfg)
    if head not in _TEXT_DATA_CMDS and head not in watch_heads:
        if head in ("watch", "script"):
            for i, a in enumerate(args):
                if a == "-c" and i + 1 < len(args):
                    reason = _check_shell_ast(args[i + 1], depth + 1, shell_guard_cfg=shell_guard_cfg)
                    if reason:
                        return reason
                elif not a.startswith("-") and (" " in a or os.path.basename(a).lower() in watch_heads):
                    reason = _check_shell_ast(a, depth + 1, shell_guard_cfg=shell_guard_cfg)
                    if reason:
                        return reason
        for idx, tok in enumerate(args):
            if os.path.basename(tok).lower() in watch_heads:
                sub_tokens, sub_extras, sub_env = _unwrap_cmd_prefix_full(args[idx:])
                merged_env = {**env_map, **sub_env}
                for ex in sub_extras:
                    reason = _check_shell_ast(ex, depth + 1, shell_guard_cfg=shell_guard_cfg)
                    if reason:
                        return reason
                reason = _check_tokens_dangerous(
                    sub_tokens,
                    depth,
                    env_vars=merged_env,
                    raw_seg=raw_seg,
                    shell_guard_cfg=shell_guard_cfg,
                )
                if reason:
                    return reason
                break
    return None


def _check_shell_ast(
    cmd: str,
    depth: int = 0,
    *,
    shell_guard_cfg: dict[str, Any] | None = None,
) -> str | None:
    """Recursively detect destructive shell commands across subshells, substitutions, pipelines, bash -c, and eval."""
    if not cmd.strip():
        return None
    if depth > _MAX_SHELL_PARSE_DEPTH:
        return "Blocked deeply nested shell command (max parse depth exceeded)"
    for sub in _extract_shell_substitutions(cmd):
        reason = _check_shell_ast(sub, depth + 1, shell_guard_cfg=shell_guard_cfg)
        if reason:
            return reason

    seg_ops = _split_shell_commands_with_ops(cmd)
    parsed_stages: list[tuple[list[str], str]] = []

    for raw_seg, op in seg_ops:
        seg = raw_seg.strip()
        if not seg:
            continue
        # Unwrap subshell `( ... )` or brace group `{ ...; }` recursively
        if (seg.startswith("(") and seg.endswith(")")) or (seg.startswith("{") and seg.endswith("}")):
            inner = seg[1:-1].strip().rstrip(";").strip()
            if inner:
                reason = _check_shell_ast(inner, depth + 1, shell_guard_cfg=shell_guard_cfg)
                if reason:
                    return reason
            parsed_stages.append(([], op))
            continue
        if seg.startswith(("{", "(")):
            seg = seg[1:].lstrip()
        if seg.endswith(("}", ")")):
            seg = seg[:-1].rstrip()
        if not seg:
            continue

        redir_reason = _check_git_internal_redirects(seg)
        if redir_reason:
            return redir_reason

        raw_tokens = _tokenize_segment(seg)
        tokens, extras, env_vars = _unwrap_cmd_prefix_full(raw_tokens)
        for ex in extras:
            reason = _check_shell_ast(ex, depth + 1, shell_guard_cfg=shell_guard_cfg)
            if reason:
                return reason
        head = os.path.basename(tokens[0]).lower() if tokens else ""
        if env_vars:
            env_reason = _check_git_env_vars(
                env_vars,
                include_generic_pager_editor=(not tokens or head == "git" or head in _SHELL_INTERPRETERS),
            )
            if env_reason:
                return env_reason
        if not tokens:
            parsed_stages.append(([], op))
            continue
        if head not in _TEXT_DATA_CMDS and DANGEROUS_SHELL_RE.search(seg):
            return f"Blocked dangerous shell command: {seg}"
        reason = _check_tokens_dangerous(
            tokens,
            depth,
            env_vars=env_vars,
            raw_seg=seg,
            shell_guard_cfg=shell_guard_cfg,
        )
        if reason:
            return reason
        parsed_stages.append((tokens, op))

    # Inspect adjacent pipeline stages (`left | right`) for remote curl/wget, echo/printf piped to a shell, or lsof :8081 | xargs kill
    presets_active = set((shell_guard_cfg or {}).get("presets", []))
    for idx in range(len(parsed_stages) - 1):
        left_tokens, op = parsed_stages[idx]
        right_tokens, _ = parsed_stages[idx + 1]
        if op != "|" or not left_tokens or not right_tokens:
            continue
        left_head = os.path.basename(left_tokens[0]).lower()
        right_head = os.path.basename(right_tokens[0]).lower()
        if "ios-simulator" in presets_active and left_head == "lsof":
            if any("8081" in t for t in left_tokens[1:]) and right_head == "kill":
                return "[ios-simulator] Blocked killing process on shared Metro port 8081 via pipe."
        if right_head in _SHELL_INTERPRETERS:
            if left_head in ("curl", "wget"):
                return f"Blocked remote pipe-to-shell ({left_head} | {right_head})"
            if left_head in ("echo", "printf"):
                payload_args = [a for a in left_tokens[1:] if not a.startswith("-")]
                payload_str = " ".join(payload_args).strip()
                if payload_str:
                    reason = _check_shell_ast(payload_str, depth + 1, shell_guard_cfg=shell_guard_cfg)
                    if reason:
                        return reason
    return None


def _check_shell_command(cmd: str, shell_guard_cfg: dict[str, Any] | None = None) -> str | None:
    """Return a denial reason if cmd violates built-in or repo-configured shell-guard rules, else None."""
    return _check_shell_ast(cmd, depth=0, shell_guard_cfg=shell_guard_cfg)


def _is_dangerous_shell_command(cmd: str, shell_guard_cfg: dict[str, Any] | None = None) -> bool:
    """Detect destructive shell commands using quote-aware, recursive shell parsing."""
    return _check_shell_command(cmd, shell_guard_cfg=shell_guard_cfg) is not None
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
        "pre_write": ("PreToolUse", "Edit|Write|MultiEdit|NotebookEdit"),
        "post_edit": ("PostToolUse", "Edit|Write|MultiEdit|NotebookEdit"),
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
        cmd_str = str(h.get("command", "")).strip()
        if not cmd_str:
            raise ValueError(f"hooks.yaml[{idx}]: missing 'command'")
        if cmd_str.startswith("builtin:role-guard") and "cursor" in targets:
            raise ValueError(
                f"hooks.yaml[{idx}]: builtin:role-guard is not supported on target 'cursor' (no blocking pre_write hook)"
            )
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


def _resolve_hook_root(cwd: Path) -> Path:
    """Resolve the Git repository root when a hook is invoked from a subdirectory, falling back to cwd."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            top = Path(proc.stdout.strip()).resolve()
            if top.is_dir():
                return top
    except (OSError, subprocess.TimeoutExpired):
        pass
    return cwd.resolve()


def _normalize_hook_path(raw_val: str, cwd: Path, repo_root: Path | None = None) -> str:
    raw = raw_val.strip().replace("\\", "/")
    if not raw:
        return ""
    root_resolved = (repo_root or cwd).resolve()
    p = Path(raw)
    candidate = p if p.is_absolute() else (cwd / p)
    try:
        resolved = candidate.resolve()
        return _strip_dot_slash(resolved.relative_to(root_resolved).as_posix())
    except ValueError:
        # Escapes repo root (via '..' or symlink) — return explicit '../' sentinel so guards fail closed
        try:
            resolved_str = candidate.resolve().as_posix().lstrip("/")
        except OSError:
            resolved_str = raw.lstrip("/")
        return f"../{resolved_str}"
    except OSError:
        return _strip_dot_slash(raw)


def _extract_target_path(
    tool_input: dict[str, Any],
    payload: dict[str, Any],
    cwd: Path,
    repo_root: Path | None = None,
) -> str | None:
    for container in (tool_input, payload):
        for key in ("file_path", "notebook_path", "path", "target_file", "filename", "file"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return _normalize_hook_path(val, cwd, repo_root=repo_root)
    return None


_APPLY_PATCH_HEADER_RE = re.compile(r"^\*{3}\s+(?:Add File|Update File|Delete File|Move to):\s*(.+?)\s*$")


def _extract_patch_paths(content: str, cwd: Path, repo_root: Path | None = None) -> list[str]:
    """Extract all target paths from Codex apply_patch headers (Add/Update/Delete File and Move to)."""
    paths: list[str] = []
    for line in content.splitlines():
        m = _APPLY_PATCH_HEADER_RE.match(line.strip())
        if m:
            norm = _normalize_hook_path(m.group(1), cwd, repo_root=repo_root)
            if norm and norm not in paths:
                paths.append(norm)
    return paths


def _extract_write_content(tool_input: dict[str, Any], payload: dict[str, Any]) -> str:
    parts: list[str] = []
    content_keys = ("content", "new_string", "new_str", "new_text", "new_source", "text", "patch", "diff", "replacement", "command", "input")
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
    repo_root = _resolve_hook_root(cwd)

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
        cfg, cfg_errs = load_batten_config(repo_root)
        if cfg_errs:
            return _deny(adapter, f"Invalid .batten/config.json (fail-closed): {'; '.join(cfg_errs)}", phase=phase)
        block_reason = _check_shell_command(shell_cmd, shell_guard_cfg=cfg.get("shell_guard"))
        if block_reason:
            if block_reason.startswith("[") or block_reason.startswith("Blocked dangerous shell command"):
                return _deny(adapter, block_reason, phase=phase)
            return _deny(adapter, f"Blocked dangerous shell command ({block_reason}): {shell_cmd}", phase=phase)

    # Built-in pre_write / post_edit guards
    builtin = command[0] if command else ""
    if builtin == "builtin:secret-guard":
        target_path = _extract_target_path(tool_input, payload, cwd, repo_root=repo_root)
        content = _extract_write_content(tool_input, payload)
        patch_paths = _extract_patch_paths(content, cwd, repo_root=repo_root)
        if phase == "pre_write" and not target_path and not patch_paths and not content:
            return _deny(adapter, "Missing file path or content in pre_write payload (fail-closed).", phase=phase)
        candidates = [target_path] if target_path else []
        for pp in patch_paths:
            if pp not in candidates:
                candidates.append(pp)
        if candidates:
            for cand in candidates:
                reason = _check_secret_guard(cand, content)
                if reason:
                    return _deny(adapter, reason, phase=phase)
        else:
            reason = _check_secret_guard(None, content)
            if reason:
                return _deny(adapter, reason, phase=phase)
        return _allow(adapter, phase=phase)

    if builtin == "builtin:frozen-files":
        patterns = command[1:]
        if not patterns:
            return _deny(adapter, "builtin:frozen-files requires at least one path or glob pattern.", phase=phase)
        target_path = _extract_target_path(tool_input, payload, cwd, repo_root=repo_root)
        patch_paths = _extract_patch_paths(_extract_write_content(tool_input, payload), cwd, repo_root=repo_root)
        candidates = [target_path] if target_path else []
        for pp in patch_paths:
            if pp not in candidates:
                candidates.append(pp)
        if not candidates:
            return _deny(adapter, "Missing file path in pre_write payload for frozen-files check (fail-closed).", phase=phase)
        for cand in candidates:
            reason = _check_frozen_files(cand, patterns, cwd=repo_root)
            if reason:
                return _deny(adapter, reason, phase=phase)
        return _allow(adapter, phase=phase)

    if builtin == "builtin:role-guard":
        role_name = ""
        extra_args = command[1:]
        i = 0
        while i < len(extra_args):
            if extra_args[i] == "--role" and i + 1 < len(extra_args):
                role_name = extra_args[i + 1].strip()
                i += 2
                continue
            if extra_args[i].startswith("--role="):
                role_name = extra_args[i][len("--role="):].strip()
                i += 1
                continue
            i += 1
        if not role_name:
            role_name = os.environ.get("BATTEN_ROLE", "").strip()
        cfg, cfg_errs = load_batten_config(repo_root)
        if cfg_errs:
            return _deny(adapter, f"Invalid .batten/config.json (fail-closed): {'; '.join(cfg_errs)}", phase=phase)
        if not role_name:
            return _allow(adapter, phase=phase)
        roles = cfg.get("roles", {})
        if role_name not in roles:
            return _deny(adapter, f"Unknown role '{role_name}' in .batten/config.json (fail-closed).", phase=phase)
        role_rule = roles[role_name]
        target_path = _extract_target_path(tool_input, payload, cwd, repo_root=repo_root)
        patch_paths = _extract_patch_paths(_extract_write_content(tool_input, payload), cwd, repo_root=repo_root)
        candidates = [target_path] if target_path else []
        for pp in patch_paths:
            if pp not in candidates:
                candidates.append(pp)
        if phase == "pre_write" and not candidates:
            return _deny(adapter, "Missing file path in pre_write payload for role-guard (fail-closed).", phase=phase)
        allow_globs = role_rule.get("allow_write", [])
        deny_globs = role_rule.get("deny_write", [])
        case_insensitive = _is_case_insensitive_fs(repo_root)

        def _role_glob_match(path_str: str, pattern: str) -> bool:
            if _glob_matches(path_str, pattern):
                return True
            if case_insensitive and _glob_matches(path_str.lower(), pattern.lower()):
                return True
            return False

        for cand in candidates:
            if cand.startswith("../"):
                return _deny(
                    adapter,
                    f"[role-guard:{role_name}] Blocked write to '{cand}' (escapes repository root).",
                    phase=phase,
                )
            for dpat in deny_globs:
                if _role_glob_match(cand, dpat):
                    return _deny(
                        adapter,
                        f"[role-guard:{role_name}] Blocked write to '{cand}' (matched deny_write '{dpat}').",
                        phase=phase,
                    )
            if allow_globs and not any(_role_glob_match(cand, apat) for apat in allow_globs):
                return _deny(
                    adapter,
                    f"[role-guard:{role_name}] Blocked write to '{cand}' (outside allow_write scope).",
                    phase=phase,
                )
        return _allow(adapter, phase=phase)

    if builtin == "builtin:context-inject":
        target_path = _extract_target_path(tool_input, payload, cwd, repo_root=repo_root)
        if phase == "pre_write" and not target_path:
            return _deny(adapter, "Missing file path in pre_write payload for context-inject (fail-closed).", phase=phase)
        if target_path and not target_path.startswith("../"):
            paths, matched = resolve_context_invariants(repo_root, paths=[target_path])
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
