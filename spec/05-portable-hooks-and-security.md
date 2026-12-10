# 05 — Portable Hooks & Security Floor

## 1. Single `hooks.yaml` IR Compiled to All Harnesses
Claude Code, Gemini CLI, Cursor, and Git (`lefthook.yml`) share a portable 4-phase intersection:

| `hooks.yaml` Phase | Claude Code | Gemini CLI | Cursor | Lefthook (Git) |
| :--- | :--- | :--- | :--- | :--- |
| `pre_shell` | `PreToolUse` (`Bash`) | `BeforeTool` (`run_shell_command`) | `beforeShellExecution` (`failClosed: true`) | *(skipped)* |
| `post_edit` | `PostToolUse` (`Edit\|Write`) | `AfterTool` (`write_file\|replace`) | `afterFileEdit` *(notification-only; queue to `stop`)* | `pre-commit` (`{staged_files}`) |
| `pre_stop` | `Stop` | `AfterAgent` | `stop` (`followup_message`) | `pre-push` |
| `git_pre_commit` | *(skipped)* | *(skipped)* | *(skipped)* | `pre-commit` |

### Uniform Check Script Contract
Every check script under `scripts/hooks/` implements one harness-agnostic contract:
- Reads `HOOK_TARGET_CMD` (for `pre_shell`) or `HOOK_TARGET_FILE` (for `post_edit`) from environment variables.
- Exits `0` to allow.
- Writes a concise remediation reason to `stderr` and exits `2` to block.

`scripts/hooks/adapter.sh` translates that single contract into each harness's exact JSON stdin/stdout/exit-code wire protocol (`hookSpecificOutput.permissionDecision` for Claude Code, `{"decision":"deny"}` for Gemini CLI, `{"permission":"deny"}` / `{"followup_message":...}` for Cursor, and direct exit codes for Lefthook).

## 2. Mandatory Security Floor
1. **Hooks Bypass OS Sandboxes:** Built-in `/sandbox` isolates agent `Bash` calls, **not** lifecycle hooks (Adversis Apr 2026 disclosure). Never run an untrusted cloned repository's hooks directly on your host machine—execute untrusted repos inside a devcontainer with read-only `.devcontainer` mounts and egress firewall rules.
2. **Pre-Install & Pre-Session Scanning:** Run static + AST taint scans (`npx skillsio --deep-scan`, `SkillScanner`, `sketchy`) before enabling third-party skills or opening untrusted repos.
3. **Least-Privilege Tool Scoping:** Declare `allowed-tools` on every skill and enforce `--frozen-lockfile` + capability-surface diffs in CI.
