# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` tab -> `Advisories` -> `Report a vulnerability` on this repository).

Please include:
- Affected Batten version (`batten --version` or commit SHA) and Python version.
- Minimal reproduction steps or fixture repo.
- Impact assessment (for example: hook bypass, signature/evidence forgery, symlink traversal, or scanner evasion).

### Response Targets
- **Initial acknowledgment:** within 72 hours.
- **Triage & fix plan:** within 7 days for confirmed high-severity issues.
- **Coordinated disclosure:** once a patched release is published on PyPI and GitHub Releases.

## Security Scope

Batten's security boundaries include:
- Fail-closed hook dispatch (`batten hook`), including class-level Git exec/metadata-path defenses in `shell-guard`, local `builtin:role-guard` path/symlink/case hardening, and per-entry native settings ownership (`batten compile`).
- Base-pinned diff-time `roles` write-authority, `tests-not-weakened`, and `fail_on_verifier_modified` anti-tamper (including human-only `--ack-verifier-modified`).
- Closed skill inventory hashing and symlink-ancestor rejection (`batten lock`, `batten check`, `batten pack`).
- Tamper-evident HMAC-SHA256 PR evidence (`batten evidence collect|sign|verify`) and signing-key isolation.
- Static prompt-injection, hidden-Unicode, disguised-media, and unsafe-command detection (`batten audit`).
