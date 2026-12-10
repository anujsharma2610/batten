"""Part 8: Zero-dependency stdio MCP (Model Context Protocol) JSON-RPC 2.0 server for Batten."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .audit import audit_repo_detailed
from .context import check_context
from .doctor import run_doctor
from .intent import (
    check_invariants,
    format_context_markdown,
    load_invariants,
    resolve_context_invariants,
    run_bound_invariant_verifiers,
    validate_diff_ref,
)
from .llp_design import check_design_md, check_llp_v2
from .readiness import inspect_repo_status
from .skills import check_skills, check_skills_lock
from .verify import check_tests_not_weakened
from .worktree import acquire_lease, list_leases, release_lease

MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = {"2025-03-26", "2024-11-05"}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "batten_context",
        "description": "Return active glob-scoped Batten invariants for target file paths (or git diff / prime snapshot).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Target relative file paths."},
                "diff": {"type": "string", "description": "Optional git base ref to scope invariants to changed files."},
                "prime": {"type": "boolean", "description": "Include continuity and repo status snapshot."},
            },
        },
    },
    {
        "name": "batten_intent_list",
        "description": "List all repository invariants under batten/invariants/ and their lifecycle statuses.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "batten_check",
        "description": "Run deterministic Batten checks (invariants, closed skill policy, AGENTS.md sync, optional bound verifiers).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "verify_invariants": {"type": "boolean", "description": "Run bound executable verify: targets for active invariants."},
                "diff": {"type": "string", "description": "Optional git base ref for tests-not-weakened diff check."},
            },
        },
    },
    {
        "name": "batten_audit",
        "description": "Run static security and capability audit across skills, native hooks, and instruction docs.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "batten_doctor",
        "description": "Inspect Python/Git runtime, harness hook wiring, compile drift, invariants, skill lockfile, and leases.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "batten_status",
        "description": "Return descriptive inventory of repository governance artifacts.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "batten_lease",
        "description": "List, acquire, or release atomic local resource leases across Git worktrees.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "acquire", "release"]},
                "resource": {"type": "string"},
                "owner": {"type": "string"},
                "ttl": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
]


def _call_mcp_tool(root: Path, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
    if name == "batten_context":
        paths_arg = arguments.get("paths")
        if paths_arg is not None:
            if not isinstance(paths_arg, list) or not all(isinstance(p, str) for p in paths_arg):
                return "Invalid 'paths': expected list of strings.", True
        diff_ref = arguments.get("diff")
        if diff_ref is not None:
            if not isinstance(diff_ref, str):
                return "Invalid 'diff': expected string.", True
            if diff_ref.strip():
                diff_err = validate_diff_ref(root, diff_ref)
                if diff_err:
                    return diff_err, True
        paths, matched = resolve_context_invariants(root, paths=paths_arg or None, diff_ref=diff_ref)
        if arguments.get("prime"):
            cont_path = root / ".agent" / "CONTINUITY.md"
            continuity = cont_path.read_text(encoding="utf-8").strip() if cont_path.exists() else ""
            payload = {
                "mode": "prime",
                "paths": paths,
                "invariants": matched,
                "status": inspect_repo_status(root),
                "continuity": continuity,
            }
            return json.dumps(payload, indent=2), False
        return format_context_markdown(paths, matched), False

    if name == "batten_intent_list":
        invariants, errs = load_invariants(root)
        return json.dumps({"invariants": list(invariants.values()), "errors": errs}, indent=2), bool(errs)

    if name == "batten_check":
        errors: list[str] = []
        ctx_errs, _ = check_context(root)
        errors.extend(ctx_errs)
        skill_errs, _ = check_skills(root)
        errors.extend(skill_errs)
        errors.extend(check_skills_lock(root))
        errors.extend(check_invariants(root))
        errors.extend(check_llp_v2(root))
        errors.extend(check_design_md(root))
        diff_ref = arguments.get("diff")
        if diff_ref:
            diff_err = validate_diff_ref(root, str(diff_ref))
            if diff_err:
                errors.append(diff_err)
            else:
                errors.extend(check_tests_not_weakened(root, str(diff_ref)))
        if arguments.get("verify_invariants") and not errors:
            errors.extend(run_bound_invariant_verifiers(root, diff_ref=str(diff_ref) if diff_ref else None))
        return json.dumps({"ok": not errors, "errors": errors}, indent=2), bool(errors)

    if name == "batten_audit":
        detailed = audit_repo_detailed(root)
        errors = [f for f in detailed if f.get("severity", "error") == "error"]
        return json.dumps({"ok": not errors, "findings": detailed}, indent=2), bool(errors)

    if name == "batten_doctor":
        report = run_doctor(root)
        return json.dumps(report, indent=2), not report["ok"]

    if name == "batten_status":
        return json.dumps(inspect_repo_status(root), indent=2), False

    if name == "batten_lease":
        action = arguments.get("action")
        if action == "list":
            return json.dumps({"leases": list_leases(root)}, indent=2), False
        resource = arguments.get("resource")
        if not isinstance(resource, str) or not resource.strip():
            return "Missing required 'resource' for lease action.", True
        if action == "acquire":
            owner = arguments.get("owner")
            if not isinstance(owner, str) or not owner.strip():
                return "Missing required 'owner' for lease acquire.", True
            ttl_raw = arguments.get("ttl", 3600)
            if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int) or ttl_raw <= 0:
                return "Invalid 'ttl': expected positive integer.", True
            ok, msg = acquire_lease(root, resource, owner, ttl_seconds=ttl_raw)
            return msg, not ok
        if action == "release":
            owner = arguments.get("owner")
            ok, msg = release_lease(root, resource, owner=owner if isinstance(owner, str) else None)
            return msg, not ok
        return f"Unknown lease action: {action}", True

    return f"Unknown tool: {name}", True


def handle_mcp_request(root: Path, message: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response object (or None for notifications)."""
    req_id = message.get("id")
    method = message.get("method")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}

    if message.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
        }

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    # Per JSON-RPC 2.0, any request without an 'id' member is a notification and expects no reply
    if "id" not in message:
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion")
        ver = client_ver if isinstance(client_ver, str) and client_ver in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": ver,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "batten", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name")
        tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool name"},
            }
        text, is_error = _call_mcp_tool(root, tool_name, tool_args)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_mcp_stdio(root: Path, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server over stdio until EOF."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue
        def _safe_handle(item: Any) -> dict[str, Any] | None:
            if not isinstance(item, dict):
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}}
            try:
                return handle_mcp_request(root, item)
            except Exception as exc:  # pragma: no cover - defensive crash guard
                return {
                    "jsonrpc": "2.0",
                    "id": item.get("id"),
                    "error": {"code": -32603, "message": f"Internal error: {exc}"},
                }

        if isinstance(msg, list):
            if not msg:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}}
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue
            batch_resps = [r for r in (_safe_handle(item) for item in msg) if r is not None]
            if batch_resps:
                out_stream.write(json.dumps(batch_resps) + "\n")
                out_stream.flush()
            continue
        resp = _safe_handle(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0
