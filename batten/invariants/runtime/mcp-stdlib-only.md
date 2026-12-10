---
id: runtime.mcp-stdlib-only
status: active
applies_to: ["src/batten/mcp_server.py"]
verify: ["tests/test_batten.py::test_v11_mcp_stdio_server"]
---

# Zero-Dependency MCP Stdio Server

`batten mcp` must remain 100% Python 3.10+ standard library with strict JSON-RPC 2.0 request validation, exposing deterministic read/verify/lease tools over stdio without crashing on malformed inputs.
