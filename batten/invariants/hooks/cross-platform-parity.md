---
id: hooks.cross-platform-parity
status: active
applies_to: ["src/batten/hooks.py", "src/batten/audit.py", "src/batten/doctor.py"]
verify: ["tests/test_batten.py::test_v11_copilot_windsurf_kiro_pre_write_and_doctor"]
---

# Cross-Platform Workplace Hook Parity

All supported workplace hook targets (`copilot`, `windsurf`, `kiro` in addition to `claude`, `codex`, `gemini`, `cursor`, `git`) must emit cross-platform commands (`bash` + `powershell` where supported), refuse to overwrite unowned files, fail closed on empty or malformed `pre_shell`/`pre_write` payloads, and be scanned by `batten audit`.
