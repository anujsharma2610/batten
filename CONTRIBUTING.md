# Contributing to Batten

Thanks for helping improve Batten. Because Batten is a security- and governance-critical CLI, contributions follow a strict zero-dependency and verification-first standard.

## Core Constraints

1. **Zero runtime dependencies:** Everything under `src/batten/` and `dist/batten` must use only the Python 3.10+ standard library (`dependencies = []` in `pyproject.toml`).
2. **Fail closed:** Ambiguous, malformed, or missing security inputs (hooks, signatures, skill hashes, verifiers) must deny or fail rather than silently pass.
3. **Byte-reproducible standalone bundle:** Any change under `src/batten/` must include an updated `dist/batten` built via `python3 bin/batten bundle --out dist/batten`.

## Local Development Loop

```bash
# 1. Check scoped invariants before editing
python3 bin/batten context src/batten/<file>.py

# 2. Run deterministic checks + executable invariants
python3 bin/batten check --verify-invariants

# 3. Run static security & capability audit
python3 bin/batten audit

# 4. Run the full unit test suite
python3 -m unittest discover -s tests -v

# 5. If you changed src/batten/, rebuild the standalone bundle
python3 bin/batten bundle --out dist/batten

# 6. If you changed AGENTS.src.md or hooks.yaml, recompile
python3 bin/batten compile
```

## Pull Request Checklist

- Add or update regression tests in `tests/test_batten.py` for every bug fix or behavior change.
- Never weaken, skip, or mark existing tests as `@unittest.expectedFailure` to get green CI (`batten check --diff` rejects weakened tests).
- Keep `CHANGELOG.md` updated for user-visible changes.
