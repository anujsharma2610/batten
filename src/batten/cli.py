"""Unified CLI entrypoint for Batten."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from . import __version__
from .audit import (
    AUDIT_BASELINE_REL,
    apply_audit_baseline,
    audit_repo_detailed,
    build_audit_baseline,
    format_audit_sarif,
    load_audit_baseline,
)
from .bundle import build_single_file_bundle
from .config import SUPPORTED_RULE_TARGETS
from .context import compile_agents_md
from .doctor import format_doctor_terminal, run_doctor
from .evidence import collect_evidence, render_evidence_markdown, sign_evidence, verify_evidence
from .hooks import compile_hooks, dispatch_hook
from .intent import (
    create_invariant,
    format_context_markdown,
    load_invariants,
    normalize_diff_ref,
    resolve_context_invariants,
    supersede_invariant,
    validate_diff_ref,
)
from .mcp_server import serve_mcp_stdio
from .pack import compile_skill_pack
from .readiness import format_status_terminal, inspect_repo_status
from .rules import compile_invariant_rules
from .shed import analyze_shedding
from .skills import build_skills_report, format_skills_report_terminal, generate_skills_lock
from .verify import evaluate_verdict_gate, init_handoff, run_check_suite, run_silent, validate_handoff
from .worktree import acquire_lease, list_leases, release_lease


def _detect_preset(root: Path) -> str:
    if (root / "prisma").is_dir() and (root / "package.json").is_file():
        return "nestjs-prisma"
    if (root / "app.json").is_file() and (root / "package.json").is_file():
        return "expo-rn"
    if (root / "pyproject.toml").is_file() or (root / "requirements.txt").is_file():
        return "python"
    if (root / "package.json").is_file():
        return "node-ts"
    if (root / "go.mod").is_file():
        return "go"
    if (root / "Cargo.toml").is_file():
        return "rust"
    return "generic"


def _resolve_init_scope(root: Path, raw: str | None) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    cleaned = raw.strip()
    if not cleaned:
        return None, "invalid --scope: must be a non-empty relative directory inside the repository"
    p = Path(cleaned)
    if p.is_absolute():
        return None, f"invalid --scope '{raw}': must be a relative path inside the repository"
    target = root / p
    cur = root
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink():
            return None, f"invalid --scope '{raw}': symlinked path/ancestor forbidden"
    try:
        resolved = target.resolve()
        rel = resolved.relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return None, f"invalid --scope '{raw}': path escapes repository root"
    if not target.is_dir():
        return None, f"invalid --scope '{raw}': directory does not exist"
    return (None if rel in ("", ".") else rel), None


def _apply_init_preset(root: Path, preset: str, created: list[str], scope: str | None = None) -> None:
    hooks_file = root / "hooks.yaml"
    if not hooks_file.exists():
        hooks_file.write_text(
            "version: 1\n"
            "hooks:\n"
            "  - id: block-dangerous-shell\n"
            "    phase: pre_shell\n"
            "    command: builtin:shell-guard\n"
            "    fail_closed: true\n"
            "    targets: [claude, codex, gemini, cursor, copilot, windsurf, kiro]\n\n"
            "  - id: block-secret-writes\n"
            "    phase: pre_write\n"
            "    command: builtin:secret-guard\n"
            "    fail_closed: true\n"
            "    targets: [claude, codex, gemini, cursor, copilot, windsurf, kiro]\n\n"
            "  - id: batten-check\n"
            "    phase: pre_stop\n"
            "    command: batten check\n"
            "    fail_closed: false\n"
            "    targets: [claude, codex, gemini, cursor, copilot, kiro]\n",
            encoding="utf-8",
        )
        created.append("hooks.yaml")

    preset_invariants: dict[str, list[tuple[str, list[str], list[str], str]]] = {
        "python": [
            ("tests.unit-suite", ["src/**/*.py", "tests/**/*.py"], ["cmd: python3 -m unittest discover -s tests"], "All Python unit tests must pass without skipped or weakened assertions."),
        ],
        "node-ts": [
            ("build.typecheck", ["src/**/*.ts", "src/**/*.tsx", "tsconfig.json"], ["cmd: npm run typecheck"], "TypeScript compilation must pass with zero errors."),
        ],
        "nestjs-prisma": [
            ("db.additive-migrations", ["prisma/**/*.prisma", "prisma/migrations/**"], ["cmd: npx prisma validate"], "Prisma schema and migrations must validate cleanly and stay additive."),
        ],
        "expo-rn": [
            ("ui.typecheck", ["app/**/*.tsx", "components/**/*.tsx", "src/**/*.tsx"], ["cmd: npx tsc --noEmit"], "Expo/React Native TypeScript check must pass cleanly."),
        ],
        "go": [
            ("tests.go-test", ["**/*.go", "go.mod"], ["cmd: go test ./..."], "Go test suite must pass cleanly."),
        ],
        "rust": [
            ("tests.cargo-test", ["src/**/*.rs", "Cargo.toml"], ["cmd: cargo test"], "Cargo test suite must pass cleanly."),
        ],
    }
    scope_slug = re.sub(r"[^a-z0-9]+", "-", scope.lower()).strip("-") if scope else ""
    existing_invariants, _ = load_invariants(root)
    for inv_id, applies, verify, summary in preset_invariants.get(preset, []):
        if scope:
            domain, slug = inv_id.split(".", 1)
            effective_id = f"{domain}.{scope_slug or 'pkg'}-{slug}"
            if effective_id in existing_invariants and existing_invariants[effective_id].get("verify_cwd") != scope:
                scope_hash = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:6]
                effective_id = f"{domain}.{scope_slug or 'pkg'}-{scope_hash}-{slug}"
            scoped_applies = [f"{scope}/{g}" for g in applies]
        else:
            effective_id = inv_id
            scoped_applies = applies
        try:
            p = create_invariant(
                root,
                inv_id=effective_id,
                applies_to=scoped_applies,
                verify=verify,
                summary=summary,
                status="draft",
                verify_cwd=scope,
            )
            created.append(p.relative_to(root).as_posix())
            existing_invariants[effective_id] = {"verify_cwd": scope or ""}
        except FileExistsError:
            pass


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    scope, scope_err = _resolve_init_scope(root, getattr(args, "scope", None))
    if scope_err:
        print(f"✗ {scope_err}", file=sys.stderr)
        return 1

    agents_src = root / "AGENTS.src.md"
    agents_md = root / "AGENTS.md"
    created: list[str] = []

    if not agents_src.exists():
        if agents_md.exists():
            agents_src.write_text(agents_md.read_text(encoding="utf-8"), encoding="utf-8")
            created.append("AGENTS.src.md (migrated from existing AGENTS.md)")
        else:
            agents_src.write_text(
                "# Engineering Context\n\n## Commands\n- Build / test: `<add command>`\n\n## Rules\n"
                "<!--\nrule_id: r-001 | added: 2026-12-10 | model: default | review_on: model_upgrade\n"
                "failure: \"replace with first observed failure\" (recurred: 1)\n-->\n"
                "- Edit `AGENTS.src.md` and run `batten compile` rather than editing `AGENTS.md` directly.\n",
                encoding="utf-8",
            )
            created.append("AGENTS.src.md")

    claude_md = root / "CLAUDE.md"
    if not claude_md.exists():
        claude_md.write_text("@AGENTS.md\n", encoding="utf-8")
        created.append("CLAUDE.md")

    gemini_settings = root / ".gemini" / "settings.json"
    if not gemini_settings.exists():
        gemini_settings.parent.mkdir(parents=True, exist_ok=True)
        gemini_settings.write_text(
            json.dumps({"context": {"fileName": ["AGENTS.md", "GEMINI.md"]}}, indent=2) + "\n",
            encoding="utf-8",
        )
        created.append(".gemini/settings.json")

    all_harnesses = getattr(args, "all_harnesses", False)
    if getattr(args, "with_copilot", False) or all_harnesses:
        cop_md = root / ".github" / "copilot-instructions.md"
        if not cop_md.exists():
            cop_md.parent.mkdir(parents=True, exist_ok=True)
            cop_md.write_text("Follow all engineering rules and commands defined in `AGENTS.md` and `batten/invariants/`.\n", encoding="utf-8")
            created.append(".github/copilot-instructions.md")

    if getattr(args, "with_junie", False) or all_harnesses:
        junie_md = root / ".junie" / "guidelines.md"
        if not junie_md.exists():
            junie_md.parent.mkdir(parents=True, exist_ok=True)
            junie_md.write_text("Follow all engineering rules and commands defined in `AGENTS.md` and `batten/invariants/`.\n", encoding="utf-8")
            created.append(".junie/guidelines.md")

    preset = getattr(args, "preset", None)
    if preset:
        detect_dir = (root / scope) if scope else root
        resolved_preset = _detect_preset(detect_dir) if preset == "auto" else preset
        _apply_init_preset(root, resolved_preset, created, scope=scope)

    receipt_path = root / ".batten" / "receipt.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt = {"batten_version": __version__, "adopted_files": created}
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    created.append(".batten/receipt.json")

    ok, msg = compile_agents_md(root)
    if ok:
        print(f"✓ {msg}")
    for c in created:
        print(f"✓ initialized {c}")
    return 0


def cmd_compile(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out_dir = Path(args.hooks_out).resolve() if args.hooks_out else root
    ok, msg = compile_agents_md(root)
    if ok:
        print(f"✓ {msg}")
    try:
        for w in compile_hooks(root, out_dir):
            print(f"✓ compiled hooks.yaml -> {w}")
        raw_rules = getattr(args, "rules", None)
        rule_targets: list[str] | None = None
        if raw_rules is not None:
            if raw_rules == "all":
                rule_targets = list(SUPPORTED_RULE_TARGETS)
            else:
                rule_targets = [t.strip() for t in raw_rules.split(",") if t.strip()]
        for rw in compile_invariant_rules(root, targets=rule_targets):
            print(f"✓ compiled scoped rule -> {rw}")
    except ValueError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    stdin_text = "" if sys.stdin.isatty() else sys.stdin.read()
    rc, out, err = dispatch_hook(args.adapter, args.phase, cmd, stdin_text, cwd=root)
    if out:
        print(out)
    if err:
        print(err, file=sys.stderr)
    return rc


def _escape_github_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_github_property(value: str) -> str:
    return _escape_github_data(value).replace(":", "%3A").replace(",", "%2C")


def cmd_context(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    norm_diff, norm_err = normalize_diff_ref(args.diff)
    if norm_err:
        print(f"✗ {norm_err}", file=sys.stderr)
        return 1
    if norm_diff is not None:
        diff_err = validate_diff_ref(root, norm_diff)
        if diff_err:
            print(f"✗ {diff_err}", file=sys.stderr)
            return 1
    paths, matched = resolve_context_invariants(root, paths=args.paths or None, diff_ref=norm_diff)
    if args.prime:
        status = inspect_repo_status(root)
        cont_path = root / ".agent" / "CONTINUITY.md"
        continuity = cont_path.read_text(encoding="utf-8").strip() if cont_path.exists() else ""
        if args.json:
            print(
                json.dumps(
                    {
                        "mode": "prime",
                        "paths": paths,
                        "invariants": matched,
                        "status": status,
                        "continuity": continuity,
                    },
                    indent=2,
                )
            )
            return 0
        parts = [format_context_markdown(paths, matched)]
        if continuity:
            parts.extend(["", "## Continuity", continuity])
        print("\n".join(parts))
        return 0
    if args.json:
        print(json.dumps({"paths": paths, "invariants": matched}, indent=2))
    else:
        print(format_context_markdown(paths, matched))
    return 0


def cmd_intent(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if args.intent_cmd == "list":
        invariants, errs = load_invariants(root)
        if args.json:
            print(json.dumps({"invariants": list(invariants.values()), "errors": errs}, indent=2))
            return 1 if errs else 0
        if not invariants:
            print("No invariants found under batten/invariants/.")
        else:
            for inv in invariants.values():
                sup = f" -> {inv['superseded_by']}" if inv.get("superseded_by") else ""
                print(f"• {inv['id']} [{inv['status']}{sup}] ({inv['file']}) — {inv['summary']}")
        for e in errs:
            print(f"✗ {e}", file=sys.stderr)
        return 1 if errs else 0

    if args.intent_cmd == "new":
        try:
            created = create_invariant(
                root,
                inv_id=args.id,
                applies_to=args.applies or [],
                verify=args.verify or [],
                summary=args.summary or "",
                status=args.status,
                verify_cwd=args.verify_cwd,
                verify_deps=args.verify_dep or [],
            )
        except (ValueError, FileExistsError) as exc:
            print(f"✗ {exc}", file=sys.stderr)
            return 1
        print(f"✓ created invariant -> {created.relative_to(root).as_posix()}")
        return 0

    if args.intent_cmd == "supersede":
        try:
            updated = supersede_invariant(root, args.old_id, args.by)
        except (ValueError, FileNotFoundError) as exc:
            print(f"✗ {exc}", file=sys.stderr)
            return 1
        print(f"✓ marked {args.old_id} superseded_by {args.by} ({updated.relative_to(root).as_posix()})")
        return 0

    return 1


def cmd_check(args: argparse.Namespace) -> int:
    raw_fmt = getattr(args, "output_format", None)
    as_json = getattr(args, "json", False)
    if as_json and raw_fmt is not None:
        print("✗ --json cannot be combined with --output-format", file=sys.stderr)
        return 2
    out_fmt = raw_fmt or "text"
    root = Path(args.root).resolve()
    ack_vm = bool(getattr(args, "ack_verifier_modified", False)) or (
        os.environ.get("BATTEN_ACK_VERIFIER_MODIFIED", "").strip().lower() in {"1", "true", "yes"}
    )
    result = run_check_suite(
        root,
        diff_ref=args.diff,
        verify_invariants=args.verify_invariants,
        ack_verifier_modified=ack_vm,
    )
    errors: list[str] = result["errors"]
    warnings: list[str] = result.get("warnings", [])
    notes: list[str] = result["notes"]
    findings: list[dict[str, object]] = result.get("findings", [])
    test_changes: list[dict[str, object]] = result.get("test_changes", [])

    if as_json:
        payload = {
            "ok": len(errors) == 0,
            "error_count": len(errors),
            "warning_count": len(warnings),
            "note_count": len(notes),
            "errors": errors,
            "warnings": warnings,
            "notes": notes,
            "findings": findings,
            "invariants_checked": result.get("invariants_checked", 0),
            "verifiers_run": result.get("verifiers_run", 0),
            "verifier_results": result.get("verifier_results", []),
            "verifier_modifications": result.get("verifier_modifications", []),
            "test_changes": result.get("test_changes", []),
            "verifiers_skipped_reason": result.get("verifiers_skipped_reason"),
        }
        print(json.dumps(payload, indent=2))
        return 1 if errors else 0

    if out_fmt == "github":
        for f in findings:
            sev = str(f.get("severity", "error"))
            gh_level = "error" if sev == "error" else "warning"
            fpath = str(f.get("path", ""))
            fline = f.get("line")
            props: list[str] = []
            if fpath:
                props.append(f"file={_escape_github_property(fpath)}")
            if isinstance(fline, int) and fline > 0:
                props.append(f"line={fline}")
            prop_str = (" " + ",".join(props)) if props else ""
            msg = _escape_github_data(str(f.get("message", "")))
            print(f"::{gh_level}{prop_str}::{msg}")
        for tc in test_changes:
            msg = _escape_github_data(f"test file {_describe_test_change(tc)} — review for semantic weakening")
            print(f"::notice file={_escape_github_property(str(tc['path']))}::{msg}")
        _write_github_step_summary(result)
        return 1 if errors else 0

    for n in notes:
        print(f"ℹ {n}")
    for tc in test_changes:
        print(f"ℹ test file {_describe_test_change(tc)} — review for semantic weakening")
    for w in warnings:
        print(f"⚠ {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"✗ {e}", file=sys.stderr)
        return 1
    print("✓ batten check passed")
    return 0


def _describe_test_change(tc: dict[str, object]) -> str:
    return f"{tc.get('status')}: {tc.get('path')} (assertions {tc.get('assertions_before')} -> {tc.get('assertions_after')})"


def _write_github_step_summary(result: dict[str, object]) -> None:
    """Append a one-screen reviewer summary to $GITHUB_STEP_SUMMARY when running in GitHub Actions."""
    target = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not target:
        return
    errors = list(result.get("errors", []) or [])
    warnings = list(result.get("warnings", []) or [])
    mods = list(result.get("verifier_modifications", []) or [])
    tcs = list(result.get("test_changes", []) or [])
    lines = [
        "## Batten check",
        "",
        f"**{'❌ failed' if errors else '✅ passed'}** — {len(errors)} error(s), {len(warnings)} warning(s), "
        f"{result.get('verifiers_run', 0)} verifier(s) run",
        "",
    ]
    if mods:
        grouped: dict[tuple[str, str], list[str]] = {}
        for m in mods:
            ids = grouped.setdefault((str(m.get("path")), str(m.get("kind"))), [])
            if m.get("invariant_id"):
                ids.append(str(m.get("invariant_id")))
        lines += ["### Verifiers modified", "", "| Path | Kind | Invariants |", "|---|---|---|"]
        lines += [
            f"| `{path}` | {kind} | {', '.join(f'`{i}`' for i in ids) or '—'} |"
            for (path, kind), ids in grouped.items()
        ]
        lines.append("")
    if tcs:
        lines += ["### Test files changed", "", "| Path | Change | Assertions before → after |", "|---|---|---|"]
        lines += [
            f"| `{t.get('path')}` | {t.get('status')} | {t.get('assertions_before')} → {t.get('assertions_after')} |"
            for t in tcs
        ]
        lines.append("")
    if errors:
        lines += ["### Errors", ""] + [f"- {e}" for e in errors] + [""]
    try:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def cmd_audit(args: argparse.Namespace) -> int:
    raw_fmt = getattr(args, "output_format", None)
    as_json = getattr(args, "json", False)
    selected = sum([bool(args.sarif), bool(as_json), raw_fmt is not None])
    if selected > 1:
        print("✗ --json, --sarif, and --output-format are mutually exclusive", file=sys.stderr)
        return 2
    out_fmt = raw_fmt or "text"
    root = Path(args.root).resolve()
    detailed = audit_repo_detailed(root)
    if getattr(args, "write_baseline", False):
        if getattr(args, "no_baseline", False):
            print("✗ --write-baseline cannot be combined with --no-baseline", file=sys.stderr)
            return 2
        target = root / AUDIT_BASELINE_REL
        if target.is_symlink() or (target.parent.exists() and target.parent.is_symlink()):
            print(f"✗ refusing to write symlinked {AUDIT_BASELINE_REL}", file=sys.stderr)
            return 1
        baseline = build_audit_baseline(detailed)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        print(
            f"✓ wrote {AUDIT_BASELINE_REL} ({len(detailed)} finding(s), {len(baseline['findings'])} fingerprint(s)); "
            "review and commit it — changes to it are flagged as verifier-modified by `batten check --diff`"
        )
        return 0
    suppressed = stale = 0
    if not getattr(args, "no_baseline", False):
        baseline_counts, baseline_errs = load_audit_baseline(root)
        detailed, suppressed, stale = apply_audit_baseline(detailed, baseline_counts)
        detailed = baseline_errs + detailed
    errors = [f for f in detailed if f.get("severity", "error") == "error"]
    warnings = [f for f in detailed if f.get("severity") == "warning"]
    if as_json:
        payload = {
            "ok": len(errors) == 0,
            "error_count": len(errors),
            "warning_count": len(warnings),
            "baselined_count": suppressed,
            "stale_baseline_entries": stale,
            "findings": detailed,
            "errors": errors,
            "warnings": warnings,
        }
        print(json.dumps(payload, indent=2))
        return 1 if errors else 0
    if args.sarif:
        print(format_audit_sarif(detailed, version=__version__))
        return 1 if errors else 0
    if out_fmt == "github":
        for w in warnings:
            wf = _escape_github_property(str(w.get("path") or w.get("file", "")))
            wmsg = _escape_github_data(f"{w.get('code') or w.get('rule_id', 'BATTEN')}: {w['message']}")
            print(f"::warning file={wf},line={w.get('line', 1)}::{wmsg}")
        for f in errors:
            ef = _escape_github_property(str(f.get("path") or f.get("file", "")))
            emsg = _escape_github_data(f"{f.get('code') or f.get('rule_id', 'BATTEN')}: {f['message']}")
            print(f"::error file={ef},line={f.get('line', 1)}::{emsg}")
        if suppressed:
            print(f"::notice file={AUDIT_BASELINE_REL}::{suppressed} audit finding(s) accepted by baseline")
        return 1 if errors else 0
    if suppressed or stale:
        print(
            f"ℹ {suppressed} finding(s) accepted by {AUDIT_BASELINE_REL}"
            + (f"; {stale} baseline entr{'y' if stale == 1 else 'ies'} no longer match (re-run --write-baseline to prune)" if stale else "")
        )
    for w in warnings:
        print(f"⚠ {w['message']}", file=sys.stderr)
    if errors:
        for f in errors:
            print(f"✗ {f['message']}", file=sys.stderr)
        return 1
    print("✓ batten security audit passed")
    return 0


def cmd_skills(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if args.skills_cmd == "report":
        report = build_skills_report(root)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_skills_report_terminal(report))
        return 1 if (report.get("config_errors") or report.get("policy_errors")) else 0
    return 1


def cmd_status(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    status = inspect_repo_status(root)
    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print(format_status_terminal(status))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    report = run_doctor(root, include_shed=bool(getattr(args, "shed", False)))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_terminal(report))
    return 0 if report["ok"] else 1


def cmd_mcp(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    return serve_mcp_stdio(root)


def cmd_evidence(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if args.ev_cmd == "collect":
        cmds: list[tuple[str, str]] = []
        for item in args.cmd_spec or []:
            if "=" not in item:
                print(f"✗ invalid --cmd format '{item}' (expected name=command)", file=sys.stderr)
                return 2
            k, v = item.split("=", 1)
            cmds.append((k.strip(), v.strip()))
        out_path = Path(args.out).resolve() if args.out else None
        signing_key: str | None = None
        if args.signing_key_env:
            signing_key = os.environ.get(args.signing_key_env, "")
            if not signing_key:
                print(f"✗ signing key env var '{args.signing_key_env}' is unset or empty", file=sys.stderr)
                return 1
        try:
            target, bundle = collect_evidence(
                root,
                intent_ref=args.intent,
                base_ref=args.base,
                producer=args.producer,
                verifier=args.verifier,
                commands=cmds,
                unverified_gaps=args.gap or [],
                out_path=out_path,
                allow_dirty=args.allow_dirty,
                signing_key=signing_key,
                signing_key_env=args.signing_key_env,
            )
        except ValueError as exc:
            print(f"✗ {exc}", file=sys.stderr)
            return 1
        print(f"✓ wrote evidence bundle -> {target} (verdict={bundle['verdict']}, risk_tier={bundle['risk_tier']})")
        return 0 if bundle["verdict"] == "pass" else 1

    if args.ev_cmd == "sign":
        env_name = args.signing_key_env or "BATTEN_EVIDENCE_KEY"
        sign_key = os.environ.get(env_name, "")
        if not sign_key:
            print(f"✗ signing key env var '{env_name}' is unset or empty", file=sys.stderr)
            return 1
        errs = sign_evidence(
            root,
            Path(args.bundle).resolve(),
            signing_key=sign_key,
            expected_base=args.base,
            check_diff=not args.skip_diff,
        )
        if errs:
            for e in errs:
                print(f"✗ {e}", file=sys.stderr)
            return 1
        print(f"✓ signed evidence bundle -> {args.bundle}")
        return 0

    if args.ev_cmd == "verify":
        verify_key: str | None = None
        if args.signing_key_env or args.require_signature:
            env_name = args.signing_key_env or "BATTEN_EVIDENCE_KEY"
            verify_key = os.environ.get(env_name, "")
        errs = verify_evidence(
            root,
            Path(args.bundle).resolve(),
            check_diff=not args.skip_diff,
            expected_verifier=args.expected_verifier,
            required_checks=args.require_check or [],
            expected_base=args.base,
            signing_key=verify_key,
            require_signature=args.require_signature,
        )
        if errs:
            for e in errs:
                print(f"✗ {e}", file=sys.stderr)
            return 1
        print("✓ evidence bundle verified")
        return 0

    bundle_path = Path(args.bundle).resolve()
    if not bundle_path.exists():
        print(f"✗ evidence bundle not found: {bundle_path}", file=sys.stderr)
        return 1
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    print(render_evidence_markdown(bundle))
    return 0


def cmd_lock(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out_path = Path(args.out).resolve() if args.out else None
    lock_path, count, errs = generate_skills_lock(root, source_label=args.source, out_path=out_path)
    for e in errs:
        print(f"✗ {e}", file=sys.stderr)
    if errs:
        return 1
    print(f"✓ wrote {lock_path.relative_to(root)} ({count} skills locked)")
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out_dir = Path(args.out).resolve() if args.out else root / "dist"
    try:
        written = compile_skill_pack(root, out_dir)
    except ValueError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    for w in written:
        print(f"✓ packed -> {out_dir.name}/{w}")
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out_path = Path(args.out).resolve() if args.out else root / "dist" / "batten"
    built = build_single_file_bundle(root, out_path)
    print(f"✓ bundled standalone CLI -> {built} ({built.stat().st_size} bytes)")
    return 0


def cmd_shed(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    report = analyze_shedding(root)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(
        f"Rules audited: {report['total_rules']} | Model-upgrade candidates: {len(report['candidates'])} | Dead paths: {len(report['dead_paths'])}"
    )
    for c in report["candidates"]:
        print(f"  • {c['rule_id']} (added {c['added']}, model={c['model']}): {c['failure']}")
    for dp in report["dead_paths"]:
        print(f"  ✗ dead path referenced in AGENTS.src.md: {dp}", file=sys.stderr)
    return 1 if report["dead_paths"] else 0


def cmd_lease(args: argparse.Namespace) -> int:
    print(
        "⚠ DEPRECATED: 'batten lease' is deprecated in v1.5.0 and will be removed in v2.0.0; "
        "coordinate shared resources via repo-local scripts or worktree wrappers.",
        file=sys.stderr,
    )
    root = Path(args.root).resolve()
    if args.lease_cmd == "acquire":
        ok, msg = acquire_lease(root, args.resource, args.owner, ttl_seconds=args.ttl)
        print(("✓ " if ok else "✗ ") + msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.lease_cmd == "release":
        ok, msg = release_lease(root, args.resource, owner=args.owner)
        print(("✓ " if ok else "✗ ") + msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    active = list_leases(root)
    if not active:
        print("No active hardware/resource leases.")
    else:
        for item in active:
            print(f"• {item['resource']} -> owner={item['owner']} (expires_at={item['expires_at']})")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("✗ no command provided after stage name", file=sys.stderr)
        return 2
    return run_silent(args.stage, cmd, cwd=root, timeout_sec=args.timeout)


def cmd_eval_gate(args: argparse.Namespace) -> int:
    print(
        "⚠ DEPRECATED: 'batten eval-gate' is deprecated in v1.5.0 and will be removed in v2.0.0; "
        "use 'batten evidence verify' or 'batten check --verify-invariants' instead.",
        file=sys.stderr,
    )
    prev = Path(args.prev) if args.prev else None
    action, errs = evaluate_verdict_gate(Path(args.report), max_iterations=args.max_iter, prev_report_path=prev)
    for e in errs:
        print(f"ℹ {e}", file=sys.stderr)
    print(action)
    return 0 if action == "MERGE_READY" else (2 if action == "RETURN_TO_GENERATOR" else 1)


def cmd_handoff(args: argparse.Namespace) -> int:
    print(
        "⚠ DEPRECATED: 'batten handoff' is deprecated in v1.5.0 and will be removed in v2.0.0; "
        "use tracked repo queues or 'batten evidence' instead.",
        file=sys.stderr,
    )
    root = Path(args.root).resolve()
    target = Path(args.path) if getattr(args, "path", None) else root / ".agent" / "handoff.json"
    if args.handoff_cmd == "init":
        p = init_handoff(root, args.id, args.goal, args.verify, spec_ref=args.spec, smoke_cmd=args.smoke, path=target)
        print(f"✓ wrote {p}")
        return 0
    ok, msg = validate_handoff(target)
    if ok:
        print(f"✓ {msg}")
        return 0
    print(f"✗ {msg}", file=sys.stderr)
    return 1


def main() -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(prog="batten", description=f"Batten v{__version__} zero-dependency CLI")
    parser.add_argument("--version", "-V", action="version", version=f"batten {__version__}")
    parser.add_argument("--root", default=".", help="Repository root directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize AGENTS.src.md, harness pointers, and optional stack presets")
    p_init.add_argument("--preset", choices=["auto", "python", "node-ts", "nestjs-prisma", "expo-rn", "go", "rust"], default=None, help="Scaffold starter hooks.yaml and stack-tailored invariants")
    p_init.add_argument("--scope", "--package", dest="scope", default=None, help="Subpackage directory for monorepo preset detection and scoped globs (e.g., apps/mobile)")
    p_init.add_argument("--with-copilot", action="store_true", help="Also create .github/copilot-instructions.md pointer")
    p_init.add_argument("--with-junie", action="store_true", help="Also create .junie/guidelines.md pointer")
    p_init.add_argument("--all-harnesses", action="store_true", help="Scaffold pointers for Claude, Gemini, GitHub Copilot, and JetBrains Junie")
    p_init.set_defaults(func=cmd_init)

    p_comp = sub.add_parser("compile", help="Compile AGENTS.src.md, hooks.yaml, and native path-scoped invariant rules")
    p_comp.add_argument("--hooks-out", default=None)
    p_comp.add_argument("--rules", nargs="?", const="all", default=None, help="Compile invariants into scoped rules (all or comma-separated: cursor,claude,copilot,kiro)")
    p_comp.set_defaults(func=cmd_compile)

    p_hk = sub.add_parser("hook", help="Fail-closed stdlib Python hook dispatcher (no Bash/jq required)")
    p_hk.add_argument("phase", choices=["pre_shell", "pre_write", "post_edit", "pre_stop", "git_pre_commit"])
    p_hk.add_argument("--adapter", choices=["claude", "codex", "cursor", "gemini", "copilot", "windsurf", "kiro"], required=True)
    p_hk.add_argument("command", nargs="*")
    p_hk.set_defaults(func=cmd_hook)

    p_doc = sub.add_parser("doctor", help="Inspect environment, harness hook wiring, compile drift, invariants, and leases")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_doc.add_argument("--shed", action="store_true", help="Include AGENTS.src.md harness-shedding candidates and dead-path audit")
    p_doc.set_defaults(func=cmd_doctor)

    p_mcp = sub.add_parser("mcp", help="Run zero-dependency stdio MCP JSON-RPC 2.0 server (context, check, audit, doctor, lease)")
    p_mcp.set_defaults(func=cmd_mcp)

    p_ctx = sub.add_parser("context", help="Return glob-scoped active invariants or --prime session snapshot")
    p_ctx.add_argument("paths", nargs="*", help="Target file paths (defaults to git diff when omitted)")
    p_ctx.add_argument("--diff", default=None, help="Git base ref for changed-file scope")
    p_ctx.add_argument("--prime", action="store_true", help="Emit compaction-resilient session-start snapshot (invariants + continuity)")
    p_ctx.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_ctx.set_defaults(func=cmd_context)

    p_int = sub.add_parser("intent", help="Manage Executable Intent invariants under batten/invariants/ (list, new, supersede)")
    int_sub = p_int.add_subparsers(dest="intent_cmd", required=True)
    p_il = int_sub.add_parser("list", help="List all invariants and their lifecycle status")
    p_il.add_argument("--json", action="store_true")
    p_il.set_defaults(func=cmd_intent)

    p_in = int_sub.add_parser("new", help="Scaffold a new semantic domain.slug invariant")
    p_in.add_argument("id", help="Semantic invariant ID (e.g., auth.rotate-token)")
    p_in.add_argument("--applies", action="append", required=True, help="POSIX glob pattern (repeatable)")
    p_in.add_argument("--verify", action="append", help="Executable verify target (repeatable)")
    p_in.add_argument("--verify-dep", action="append", help="Repo-relative verifier helper/fixture path or glob (repeatable)")
    p_in.add_argument("--verify-cwd", default=None, help="Optional repo-relative working directory for bound verifiers")
    p_in.add_argument("--summary", default="", help="One-line contract statement")
    p_in.add_argument("--status", choices=["draft", "active"], default="draft")
    p_in.set_defaults(func=cmd_intent)

    p_is = int_sub.add_parser("supersede", help="Mark an invariant as superseded by a replacement ID")
    p_is.add_argument("old_id", help="Existing invariant ID to supersede")
    p_is.add_argument("--by", required=True, help="Replacement invariant ID")
    p_is.set_defaults(func=cmd_intent)

    p_chk = sub.add_parser("check", help="Run all deterministic Batten checks (invariants, closed skill inventory, AGENTS.md, LLP, DESIGN.md)")
    p_chk.add_argument("--diff", default=None, help="Git base ref for merge-base..HEAD diff scope (tests-not-weakened and invariant verifiers)")
    p_chk.add_argument("--verify-invariants", action="store_true", help="Execute bound verify: tests/commands for active invariants")
    p_chk.add_argument("--ack-verifier-modified", action="store_true", help="Human-only acknowledgement downgrading verifier-modified errors to warnings")
    p_chk.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_chk.add_argument("--output-format", choices=["text", "github"], default=None, help="Output format (text or GitHub Actions annotations)")
    p_chk.set_defaults(func=cmd_check)

    p_aud = sub.add_parser("audit", help="Scan skills, hooks, and context/invariants for security risks (SARIF 2.1.0 & GitHub annotations)")
    p_aud.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON for GitHub Code Scanning")
    p_aud.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_aud.add_argument("--output-format", choices=["text", "github"], default=None, help="Output format (text or GitHub Actions annotations)")
    p_aud.add_argument(
        "--write-baseline",
        action="store_true",
        help=f"Accept all current findings into {AUDIT_BASELINE_REL} so later runs fail only on new findings",
    )
    p_aud.add_argument("--no-baseline", action="store_true", help=f"Ignore {AUDIT_BASELINE_REL} and report every finding")
    p_aud.set_defaults(func=cmd_audit)

    p_sk = sub.add_parser("skills", help="Inspect discovered skills, budgets, git tracking, and lock status")
    sk_sub = p_sk.add_subparsers(dest="skills_cmd", required=True)
    p_skr = sk_sub.add_parser("report", help="Show read-only inventory of discovered skills and budget usage")
    p_skr.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_skr.set_defaults(func=cmd_skills)

    p_st = sub.add_parser("status", aliases=["score"], help="Descriptive inventory of repository governance artifacts")
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=cmd_status)

    p_ev = sub.add_parser("evidence", help="Fail-closed Proof-Carrying PR evidence bundles (collect, verify, render)")
    ev_sub = p_ev.add_subparsers(dest="ev_cmd", required=True)
    p_ec = ev_sub.add_parser("collect")
    p_ec.add_argument("--base", default=None)
    p_ec.add_argument("--intent", default="")
    p_ec.add_argument("--producer", default="coding-agent")
    p_ec.add_argument("--verifier", default="ci-runner")
    p_ec.add_argument("--cmd", dest="cmd_spec", action="append", help="Check in name=command format (repeatable)")
    p_ec.add_argument("--gap", action="append", help="Explicit unverified gap (repeatable)")
    p_ec.add_argument("--out", default=None)
    p_ec.add_argument("--allow-dirty", action="store_true", help="Allow collecting local non-mergeable report on dirty tree")
    p_ec.add_argument("--signing-key-env", default=None, help="Env var containing HMAC-SHA256 key to sign evidence bundle")
    p_ec.set_defaults(func=cmd_evidence)

    p_es = ev_sub.add_parser("sign", help="Sign a verified evidence bundle in an isolated trusted process")
    p_es.add_argument("bundle")
    p_es.add_argument("--base", default=None, help="Expected Git base ref")
    p_es.add_argument("--skip-diff", action="store_true")
    p_es.add_argument("--signing-key-env", default="BATTEN_EVIDENCE_KEY", help="Env var containing HMAC-SHA256 signing key")
    p_es.set_defaults(func=cmd_evidence)

    p_ever = ev_sub.add_parser("verify")
    p_ever.add_argument("bundle")
    p_ever.add_argument("--base", default=None, help="Expected Git base ref (trusted CI override)")
    p_ever.add_argument("--skip-diff", action="store_true")
    p_ever.add_argument("--expected-verifier", default=None)
    p_ever.add_argument("--require-check", action="append", help="Required check name or name=command (repeatable)")
    p_ever.add_argument("--signing-key-env", default=None, help="Env var containing HMAC-SHA256 key for provenance verification")
    p_ever.add_argument("--require-signature", action="store_true", help="Fail closed unless bundle carries a valid HMAC-SHA256 signature")
    p_ever.set_defaults(func=cmd_evidence)

    p_er = ev_sub.add_parser("render")
    p_er.add_argument("bundle")
    p_er.set_defaults(func=cmd_evidence)

    p_lck = sub.add_parser("lock", help="Generate closed-inventory .batten/skill-policy.json (SHA-256 + capability surface)")
    p_lck.add_argument("--source", default="local")
    p_lck.add_argument("--out", default=None)
    p_lck.set_defaults(func=cmd_lock)

    p_pck = sub.add_parser("pack", help="Stage real skill payloads + compile Claude, Cursor, Gemini, agent-plugins, .well-known")
    p_pck.add_argument("--out", default=None)
    p_pck.set_defaults(func=cmd_pack)

    p_bnd = sub.add_parser("bundle", help="Build standalone single-file executable dist/batten")
    p_bnd.add_argument("--out", default=None)
    p_bnd.set_defaults(func=cmd_bundle)

    p_shd = sub.add_parser("shed", help="Audit AGENTS.src.md for model-upgrade rule pruning and dead paths")
    p_shd.add_argument("--json", action="store_true")
    p_shd.set_defaults(func=cmd_shed)

    p_ls = sub.add_parser("lease", help="Manage atomic local resource leases across Git worktrees")
    ls_sub = p_ls.add_subparsers(dest="lease_cmd", required=True)
    p_la = ls_sub.add_parser("acquire")
    p_la.add_argument("resource")
    p_la.add_argument("--owner", required=True)
    p_la.add_argument("--ttl", type=int, default=3600)
    p_la.set_defaults(func=cmd_lease)
    p_lr = ls_sub.add_parser("release")
    p_lr.add_argument("resource")
    p_lr.add_argument("--owner", default=None)
    p_lr.set_defaults(func=cmd_lease)
    p_ll = ls_sub.add_parser("list")
    p_ll.set_defaults(func=cmd_lease)

    p_run = sub.add_parser("run", help="Success-is-silent agent command wrapper")
    p_run.add_argument("stage", help="Short stage label (e.g., typecheck, unit)")
    p_run.add_argument("--timeout", type=int, default=300)
    p_run.add_argument("command", nargs=argparse.REMAINDER)
    p_run.set_defaults(func=cmd_run)

    p_eg = sub.add_parser("eval-gate", help="Validate eval-report.json and enforce circuit breakers")
    p_eg.add_argument("report", help="Path to eval-report.json")
    p_eg.add_argument("--prev", default=None, help="Previous round eval-report.json for oscillation check")
    p_eg.add_argument("--max-iter", type=int, default=5)
    p_eg.set_defaults(func=cmd_eval_gate)

    p_ho = sub.add_parser("handoff", help="Create or validate .agent/handoff.json")
    ho_sub = p_ho.add_subparsers(dest="handoff_cmd", required=True)
    p_hi = ho_sub.add_parser("init")
    p_hi.add_argument("--id", required=True)
    p_hi.add_argument("--goal", required=True)
    p_hi.add_argument("--verify", required=True)
    p_hi.add_argument("--spec", default="")
    p_hi.add_argument("--smoke", default="")
    p_hi.add_argument("--path", default=None)
    p_hi.set_defaults(func=cmd_handoff)

    p_hv = ho_sub.add_parser("validate")
    p_hv.add_argument("path", nargs="?", default=None)
    p_hv.set_defaults(func=cmd_handoff)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
