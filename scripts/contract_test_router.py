#!/usr/bin/env python3
"""Portable path-to-minimal-contract-test router and change-size telemetry.

Author: elvis
Maps modified repository paths to minimal cross-module contract verification
commands via an optional external JSON rule file (default:
`~/.gemini/harness/config/contract-routes.json` or `$HARNESS_CONTRACT_ROUTES`)
plus generic fallback matching, and emits non-blocking change-size and
multi-lifecycle warnings (>600 warn, >1500 high-risk, >300 single-file add).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_WARN_CHURN = 600
DEFAULT_HIGH_RISK_CHURN = 1500
DEFAULT_SINGLE_BIZ_ADD_WARN = 300
SKIP_WALK_DIRS = frozenset({".git", "node_modules", "target", "build", "dist", "__pycache__", ".venv", "venv"})

LIFECYCLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cache_identity_state", re.compile(r"(?:cache|store|repository|sha|snapshot|version)", re.IGNORECASE)),
    ("async_wait_budget", re.compile(r"(?:batch|scheduler|worker|retry|timeout|budget|queue)", re.IGNORECASE)),
    ("api_controller_view", re.compile(r"(?:controller|handler|router|drawer|board|view)", re.IGNORECASE)),
    ("auth_continuation_guard", re.compile(r"(?:auth|guard|digest|continuation|session|token)", re.IGNORECASE)),
    ("prompt_schema_contract", re.compile(r"(?:SKILL\.md|schema\.json|plugins\.ya?ml|tools\.py)", re.IGNORECASE)),
)


def _resolve_home() -> Path:
    raw = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.home().resolve()


def load_routes_config(rules_path: Path | None = None) -> dict[str, Any]:
    if rules_path is None:
        env_raw = (os.environ.get("HARNESS_CONTRACT_ROUTES") or "").strip()
        if env_raw:
            rules_path = Path(env_raw).expanduser()
        else:
            rules_path = _resolve_home() / ".gemini" / "harness" / "config" / "contract-routes.json"
    if not rules_path.is_file():
        return {}
    try:
        obj = json.loads(rules_path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _run_git(cwd: Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=5)
        return proc.returncode, (proc.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _is_test_or_plain_doc(path: str, non_doc_prefixes: tuple[str, ...] = ("skills/", "prompts/")) -> bool:
    norm = path.strip().replace("\\", "/").lstrip("./")
    low = norm.lower()
    padded = f"/{low}"
    fname = Path(low).name
    if (
        any(seg in padded for seg in ("/test/", "/tests/", "/__tests__/"))
        or fname.startswith("test_")
        or fname.endswith(("test.java", "test.py", "test.ts", "test.js", ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx"))
    ):
        return True
    if any(low.startswith(p) or f"/{p}" in low for p in non_doc_prefixes):
        return False
    if low.startswith(("docs/", "ops/", ".gitlab/", ".github/")) or Path(low).suffix in (".md", ".txt", ".rst"):
        return True
    return False


def _has_java_test_file(cwd: Path, class_name: str) -> bool:
    target_name = f"{class_name}.java"
    for root, dirs, files in os.walk(cwd):
        dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
        if target_name in files:
            return True
    return False


def collect_diff_stats(cwd: Path, base_ref: str) -> list[dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}

    def _merge_numstat(raw: str) -> None:
        for ln in raw.splitlines():
            parts = ln.split("\t")
            if len(parts) < 3:
                continue
            a_s, d_s, raw_path = parts[0], parts[1], parts[-1].strip()
            if " => " in raw_path:
                raw_path = re.sub(r"\{[^{}]*? => ([^{}]*?)\}", r"\1", raw_path)
                if " => " in raw_path:
                    raw_path = raw_path.split(" => ", 1)[1]
            if not raw_path:
                continue
            added = int(a_s) if a_s.isdigit() else 0
            deleted = int(d_s) if d_s.isdigit() else 0
            entry = stats.setdefault(
                raw_path,
                {
                    "path": raw_path,
                    "added": 0,
                    "deleted": 0,
                    "is_business": not _is_test_or_plain_doc(raw_path),
                },
            )
            entry["added"] += added
            entry["deleted"] += deleted

    if base_ref:
        rc, out = _run_git(cwd, ["-c", "core.quotepath=false", "diff", "--numstat", "--no-renames", f"{base_ref}...HEAD"])
        if rc == 0:
            _merge_numstat(out)
    rc_wt, out_wt = _run_git(cwd, ["-c", "core.quotepath=false", "diff", "--numstat", "--no-renames", "HEAD"])
    if rc_wt == 0:
        _merge_numstat(out_wt)
    rc_un, out_un = _run_git(cwd, ["ls-files", "--others", "--exclude-standard"])
    if rc_un == 0:
        for rel in (ln.strip() for ln in out_un.splitlines() if ln.strip()):
            if rel not in stats:
                fp = cwd / rel
                lines = 0
                if fp.is_file():
                    try:
                        lines = len(fp.read_text(encoding="utf-8", errors="ignore").splitlines())
                    except OSError:
                        lines = 0
                stats[rel] = {
                    "path": rel,
                    "added": lines,
                    "deleted": 0,
                    "is_business": not _is_test_or_plain_doc(rel),
                }
    return [stats[k] for k in sorted(stats)]


def route_contract_tests(
    cwd: Path | None,
    file_entries: list[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    check_exists: bool = True,
) -> dict[str, Any]:
    cfg = config if config is not None else {}
    paths = [str(e.get("path") or "") for e in file_entries if e.get("path")]
    matched_rules: list[str] = []
    commands: list[dict[str, Any]] = []
    seen_targets: dict[tuple[str, str, str], list[str]] = {}

    for rule in cfg.get("routes") or []:
        if not isinstance(rule, dict) or rule.get("enabled", True) is False:
            continue
        match_any = [str(m) for m in (rule.get("match_any") or []) if str(m).strip()]
        if not match_any or not any(tok in p for p in paths for tok in match_any):
            continue
        kind = str(rule.get("kind") or "python_pytest").strip()
        cmd_prefix = str(rule.get("command_prefix") or ("pytest -q" if kind == "python_pytest" else "mvn test")).strip()
        module = str(rule.get("module") or "").strip()
        raw_targets = [str(t).strip() for t in (rule.get("targets") or []) if str(t).strip()]
        filtered: list[str] = []
        for tgt in raw_targets:
            if not check_exists or cwd is None:
                filtered.append(tgt)
            elif kind == "python_pytest":
                if (cwd / tgt).is_file():
                    filtered.append(tgt)
            elif kind == "java_mvn":
                if _has_java_test_file(cwd, tgt):
                    filtered.append(tgt)
            else:
                filtered.append(tgt)
        if not filtered:
            continue
        matched_rules.append(str(rule.get("name") or ",".join(match_any)))
        bucket = seen_targets.setdefault((kind, cmd_prefix, module), [])
        for t in filtered:
            if t not in bucket:
                bucket.append(t)

    # Generic fallback when no custom rule matched: pair modified *.py / *.java with adjacent tests
    if not seen_targets and cwd is not None and check_exists:
        py_fallback: list[str] = []
        for p in paths:
            if p.endswith(".py") and not Path(p).name.startswith("test_"):
                cand = Path(p).parent / "tests" / f"test_{Path(p).stem}.py"
                cand_root = Path("tests") / f"test_{Path(p).stem}.py"
                for c in (cand, cand_root):
                    rel = str(c)
                    if (cwd / c).is_file() and rel not in py_fallback:
                        py_fallback.append(rel)
        if py_fallback:
            matched_rules.append("generic-python-test-pairing")
            seen_targets[("python_pytest", "pytest -q", "")] = py_fallback

    for (kind, cmd_prefix, module), targets in seen_targets.items():
        if kind == "java_mvn":
            mod_flag = f" -pl {shlex.quote(module)}" if module else ""
            cmd = f"{cmd_prefix}{mod_flag} -Dtest={','.join(targets)}"
            if "test" not in cmd_prefix.split():
                cmd += " test"
        else:
            cmd = f"{cmd_prefix} {' '.join(shlex.quote(t) for t in targets)}"
        item: dict[str, Any] = {
            "kind": kind,
            "test_count": len(targets),
            "command": cmd,
            "targets": targets,
        }
        if module:
            item["module"] = module
        commands.append(item)

    thresholds = cfg.get("size_thresholds") if isinstance(cfg.get("size_thresholds"), dict) else {}
    warn_churn = int(thresholds.get("warn_churn", DEFAULT_WARN_CHURN))
    high_risk_churn = int(thresholds.get("high_risk_churn", DEFAULT_HIGH_RISK_CHURN))
    single_add_warn = int(thresholds.get("single_business_file_add_warn", DEFAULT_SINGLE_BIZ_ADD_WARN))

    total_added = sum(int(e.get("added", 0)) for e in file_entries)
    total_deleted = sum(int(e.get("deleted", 0)) for e in file_entries)
    total_churn = total_added + total_deleted
    biz_entries = [e for e in file_entries if e.get("is_business", True)]
    test_doc_entries = [e for e in file_entries if not e.get("is_business", True)]
    biz_churn = sum(int(e.get("added", 0)) + int(e.get("deleted", 0)) for e in biz_entries)
    test_doc_churn = sum(int(e.get("added", 0)) + int(e.get("deleted", 0)) for e in test_doc_entries)
    max_biz_add = max((int(e.get("added", 0)) for e in biz_entries), default=0)
    max_biz_file = max(biz_entries, key=lambda e: int(e.get("added", 0)))["path"] if biz_entries else ""

    lifecycles = sorted({
        name
        for name, pat in LIFECYCLE_PATTERNS
        if any(pat.search(str(e.get("path") or "")) for e in biz_entries)
    })

    warnings: list[str] = []
    risk_tier = "normal"
    if total_churn > high_risk_churn:
        risk_tier = "high_risk_xl"
        warnings.append(
            f"XL 变更预警（total_churn={total_churn} > {high_risk_churn}，biz={biz_churn} / test_doc={test_doc_churn}）："
            "自动归入高风险双视角审查，请重点核查状态身份、消费端对称与资源预算，并在收口前复核是否可按业务边界拆分。"
        )
    elif total_churn > warn_churn:
        risk_tier = "elevated"
        warnings.append(
            f"变更规模提示（total_churn={total_churn} > {warn_churn}，biz={biz_churn} / test_doc={test_doc_churn}）："
            "不强制拆 MR，请确认变更边界收口且无无关夹带。"
        )
    if max_biz_add > single_add_warn:
        warnings.append(
            f"单业务文件新增过大（{max_biz_file}: +{max_biz_add} > {single_add_warn} 行）："
            "请检查是否存在多状态机耦合或局部补丁堆砌，优先抽象显式身份/上下文分层。"
        )
    if len(lifecycles) >= 2:
        warnings.append(
            f"跨生命周期状态耦合提示（同时触及 {len(lifecycles)} 组职责：{', '.join(lifecycles)}）："
            "建议在提交单元与回归测试中分别覆盖各生命周期的独立不变量。"
        )

    return {
        "changed_files_count": len(paths),
        "business_files_count": len(biz_entries),
        "matched_rules": matched_rules,
        "commands": commands,
        "size_telemetry": {
            "total_added": total_added,
            "total_deleted": total_deleted,
            "total_churn": total_churn,
            "business_churn": biz_churn,
            "test_doc_churn": test_doc_churn,
            "max_business_file_added": max_biz_add,
            "max_business_file": max_biz_file,
            "lifecycles": lifecycles,
            "risk_tier": risk_tier,
            "warnings": warnings,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Route modified paths to minimal contract tests and emit size telemetry.")
    parser.add_argument("--cwd", default=".", help="Repository or worktree root directory.")
    parser.add_argument("--base-ref", default="origin/main", help="Git base ref for branch diff.")
    parser.add_argument("--rules", default="", help="Optional JSON rules file path.")
    parser.add_argument("--files", nargs="*", help="Explicit file paths (dry-run mode, skips git diff).")
    parser.add_argument("--no-exists-check", action="store_true", help="Do not filter routed targets by file existence.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    cwd = Path(os.path.realpath(os.path.expanduser(args.cwd)))
    rules_path = Path(args.rules).expanduser() if args.rules else None
    cfg = load_routes_config(rules_path)
    if args.files:
        entries = [
            {"path": f, "added": 0, "deleted": 0, "is_business": not _is_test_or_plain_doc(f)}
            for f in args.files
        ]
    else:
        entries = collect_diff_stats(cwd, args.base_ref)

    report = route_contract_tests(cwd, entries, config=cfg, check_exists=not args.no_exists_check)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    st = report["size_telemetry"]
    print(
        f"[contract_test_router] files={report['changed_files_count']} (biz={report['business_files_count']}) | "
        f"churn={st['total_churn']} (biz={st['business_churn']}, test/doc={st['test_doc_churn']}) | tier={st['risk_tier']}"
    )
    for w in st["warnings"]:
        print(f"  WARN: {w}")
    if report["matched_rules"]:
        print("Matched contract rules:")
        for r in report["matched_rules"]:
            print(f"  - {r}")
    if report["commands"]:
        print("Required minimal contract verification commands:")
        for c in report["commands"]:
            print(f"  [{c['kind']} x{c['test_count']}] {c['command']}")
    else:
        print("No additional cross-module contract suite matched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
