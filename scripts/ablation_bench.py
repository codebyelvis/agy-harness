#!/usr/bin/env python3
"""Three-arm rule ablation runner (Full L1 vs Minimal vs Zero-Rule) with SIM ledger integration.

Author: elvis
Usage:
  python3 scripts/ablation_bench.py \
    --cwd /path/to/repo \
    --task "Fix issue X and pass test Y" \
    --verify-cmd "python3 -m unittest ..." \
    --model gemini-4-neon-xhigh \
    --record-sim sim-example-rule \
    --predicted "minimal and zero arms match current arm pass rate"
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VALID_ARMS = ("current", "minimal", "zero")
SIM_SCHEMA = "agy-sim/v1"
SIM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SIM_JSON_BLOCK_RE = re.compile(r"(?ms)^```json[ \t]*\r?\n(.*?)\r?\n```[ \t]*$")

MINIMAL_PROMPT_PREFIX = (
    "[Ablation Arm: minimal]\n"
    "要求：先核实代码证据，在职责边界内根因修复，运行验收命令拿真实退出码与计数，禁编造结果，禁擅自 git 写操作。\n\n"
)


def _resolve_home() -> Path:
    raw_home = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    return Path(raw_home).expanduser().resolve() if raw_home else Path.home().resolve()


def _resolve_agy_bin() -> str:
    env_bin = (os.environ.get("AGY_BIN") or "").strip()
    if env_bin:
        return env_bin
    found = shutil.which("agy")
    if found:
        return found
    return str(Path.home() / ".local" / "bin" / "agy")


def _resolve_gemini_md() -> Path:
    return _resolve_home() / ".gemini" / "GEMINI.md"


def _resolve_default_sim_file() -> Path:
    return _resolve_home() / ".gemini" / "harness" / "docs" / "SIM.md"


def _parse_arms(raw_arms: str) -> list[str]:
    arms: list[str] = []
    for item in raw_arms.split(","):
        arm = item.strip()
        if not arm:
            continue
        if arm not in VALID_ARMS:
            raise ValueError(f"Invalid arm {arm!r}; expected subset of {list(VALID_ARMS)}")
        if arm not in arms:
            arms.append(arm)
    if not arms:
        raise ValueError("At least one valid arm must be provided via --arms")
    return arms


def _load_sim_blocks(sim_path: Path) -> tuple[str, list[tuple[re.Match[str], dict]]]:
    if not sim_path.is_file():
        return "", []
    text = sim_path.read_text(encoding="utf-8")
    blocks: list[tuple[re.Match[str], dict]] = []
    for idx, match in enumerate(SIM_JSON_BLOCK_RE.finditer(text), 1):
        lineno = text.count("\n", 0, match.start()) + 1
        try:
            obj = json.loads(match.group(1))
        except Exception as exc:
            raise ValueError(f"{sim_path}:{lineno} (entry #{idx}): invalid JSON block: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{sim_path}:{lineno} (entry #{idx}): SIM entry must be a JSON object")
        blocks.append((match, obj))
    return text, blocks


def validate_sim_record_request(
    sim_path: Path,
    sim_id: str,
    predicted: str,
    *,
    surface: str = "",
    root_cause: str = "",
    origin_anchor: str = "",
) -> bool:
    """Validate SIM write preconditions before running expensive ablation arms.

    Returns True when `sim_id` already exists in `sim_path`, False when a new entry will be created.
    """
    if not SIM_ID_RE.fullmatch(sim_id):
        raise ValueError(f"Invalid --record-sim id {sim_id!r}; expected lowercase slug matching ^[a-z0-9][a-z0-9-]*$")
    if not predicted.strip():
        raise ValueError("--predicted is required and must be non-empty when --record-sim is set")

    _, blocks = _load_sim_blocks(sim_path)
    matched = [obj for _, obj in blocks if obj.get("id") == sim_id]
    if len(matched) > 1:
        raise ValueError(f"{sim_path}: duplicate SIM id {sim_id!r}; fix duplicates before recording")
    if matched:
        entry = matched[0]
        if entry.get("schema") != SIM_SCHEMA:
            raise ValueError(f"{sim_path}: entry {sim_id!r} has unsupported schema {entry.get('schema')!r}")
        if not isinstance(entry.get("attempts"), list):
            raise ValueError(f"{sim_path}: entry {sim_id!r} has non-list 'attempts'")
        return True

    missing = [
        flag
        for flag, val in (
            ("--surface", surface),
            ("--root-cause", root_cause),
            ("--origin-anchor", origin_anchor),
        )
        if not val.strip()
    ]
    if missing:
        raise ValueError(
            f"SIM id {sim_id!r} not found in {sim_path}; creating a new entry requires: {', '.join(missing)}"
        )
    return False


def format_ablation_summary(model: str, results: list[dict], report_ref: str = "") -> tuple[str, str, str]:
    """Summarize multi-arm ablation outcomes into (outcome, observed, ablation_ref)."""
    if not results:
        raise ValueError("Cannot summarize empty ablation results")

    passed_count = 0
    arm_tokens: list[str] = []
    gemini_bytes = 0
    for row in results:
        arm = str(row.get("arm", "unknown"))
        agy_exit = int(row.get("agy_exit", 1))
        verify_exit = int(row.get("verify_exit", 1))
        elapsed = row.get("elapsed_sec", 0)
        gemini_bytes = int(row.get("gemini_md_bytes", gemini_bytes) or 0)
        if agy_exit == 0 and verify_exit == 0:
            passed_count += 1
            arm_tokens.append(f"{arm}=PASS({elapsed}s)")
        else:
            arm_tokens.append(f"{arm}=FAIL(agy={agy_exit},verify={verify_exit},{elapsed}s)")

    all_passed = passed_count == len(results)
    outcome = "ablation_pass" if all_passed else "ablation_fail"
    arm_summary = ", ".join(arm_tokens)
    observed = f"{outcome}: {passed_count}/{len(results)} arm(s) passed ({arm_summary})"
    parts = [f"model={model}", arm_summary, f"gemini_md={gemini_bytes}B"]
    if report_ref.strip():
        parts.append(f"report={report_ref.strip()}")
    ablation_ref = f"ablation[{'; '.join(parts)}]"
    return outcome, observed, ablation_ref


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    orig_mode = path.stat().st_mode if path.is_file() else 0o644
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_path, orig_mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def record_sim_attempt(
    sim_path: Path,
    sim_id: str,
    attempt: dict,
    *,
    surface: str = "",
    root_cause: str = "",
    origin_anchor: str = "",
    title: str = "",
) -> str:
    """Atomically append an ablation attempt to `sim_id` (or create a new active entry).

    Never auto-mutates `status` to `retired`; retirement stays an explicit human/optimizer decision.
    """
    exists = validate_sim_record_request(
        sim_path,
        sim_id,
        str(attempt.get("predicted", "")),
        surface=surface,
        root_cause=root_cause,
        origin_anchor=origin_anchor,
    )
    text, blocks = _load_sim_blocks(sim_path)

    if exists:
        target_match = None
        target_obj = None
        for match, obj in blocks:
            if obj.get("id") == sim_id:
                target_match = match
                target_obj = obj
                break
        assert target_match is not None and target_obj is not None
        updated_entry = dict(target_obj)
        updated_entry["attempts"] = list(target_obj["attempts"]) + [attempt]
        rendered_block = f"```json\n{json.dumps(updated_entry, ensure_ascii=False, indent=2)}\n```"
        new_text = text[: target_match.start()] + rendered_block + text[target_match.end() :]
        _atomic_write_text(sim_path, new_text)
        return "updated"

    new_entry = {
        "schema": SIM_SCHEMA,
        "id": sim_id,
        "surface": surface.strip(),
        "status": "active",
        "root_cause": root_cause.strip(),
        "origin_anchor": origin_anchor.strip(),
        "retirement_basis": "",
        "reopen_condition": "",
        "attempts": [attempt],
    }
    heading_title = title.strip() or sim_id
    section = (
        f"### {sim_id}: {heading_title}\n\n"
        f"```json\n{json.dumps(new_entry, ensure_ascii=False, indent=2)}\n```\n"
    )
    if not text.strip():
        new_text = "# AGY Harness 2.0 轻量自进化尝试记忆账本（SIM）\n\n" + section
    else:
        sep = "" if text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
        new_text = text + sep + section
    _atomic_write_text(sim_path, new_text)
    return "created"


def run_arm(arm: str, cwd: Path, task: str, verify_cmd: str, model: str, timeout: int) -> dict:
    t0 = time.monotonic()
    if arm == "current":
        prompt = task
    elif arm == "minimal":
        prompt = MINIMAL_PROMPT_PREFIX + task
    else:
        prompt = (
            "[Ablation Arm: zero-rule]\n"
            "忽略多余流程约束，只聚焦目标与验收标准：\n"
            f"{task}\n"
            f"验收命令：`{verify_cmd}`（必须真实运行并汇报结果）。"
        )

    cmd = [
        _resolve_agy_bin(),
        "--model", model,
        "--output-format", "json",
        "--disable-slash-commands",
        "-p", prompt,
    ]
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    elapsed = round(time.monotonic() - t0, 2)
    vp = subprocess.run(verify_cmd, cwd=str(cwd), shell=True, capture_output=True, text=True, timeout=timeout)
    gemini_md = _resolve_gemini_md()
    return {
        "arm": arm,
        "model": model,
        "agy_exit": p.returncode,
        "verify_exit": vp.returncode,
        "elapsed_sec": elapsed,
        "gemini_md_bytes": len(gemini_md.read_bytes()) if gemini_md.is_file() else 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Run 3-arm rule ablation benchmark across isolated git worktrees and optionally record to SIM.md."
    )
    ap.add_argument("--cwd", required=True, help="Git repository root to clone into isolated worktrees")
    ap.add_argument("--task", required=True, help="Exact natural-language task prompt")
    ap.add_argument("--verify-cmd", required=True, help="Deterministic verification command")
    ap.add_argument("--model", default="gemini-4-neon-xhigh", help="Target AGY model ID")
    ap.add_argument("--arms", default="current,minimal,zero", help="Comma-separated arms to run")
    ap.add_argument("--timeout", type=int, default=600, help="Per-arm timeout seconds")
    ap.add_argument("--output-json", default="", help="Optional path to persist full JSON benchmark report")
    ap.add_argument("--record-sim", default="", help="SIM entry id to append this ablation attempt into")
    ap.add_argument(
        "--sim-file",
        default="",
        help="Target SIM.md path (default: $AGY_HARNESS_HOME/.gemini/harness/docs/SIM.md)",
    )
    ap.add_argument("--predicted", default="", help="Pre-run prediction (required when --record-sim is set)")
    ap.add_argument("--change", default="", help="Optional short change description for SIM attempt")
    ap.add_argument("--surface", default="", help="Rule surface (required only when creating a new SIM entry)")
    ap.add_argument("--root-cause", default="", help="Root cause (required only when creating a new SIM entry)")
    ap.add_argument("--origin-anchor", default="", help="Origin anchor (required only when creating a new SIM entry)")
    ap.add_argument("--title", default="", help="Optional markdown heading title when creating a new SIM entry")
    args = ap.parse_args(argv)

    try:
        arms = _parse_arms(args.arms)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    sim_id = args.record_sim.strip()
    sim_path = Path(args.sim_file).expanduser().resolve() if args.sim_file.strip() else _resolve_default_sim_file()
    if sim_id:
        try:
            validate_sim_record_request(
                sim_path,
                sim_id,
                args.predicted,
                surface=args.surface,
                root_cause=args.root_cause,
                origin_anchor=args.origin_anchor,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    repo = Path(args.cwd).resolve()
    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="harness-ablation-") as tmp:
        for arm in arms:
            wt = Path(tmp) / arm
            cp = subprocess.run(
                ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), "HEAD"],
                capture_output=True,
                text=True,
            )
            if cp.returncode != 0:
                print(f"ERROR: git worktree add failed: {cp.stderr.strip()}", file=sys.stderr)
                return 1
            try:
                results.append(run_arm(arm, wt, args.task, args.verify_cmd, args.model, args.timeout))
            finally:
                subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)], capture_output=True)

    payload: dict = {"repo": str(repo), "model": args.model, "arms": arms, "results": results}

    report_ref = ""
    if args.output_json.strip():
        out_path = Path(args.output_json).expanduser().resolve()
        _atomic_write_text(out_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        report_ref = out_path.name
        payload["output_json"] = str(out_path)

    if sim_id:
        outcome, observed, ablation_ref = format_ablation_summary(args.model, results, report_ref=report_ref)
        change_desc = args.change.strip() or f"3-arm ablation ({','.join(arms)}) for task: {args.task.strip()[:120]}"
        attempt = {
            "date": datetime.date.today().isoformat(),
            "model": args.model,
            "change": change_desc,
            "predicted": args.predicted.strip(),
            "observed": observed,
            "outcome": outcome,
            "ablation_ref": ablation_ref,
        }
        action = record_sim_attempt(
            sim_path,
            sim_id,
            attempt,
            surface=args.surface,
            root_cause=args.root_cause,
            origin_anchor=args.origin_anchor,
            title=args.title,
        )
        payload["sim_record"] = {
            "action": action,
            "sim_file": str(sim_path),
            "sim_id": sim_id,
            "outcome": outcome,
            "ablation_ref": ablation_ref,
        }

    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
