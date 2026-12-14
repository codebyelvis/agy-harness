#!/usr/bin/env python3
"""Three-arm rule ablation runner (Full L1 vs Minimal vs Zero-Rule) for AGY model upgrades.

Author: elvis
Usage:
  python3 scripts/ablation_bench.py \
    --cwd /path/to/repo \
    --task "Fix issue X and pass test Y" \
    --verify-cmd "python3 -m unittest ..." \
    --model gemini-4-neon-xhigh
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

MINIMAL_PROMPT_PREFIX = (
    "[Ablation Arm: minimal]\n"
    "要求：先核实代码证据，在职责边界内根因修复，运行验收命令拿真实退出码与计数，禁编造结果，禁擅自 git 写操作。\n\n"
)


def _resolve_agy_bin() -> str:
    env_bin = (os.environ.get("AGY_BIN") or "").strip()
    if env_bin:
        return env_bin
    found = shutil.which("agy")
    if found:
        return found
    return str(Path.home() / ".local" / "bin" / "agy")


def _resolve_gemini_md() -> Path:
    raw_home = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    home = Path(raw_home).expanduser().resolve() if raw_home else Path.home().resolve()
    return home / ".gemini" / "GEMINI.md"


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


def main() -> int:
    ap = argparse.ArgumentParser(description="Run 3-arm rule ablation benchmark across isolated git worktrees.")
    ap.add_argument("--cwd", required=True, help="Git repository root to clone into isolated worktrees")
    ap.add_argument("--task", required=True, help="Exact natural-language task prompt")
    ap.add_argument("--verify-cmd", required=True, help="Deterministic verification command")
    ap.add_argument("--model", default="gemini-4-neon-xhigh", help="Target AGY model ID")
    ap.add_argument("--arms", default="current,minimal,zero", help="Comma-separated arms to run")
    ap.add_argument("--timeout", type=int, default=600, help="Per-arm timeout seconds")
    args = ap.parse_args()

    repo = Path(args.cwd).resolve()
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    results = []
    with tempfile.TemporaryDirectory(prefix="harness-ablation-") as tmp:
        for arm in arms:
            wt = Path(tmp) / arm
            cp = subprocess.run(
                ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), "HEAD"],
                capture_output=True,
                text=True,
            )
            if cp.returncode != 0:
                raise SystemExit(f"git worktree add failed: {cp.stderr}")
            try:
                results.append(run_arm(arm, wt, args.task, args.verify_cmd, args.model, args.timeout))
            finally:
                subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)], capture_output=True)

    print(json.dumps({"repo": str(repo), "model": args.model, "results": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
