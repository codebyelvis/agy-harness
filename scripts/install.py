#!/usr/bin/env python3
"""Installer & maintenance CLI for AGY Harness 2.0.

Author: elvis
Safely deploys templates, L0 hooks, controlled read-only review sandbox, docs,
and 5 orthogonal core skills into a target home directory (default: $HOME)
without overwriting existing user-customized configs unless --force is passed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CORE_SKILLS = (
    "autoloop",
    "spec-lite",
    "deep-probe",
    "deep-research",
    "handoff-new-window",
)
SHARED_SKILLS = ("deep-research",)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ensure_executable(path: Path, dry_run: bool) -> None:
    if dry_run or not path.exists() or path.is_symlink():
        return
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _deploy_file(
    src: Path,
    dst: Path,
    *,
    mode: str,
    overwrite: bool,
    executable: bool = False,
    dry_run: bool = False,
    actions: list[str],
) -> None:
    if dst.exists() and not dst.is_symlink() and src.exists():
        try:
            if os.path.samefile(src, dst):
                if executable:
                    _ensure_executable(dst, dry_run=dry_run)
                actions.append(f"SKIP (same path): {dst}")
                return
        except OSError:
            pass
    if dst.exists() or dst.is_symlink():
        if not overwrite:
            actions.append(f"SKIP (exists): {dst}")
            return
        if not dry_run:
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            else:
                dst.unlink()
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if mode == "symlink":
            dst.symlink_to(src.resolve())
        else:
            shutil.copy2(src, dst)
        if executable:
            _ensure_executable(dst, dry_run=False)
    verb = "SYMLINK" if mode == "symlink" else "COPY"
    actions.append(f"{verb}: {dst} <- {src}")


def _deploy_dir_link(
    src: Path,
    dst: Path,
    *,
    mode: str,
    overwrite: bool,
    dry_run: bool,
    actions: list[str],
) -> None:
    if dst.exists() and not dst.is_symlink() and src.exists():
        try:
            if os.path.samefile(src, dst):
                actions.append(f"SKIP (same path): {dst}")
                return
        except OSError:
            pass
    if dst.exists() or dst.is_symlink():
        if not overwrite:
            actions.append(f"SKIP (exists): {dst}")
            return
        if not dry_run:
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            else:
                dst.unlink()
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if mode == "symlink":
            dst.symlink_to(src.resolve())
        else:
            shutil.copytree(src, dst)
    verb = "SYMLINK_DIR" if mode == "symlink" else "COPY_DIR"
    actions.append(f"{verb}: {dst} <- {src}")


def _merge_hooks_json(home: Path, *, dry_run: bool, actions: list[str]) -> None:
    hooks_path = home / ".gemini" / "config" / "hooks.json"
    existing: dict = {}
    if hooks_path.is_file():
        try:
            parsed = json.loads(hooks_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                existing = parsed
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid existing hooks.json at {hooks_path}: {exc}") from exc

    rr_guard = str(home / ".gemini" / "config" / "hooks" / "readonly-review-guard.sh")
    hg_guard = str(home / ".gemini" / "harness" / "hooks" / "harness-guard.py")
    desired = {
        "readonly-review-guard": {
            "enabled": True,
            "PreToolUse": [
                {
                    "hooks": [{"command": rr_guard, "timeout": 10, "type": "command"}],
                    "matcher": "*",
                }
            ],
        },
        "harness-guard": {
            "enabled": True,
            "PreToolUse": [
                {
                    "hooks": [{"command": hg_guard, "timeout": 5, "type": "command"}],
                    "matcher": "*",
                }
            ],
        },
    }
    merged = dict(existing)
    merged.update(desired)
    if not dry_run:
        hooks_path.parent.mkdir(parents=True, exist_ok=True)
        hooks_path.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    actions.append(f"MERGE_HOOKS: {hooks_path} (readonly-review-guard + harness-guard)")


def refresh_pins(
    home: Path, *, dry_run: bool, update_repo_pins: bool = False, actions: list[str]
) -> None:
    launcher = home / ".gemini" / "antigravity-cli" / "bin" / "agy-readonly-review"
    targets = {
        "agent": home / ".gemini" / "config" / "agents" / "readonly-reviewer.md",
        "settings": home / ".gemini" / "antigravity-cli" / "readonly-review-settings.json",
        "guard": home / ".gemini" / "config" / "hooks" / "readonly-review-guard.sh",
    }
    for key, path in targets.items():
        if not path.is_file():
            raise SystemExit(f"Cannot refresh pins; missing {key} file: {path}")
    if not launcher.is_file():
        raise SystemExit(f"Cannot refresh pins; missing launcher: {launcher}")

    digests = {k: sha256_file(p) for k, p in targets.items()}
    text = launcher.read_text(encoding="utf-8")
    block = (
        "PINNED_SHA256 = {\n"
        f'    "agent": "{digests["agent"]}",\n'
        f'    "settings": "{digests["settings"]}",\n'
        f'    "guard": "{digests["guard"]}",\n'
        "}"
    )
    updated, count = re.subn(r"PINNED_SHA256\s*=\s*\{[^}]*\}", block, text, count=1)
    if count != 1:
        raise SystemExit(f"Could not locate PINNED_SHA256 block in {launcher}")
    materialized = False
    if not dry_run:
        if launcher.is_symlink() and not update_repo_pins:
            # Detach symlink and write an isolated executable copy so repo source & other homes stay clean.
            launcher.unlink()
            launcher.write_text(updated, encoding="utf-8")
            _ensure_executable(launcher, dry_run=False)
            materialized = True
        else:
            target_file = launcher.resolve() if launcher.is_symlink() else launcher
            target_file.write_text(updated, encoding="utf-8")
            _ensure_executable(target_file, dry_run=False)
    note = " [detached copy]" if materialized else ""
    actions.append(f"REFRESH_PINS{note}: {launcher} ({', '.join(f'{k}={v[:10]}' for k, v in digests.items())})")


def install(args: argparse.Namespace) -> list[str]:
    home = Path(args.home).expanduser().resolve()
    mode = args.mode
    dry_run = bool(args.dry_run)
    force = bool(args.force)
    actions: list[str] = []

    if args.refresh_pins:
        refresh_pins(
            home,
            dry_run=dry_run,
            update_repo_pins=bool(getattr(args, "update_repo_pins", False)),
            actions=actions,
        )
        return actions

    # 1. User-editable configs & templates (never overwrite existing unless --force)
    _deploy_file(
        REPO_ROOT / "templates" / "GEMINI.md",
        home / ".gemini" / "GEMINI.md",
        mode="copy",
        overwrite=force,
        dry_run=dry_run,
        actions=actions,
    )
    _deploy_file(
        REPO_ROOT / "templates" / "AGENTS.md",
        home / ".gemini" / "config" / "AGENTS.md",
        mode="copy",
        overwrite=force,
        dry_run=dry_run,
        actions=actions,
    )
    _deploy_file(
        REPO_ROOT / "config" / "models.json",
        home / ".gemini" / "harness" / "config" / "models.json",
        mode="copy",
        overwrite=force,
        dry_run=dry_run,
        actions=actions,
    )
    _deploy_file(
        REPO_ROOT / "docs" / "SIM.md",
        home / ".gemini" / "harness" / "docs" / "SIM.md",
        mode="copy",
        overwrite=force,
        dry_run=dry_run,
        actions=actions,
    )
    if args.with_policy:
        _deploy_file(
            REPO_ROOT / "config" / "harness-policy.example.json",
            home / ".gemini" / "harness" / "config" / "harness-policy.json",
            mode="copy",
            overwrite=force,
            dry_run=dry_run,
            actions=actions,
        )

    # 2. Managed runtime components (L0 hooks, read-only review sandbox, docs, scripts)
    managed_files = [
        (REPO_ROOT / "agents" / "readonly-reviewer.md", home / ".gemini" / "config" / "agents" / "readonly-reviewer.md", False),
        (REPO_ROOT / "config" / "readonly-review-settings.json", home / ".gemini" / "antigravity-cli" / "readonly-review-settings.json", False),
        (REPO_ROOT / "hooks" / "readonly-review-guard.sh", home / ".gemini" / "config" / "hooks" / "readonly-review-guard.sh", True),
        (REPO_ROOT / "bin" / "agy-readonly-review", home / ".gemini" / "antigravity-cli" / "bin" / "agy-readonly-review", True),
        (REPO_ROOT / "hooks" / "harness-guard.py", home / ".gemini" / "harness" / "hooks" / "harness-guard.py", True),
        (REPO_ROOT / "docs" / "rules-reference.md", home / ".gemini" / "harness" / "docs" / "rules-reference.md", False),
        (REPO_ROOT / "docs" / "architecture.md", home / ".gemini" / "harness" / "docs" / "architecture.md", False),
        (REPO_ROOT / "scripts" / "check_harness.py", home / ".gemini" / "harness" / "scripts" / "check_harness.py", True),
        (REPO_ROOT / "scripts" / "ablation_bench.py", home / ".gemini" / "harness" / "scripts" / "ablation_bench.py", True),
    ]
    for src, dst, is_exec in managed_files:
        _deploy_file(
            src,
            dst,
            mode=mode,
            overwrite=True,
            executable=is_exec,
            dry_run=dry_run,
            actions=actions,
        )

    # 3. Core skills into harness store + AGY discovery roots
    harness_skills = home / ".gemini" / "harness" / "skills"
    agy_skill_roots = (
        home / ".gemini" / "config" / "skills",
        home / ".gemini" / "antigravity-cli" / "skills",
    )
    for skill in CORE_SKILLS:
        src_dir = REPO_ROOT / "skills" / skill
        store_dir = harness_skills / skill
        _deploy_dir_link(src_dir, store_dir, mode=mode, overwrite=True, dry_run=dry_run, actions=actions)
        for root in agy_skill_roots:
            _deploy_dir_link(
                store_dir if not dry_run else src_dir,
                root / skill,
                mode="symlink",
                overwrite=True,
                dry_run=dry_run,
                actions=actions,
            )

    if args.link_agents_shared:
        shared_root = home / ".agents" / "skills"
        for skill in SHARED_SKILLS:
            store_dir = harness_skills / skill
            _deploy_dir_link(
                store_dir if not dry_run else (REPO_ROOT / "skills" / skill),
                shared_root / skill,
                mode="symlink",
                overwrite=True,
                dry_run=dry_run,
                actions=actions,
            )

    # 4. Merge L0 hooks cleanly into hooks.json
    _merge_hooks_json(home, dry_run=dry_run, actions=actions)

    return actions


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install or update AGY Harness 2.0 safely into a home directory.")
    ap.add_argument("--home", default=str(Path.home()), help="Target home directory (default: current $HOME)")
    ap.add_argument(
        "--mode",
        choices=("symlink", "copy"),
        default="symlink",
        help="How managed runtime files/skills are deployed (default: symlink)",
    )
    ap.add_argument("--force", action="store_true", help="Overwrite existing GEMINI.md / AGENTS.md / models.json / policy")
    ap.add_argument("--with-policy", action="store_true", help="Copy harness-policy.example.json to harness-policy.json")
    ap.add_argument(
        "--link-agents-shared",
        action="store_true",
        help="Also mount portable non-harness skills (deep-research) into ~/.agents/skills",
    )
    ap.add_argument(
        "--refresh-pins",
        action="store_true",
        help="Recalculate and update PINNED_SHA256 in installed agy-readonly-review (detaches symlink into local copy)",
    )
    ap.add_argument(
        "--update-repo-pins",
        action="store_true",
        help="When combined with --refresh-pins, allow writing through symlink into repository bin/agy-readonly-review",
    )
    ap.add_argument("--dry-run", action="store_true", help="Show planned operations without writing files")
    args = ap.parse_args(argv)

    actions = install(args)
    prefix = "[DRY-RUN] " if args.dry_run else ""
    for line in actions:
        print(f"{prefix}{line}")
    print(f"{prefix}INSTALL_DONE: {len(actions)} operation(s) targeting {Path(args.home).expanduser().resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
