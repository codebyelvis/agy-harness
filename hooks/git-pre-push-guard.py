#!/usr/bin/env python3
"""Git native pre-push hook engine sharing AGY Harness L0 policy-driven delivery gate logic.

Author: elvis
Invoked by `<repo>/.git/hooks/pre-push <remote_name> <remote_url>` with stdin lines:
  <local_ref> <local_sha> <remote_ref> <remote_sha>
Hardened invariants:
  - No global env bypass (respects only explicit policy `pre_mr_receipt_gate` config).
  - Pure tag exemption applies ONLY when `remote_ref.startswith("refs/tags/")` — NEVER skips
    a tag-source pushing to `refs/heads/*`, and peels annotated tag objects via `^{commit}`.
  - Strips Git hook-injected `GIT_DIR` / `GIT_WORK_TREE` inside shared git helpers so cross-repo
    evidence reconciliation never misattributes commits.
  - Fail-closed on any internal error when `pre_mr_receipt_gate` is enabled.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

ZERO_SHA = "0" * 40


def _load_harness_guard():
    guard_path = Path(__file__).resolve().parent / "harness-guard.py"
    spec = importlib.util.spec_from_file_location("agy_harness_guard_runtime", str(guard_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load harness-guard.py from {guard_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_pre_push_updates(
    repo_cwd: str,
    remote_name: str,
    updates: list[tuple[str, str, str, str]],
    *,
    hg_mod=None,
    policy: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Validate Git pre-push ref updates. Returns (allowed, reason_if_denied)."""
    hg = hg_mod if hg_mod is not None else _load_harness_guard()
    eff_policy = policy if policy is not None else hg.load_policy()
    cfg = hg._parse_pre_mr_gate_cfg(eff_policy)
    if cfg is None:
        return True, ""

    home = hg._resolve_home()
    rc_top, repo_top = hg._run_git_short(repo_cwd, ["rev-parse", "--show-toplevel"])
    if rc_top != 0 or not repo_top:
        return False, "Blocked by git pre-push guard (fail-closed): cannot resolve repository root"

    int_refs = hg._list_repo_integration_refs(repo_cwd, cfg)
    for local_ref, local_sha, remote_ref, remote_sha in updates:
        if not local_sha or local_sha == ZERO_SHA:
            continue  # Remote branch/tag deletion
        # Policy is strictly determined by DESTINATION ref (never skip tag-source -> branch-target).
        if remote_ref.startswith("refs/tags/"):
            continue  # Pure tag destination push

        # Peel annotated tag object or ref to the actual commit SHA being written to branch
        rc_peel, peeled_sha = hg._run_git_short(repo_cwd, ["rev-parse", "--verify", f"{local_sha}^{{commit}}"])
        if rc_peel != 0 or not peeled_sha:
            return False, (
                f"Blocked by git pre-push guard (fail-closed): cannot resolve pushed object {local_sha[:12]} to a commit"
            )
        commit_sha = peeled_sha

        src_branch = hg._normalize_branch_ref(local_ref) if local_ref.startswith("refs/heads/") else ""
        dst_branch = hg._normalize_branch_ref(remote_ref) if remote_ref else src_branch
        pushing_integration = bool(dst_branch and cfg["integration_branch_re"].match(dst_branch))

        resolved_base_ref = ""
        expected_merge_base = ""
        target_branch = ""
        if pushing_integration:
            target_branch = dst_branch
            if remote_sha and remote_sha != ZERO_SHA:
                rc_chk, _ = hg._run_git_short(repo_cwd, ["cat-file", "-e", f"{remote_sha}^{{commit}}"])
                if rc_chk == 0:
                    resolved_base_ref = remote_sha
                    rc_mb, mb = hg._run_git_short(repo_cwd, ["merge-base", remote_sha, commit_sha])
                    if rc_mb == 0 and mb:
                        expected_merge_base = mb
            if not resolved_base_ref:
                for cand in (f"{remote_name}/{dst_branch}", f"origin/{dst_branch}", dst_branch):
                    rc_c, _ = hg._run_git_short(repo_cwd, ["rev-parse", "--verify", cand])
                    if rc_c == 0:
                        resolved_base_ref = cand
                        rc_mb, mb = hg._run_git_short(repo_cwd, ["merge-base", cand, commit_sha])
                        if rc_mb == 0 and mb:
                            expected_merge_base = mb
                        break
        elif int_refs:
            resolved_base_ref, expected_merge_base = hg._select_push_base_ref(repo_cwd, commit_sha, int_refs)
            target_branch = hg._normalize_branch_ref(resolved_base_ref)
        elif remote_sha and remote_sha != ZERO_SHA:
            rc_chk, _ = hg._run_git_short(repo_cwd, ["cat-file", "-e", f"{remote_sha}^{{commit}}"])
            if rc_chk == 0:
                resolved_base_ref = remote_sha
                rc_mb, mb = hg._run_git_short(repo_cwd, ["merge-base", remote_sha, commit_sha])
                if rc_mb == 0 and mb:
                    expected_merge_base = mb
                target_branch = dst_branch

        denied = hg._evaluate_delivery_gate(
            repo_cwd=repo_cwd,
            repo_top=repo_top,
            source_branch=src_branch,
            source_sha=commit_sha,
            target_branch=target_branch,
            resolved_base_ref=resolved_base_ref,
            expected_merge_base=expected_merge_base,
            delivery_kind=f"git pre-push ({local_ref} -> {remote_ref or dst_branch})",
            override_action="git_push",
            cfg=cfg,
            home=home,
            pushing_integration_branch=pushing_integration,
            consume_override=True,
        )
        if denied is not None:
            return False, str(denied.get("reason") or "Blocked by git pre-push guard")
    return True, ""


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    remote_name = args[0] if args else "origin"
    updates: list[tuple[str, str, str, str]] = []
    try:
        raw_lines = sys.stdin.read().splitlines()
        for ln in raw_lines:
            parts = ln.strip().split()
            if len(parts) >= 4:
                updates.append((parts[0], parts[1], parts[2], parts[3]))
        allowed, reason = check_pre_push_updates(os.getcwd(), remote_name, updates)
    except Exception as exc:
        sys.stderr.write(f"Blocked by git pre-push guard (fail-closed): {type(exc).__name__}: {exc}\n")
        return 1
    if not allowed:
        sys.stderr.write(reason.rstrip() + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
