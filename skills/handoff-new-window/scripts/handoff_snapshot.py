#!/usr/bin/env python3
"""Deterministic single-ledger snapshot, verify, and atomic latest pointer helper.

Author: elvis
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any

SNAPSHOT_OPEN_RE = re.compile(r"<!--\s*handoff-snapshot:([^\s>]+)\s*-->")
SNAPSHOT_CLOSE_RE = re.compile(r"<!--\s*/handoff-snapshot\s*-->")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
HEX_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$", re.IGNORECASE)
NON_EXISTENT = "non-existent"
EXTERNAL_GIT_TAGS = frozenset({"external", "vault"})


def _strip_md_cell(cell: str) -> str:
    s = cell.strip()
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        s = s[1:-1].strip()
    return s


def _split_md_row(line: str) -> list[str]:
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    return [c.strip() for c in text.split("|")]


def _is_sep_row(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c.strip()) for c in cells)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _probe_file_state(path: Path) -> tuple[str, str]:
    """Return (kind, value) distinguishing confirmed missing vs unreadable/dir errors."""
    try:
        if path.is_symlink() and not path.exists():
            # Distinguish broken symlink from missing file.
            return "error", f"broken symlink: {path}"
        if not path.exists():
            # Confirm parent is readable so permission errors are never misreported as missing.
            parent = path.parent
            while not parent.exists() and parent != parent.parent:
                parent = parent.parent
            if parent.exists() and not os.access(str(parent), os.X_OK):
                return "error", f"permission denied inspecting parent: {parent}"
            return "missing", NON_EXISTENT
        if path.is_dir():
            return "error", f"path is a directory, not a regular file: {path}"
        digest = _sha256_file(path)
        return "sha256", digest
    except PermissionError as exc:
        return "error", f"permission denied: {exc}"
    except IsADirectoryError as exc:
        return "error", f"is a directory: {exc}"
    except OSError as exc:
        return "error", f"os error: {exc}"


def _git_batch_info(repo: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Run two batched git --no-optional-locks calls per repository."""
    if not repo.is_dir():
        return None, f"repo directory missing: {repo}"
    try:
        br = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if br.returncode != 0:
            err = (br.stderr or br.stdout).strip()
            return None, f"git rev-parse branch failed: {err}"
        hd = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if hd.returncode != 0:
            err = (hd.stderr or hd.stdout).strip()
            return None, f"git rev-parse HEAD failed: {err}"
        branch, head = br.stdout.strip(), hd.stdout.strip()
        if not branch or not head:
            return None, f"unexpected git rev-parse output for {repo}"

        st = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), "status", "--porcelain=v1", "-z", "-uall"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if st.returncode != 0:
            err = (st.stderr or st.stdout).strip()
            return None, f"git status failed: {err}"
        dirty: dict[str, str] = {}
        tokens = st.stdout.split("\0")
        idx = 0
        while idx < len(tokens):
            entry = tokens[idx]
            idx += 1
            if len(entry) < 4:
                continue
            raw_xy = entry[:2]
            code = raw_xy.strip() or "M"
            rel = entry[3:]
            if "R" in raw_xy or "C" in raw_xy:
                # In -z mode, rename/copy is followed by the original path token.
                idx += 1
            dirty[rel] = code
        status_label = "clean" if not dirty else f"dirty ({len(dirty)})"
        return {
            "repo": str(repo),
            "branch": branch,
            "head": head,
            "dirty": dirty,
            "status_label": status_label,
        }, None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"git error: {exc}"


def _resolve_within(path: Path, root: Path) -> bool:
    """Return True if path resolves inside root (catches symlink escapes)."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_path = path.resolve(strict=False)
        resolved_path.relative_to(resolved_root)
        return True
    except ValueError:
        return False


def _match_lexical_repo(path: Path, repos: list[Path]) -> Path | None:
    best: Path | None = None
    best_len = -1
    p_str = os.path.normpath(str(path))
    p_parent_res = os.path.normpath(str(path.parent.resolve(strict=False)) + "/" + path.name)
    for r in repos:
        candidates = (os.path.normpath(str(r)), os.path.normpath(str(r.resolve(strict=False))))
        for r_str in candidates:
            for cand_p in (p_str, p_parent_res):
                if cand_p == r_str or cand_p.startswith(r_str.rstrip("/") + "/"):
                    if len(r_str) > best_len:
                        best = r
                        best_len = len(r_str)
    return best


def _find_enclosing_git_root(path: Path) -> Path | None:
    cur = path if path.is_dir() else path.parent
    while True:
        if (cur / ".git").exists():
            return cur
        if cur == cur.parent:
            return None
        cur = cur.parent


def cmd_snapshot(args: argparse.Namespace) -> int:
    repo_paths = [Path(os.path.abspath(os.path.expanduser(r))) for r in (args.repo or [])]
    writable_paths = [Path(os.path.abspath(os.path.expanduser(w))) for w in (args.writable or [])]
    if not repo_paths and not writable_paths:
        print("INVALID: pass at least one --repo or --writable", file=sys.stderr)
        return 2

    repos_info: list[dict[str, Any]] = []
    seen_repos: set[str] = set()
    for rp in repo_paths:
        key = os.path.normpath(str(rp))
        if key in seen_repos:
            print(f"INVALID: duplicate --repo path: {rp}", file=sys.stderr)
            return 2
        seen_repos.add(key)
        info, err = _git_batch_info(rp)
        if err or info is None:
            print(f"INVALID: {err}", file=sys.stderr)
            return 2
        repos_info.append(info)

    writable_rows: list[dict[str, str]] = []
    seen_writable: set[str] = set()
    declared_rel_by_repo: dict[str, set[str]] = {r["repo"]: set() for r in repos_info}

    for wp in writable_paths:
        wkey = os.path.normpath(str(wp))
        if wkey in seen_writable:
            print(f"INVALID: duplicate --writable path: {wp}", file=sys.stderr)
            return 2
        seen_writable.add(wkey)

        lex_repo = _match_lexical_repo(wp, repo_paths)
        if lex_repo is not None:
            if not _resolve_within(wp, lex_repo):
                print(
                    f"INVALID: writable path escapes declared worktree via symlink: {wp}",
                    file=sys.stderr,
                )
                return 2
            repo_entry = next(r for r in repos_info if r["repo"] == str(lex_repo))
            rel = os.path.relpath(str(wp.resolve(strict=False)), str(lex_repo.resolve(strict=False)))
            declared_rel_by_repo[repo_entry["repo"]].add(rel)
            git_status = repo_entry["dirty"].get(rel, "clean")
        else:
            enclosing = _find_enclosing_git_root(wp)
            if enclosing is not None and not _resolve_within(wp, enclosing):
                print(
                    f"INVALID: writable path escapes enclosing repo via symlink: {wp}",
                    file=sys.stderr,
                )
                return 2
            git_status = "external"

        kind, val = _probe_file_state(wp)
        if kind == "error":
            print(f"INVALID: {wp}: {val}", file=sys.stderr)
            return 2
        if kind == "missing" and git_status == "clean":
            git_status = NON_EXISTENT
        writable_rows.append(
            {
                "path": str(wp),
                "git": git_status,
                "sha256": val,
                "intent": "<fill-intent>",
            }
        )

    undeclared_dirty: list[dict[str, str]] = []
    for r in repos_info:
        declared = declared_rel_by_repo[r["repo"]]
        for rel, code in sorted(r["dirty"].items()):
            if rel not in declared:
                undeclared_dirty.append(
                    {
                        "repo": r["repo"],
                        "path": str(Path(r["repo"]) / rel),
                        "git": code,
                        "basis": "归属未知，严禁触碰",
                    }
                )

    if args.json:
        print(
            json.dumps(
                {
                    "version": "v1",
                    "repos": [
                        {k: r[k] for k in ("repo", "branch", "head", "status_label")}
                        for r in repos_info
                    ],
                    "writable": writable_rows,
                    "undeclared_dirty_avoid": undeclared_dirty,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    lines: list[str] = ["<!-- handoff-snapshot:v1 -->"]
    if repos_info:
        lines.extend(
            [
                "",
                "| Worktree | Branch | HEAD | Status |",
                "| --- | --- | --- | --- |",
            ]
        )
        for r in repos_info:
            lines.append(f"| `{r['repo']}` | `{r['branch']}` | `{r['head']}` | {r['status_label']} |")
    if writable_rows:
        lines.extend(
            [
                "",
                "| Writable | Git | SHA-256 | Intent |",
                "| --- | --- | --- | --- |",
            ]
        )
        for w in writable_rows:
            lines.append(f"| `{w['path']}` | {w['git']} | `{w['sha256']}` | {w['intent']} |")
    lines.extend(["", "<!-- /handoff-snapshot -->"])

    if undeclared_dirty:
        lines.extend(
            [
                "",
                "### 未声明脏文件（默认避让，请人工核对归属）",
                "| Path | Git | 归属依据 |",
                "| --- | --- | --- |",
            ]
        )
        for item in undeclared_dirty:
            lines.append(f"| `{item['path']}` | {item['git']} | {item['basis']} |")

    print("\n".join(lines))
    return 0


def _extract_tables(md_text: str) -> list[tuple[list[str], list[list[str]]]]:
    lines = md_text.splitlines()
    tables: list[tuple[list[str], list[list[str]]]] = []
    i = 0
    while i < len(lines):
        if "|" in lines[i] and i + 1 < len(lines) and "|" in lines[i + 1]:
            hdr = _split_md_row(lines[i])
            sep = _split_md_row(lines[i + 1])
            if len(hdr) >= 3 and len(sep) == len(hdr) and _is_sep_row(sep):
                rows: list[list[str]] = []
                j = i + 2
                while j < len(lines) and lines[j].strip().startswith("|"):
                    row = _split_md_row(lines[j])
                    rows.append(row)
                    j += 1
                tables.append((hdr, rows))
                i = j
                continue
        i += 1
    return tables


def _parse_v1_snapshot(text: str) -> tuple[dict[str, Any] | None, str | None]:
    opens = list(SNAPSHOT_OPEN_RE.finditer(text))
    closes = list(SNAPSHOT_CLOSE_RE.finditer(text))
    if len(opens) != 1 or len(closes) != 1:
        return None, f"expected exactly 1 open/close snapshot marker pair, got {len(opens)}/{len(closes)}"
    open_m, close_m = opens[0], closes[0]
    if close_m.start() <= open_m.end():
        return None, "closing snapshot marker appears before opening marker"
    version = open_m.group(1).strip()
    if version != "v1":
        return None, f"unsupported snapshot version: {version!r}"

    body = text[open_m.end() : close_m.start()]
    tables = _extract_tables(body)
    if not tables:
        return None, "snapshot block contains no valid Markdown tables"

    repos: list[dict[str, str]] = []
    writable: list[dict[str, str]] = []
    seen_repos: set[str] = set()
    seen_writable: set[str] = set()

    for hdr, rows in tables:
        cols = [c.strip().lower() for c in hdr]
        if cols[:4] == ["worktree", "branch", "head", "status"]:
            for r in rows:
                if len(r) != len(hdr):
                    return None, f"corrupted Worktree row column count: {r}"
                wt = _strip_md_cell(r[0])
                br = _strip_md_cell(r[1])
                hd = _strip_md_cell(r[2])
                if not wt.startswith("/") or not br or not HEX_COMMIT_RE.fullmatch(hd):
                    return None, f"invalid Worktree entry: {r}"
                norm = os.path.normpath(wt)
                if norm in seen_repos:
                    return None, f"duplicate Worktree path: {wt}"
                seen_repos.add(norm)
                repos.append({"repo": wt, "branch": br, "head": hd.lower(), "status": _strip_md_cell(r[3])})
        elif cols[:4] == ["writable", "git", "sha-256", "intent"]:
            for r in rows:
                if len(r) != len(hdr):
                    return None, f"corrupted Writable row column count: {r}"
                wp = _strip_md_cell(r[0])
                git_tag = _strip_md_cell(r[1])
                sha = _strip_md_cell(r[2]).lower()
                if not wp.startswith("/") or (sha != NON_EXISTENT and not HEX_SHA256_RE.fullmatch(sha)):
                    return None, f"invalid Writable entry: {r}"
                norm = os.path.normpath(wp)
                if norm in seen_writable:
                    return None, f"duplicate Writable path: {wp}"
                seen_writable.add(norm)
                writable.append({"path": wp, "git": git_tag, "sha256": sha, "intent": r[3].strip()})
        else:
            return None, f"unexpected table header in snapshot v1 block: {hdr}"

    if not repos and not writable:
        return None, "snapshot v1 block parsed 0 worktrees and 0 writable files"
    return {"format": "v1", "repos": repos, "avoid_repos": [], "writable": writable}, None


def _parse_legacy_snapshot(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Explicit narrow compatibility parser for known historical GL-604-style Markdown tables."""
    tables = _extract_tables(text)
    repos: list[dict[str, str]] = []
    avoid_repos: list[dict[str, str]] = []
    writable: list[dict[str, str]] = []
    seen_repos: set[str] = set()
    seen_writable: set[str] = set()

    for hdr, rows in tables:
        norm_hdr = [c.strip().lower() for c in hdr]
        # Known legacy worktree table:
        # 工单 / MR | Worktree 绝对路径 | 分支 | HEAD（完整 SHA） | 工作区状态
        if (
            len(norm_hdr) >= 5
            and "worktree 绝对路径" in norm_hdr[1]
            and norm_hdr[2] == "分支"
            and norm_hdr[3].startswith("head")
        ):
            for r in rows:
                if len(r) < 5:
                    return None, f"corrupted legacy Worktree row column count: {r}"
                label = _strip_md_cell(r[0])
                wt = _strip_md_cell(r[1])
                br = _strip_md_cell(r[2])
                hd = _strip_md_cell(r[3]).lower()
                if not wt.startswith("/") or not br or not HEX_COMMIT_RE.fullmatch(hd):
                    return None, f"invalid legacy Worktree entry: {r}"
                if "避让" in label:
                    avoid_repos.append({"repo": wt, "branch": br, "head": hd, "label": label})
                    continue
                norm = os.path.normpath(wt)
                if norm in seen_repos:
                    return None, f"duplicate legacy Worktree path: {wt}"
                seen_repos.add(norm)
                repos.append({"repo": wt, "branch": br, "head": hd, "status": _strip_md_cell(r[4])})
            continue

        # Known legacy writable table:
        # 绝对路径 | Git 状态 | SHA-256 | 计划改动
        if (
            len(norm_hdr) >= 4
            and norm_hdr[0] in ("绝对路径", "文件路径", "路径")
            and norm_hdr[1] in ("git 状态", "状态")
            and norm_hdr[2].startswith(("sha-256", "交接时 sha-256"))
        ):
            for r in rows:
                if len(r) < 4:
                    return None, f"corrupted legacy Writable row column count: {r}"
                wp = _strip_md_cell(r[0])
                git_tag = _strip_md_cell(r[1])
                sha = _strip_md_cell(r[2]).lower()
                if not wp.startswith("/") or (sha != NON_EXISTENT and not HEX_SHA256_RE.fullmatch(sha)):
                    return None, f"invalid legacy Writable entry: {r}"
                norm = os.path.normpath(wp)
                if norm in seen_writable:
                    return None, f"duplicate legacy Writable path: {wp}"
                seen_writable.add(norm)
                writable.append({"path": wp, "git": git_tag, "sha256": sha, "intent": r[3].strip()})

    if not repos and not writable:
        return None, "no handoff-snapshot:v1 block or recognized legacy tables found (0 entries)"
    return {
        "format": "legacy",
        "repos": repos,
        "avoid_repos": avoid_repos,
        "writable": writable,
    }, None


def verify_handoff_file(handoff_path: Path) -> tuple[int, dict[str, Any]]:
    """Verify a HANDOFF.md snapshot with layered repo/file drift freezing."""
    if not handoff_path.is_file():
        return 2, {"status": "INVALID", "error": f"handoff file not found: {handoff_path}"}
    try:
        text = handoff_path.read_text(encoding="utf-8")
    except OSError as exc:
        return 2, {"status": "INVALID", "error": f"cannot read handoff file: {exc}"}

    if SNAPSHOT_OPEN_RE.search(text) or SNAPSHOT_CLOSE_RE.search(text):
        parsed, err = _parse_v1_snapshot(text)
    else:
        parsed, err = _parse_legacy_snapshot(text)
    if err or parsed is None:
        return 2, {"status": "INVALID", "error": err or "parse failed"}

    declared_repos = [Path(r["repo"]) for r in parsed["repos"]]
    repo_results: list[dict[str, Any]] = []
    drifted_repos: set[str] = set()
    declared_rel_by_repo: dict[str, set[str]] = {r["repo"]: set() for r in parsed["repos"]}
    live_dirty_by_repo: dict[str, dict[str, str]] = {}

    for r in parsed["repos"]:
        rp = Path(r["repo"])
        info, git_err = _git_batch_info(rp)
        if git_err or info is None:
            drifted_repos.add(r["repo"])
            repo_results.append(
                {
                    "repo": r["repo"],
                    "status": "DRIFT",
                    "freeze_scope": "repo",
                    "reason": git_err or "repo unavailable",
                    "expected_branch": r["branch"],
                    "expected_head": r["head"],
                }
            )
            continue
        live_dirty_by_repo[r["repo"]] = info["dirty"]
        reasons: list[str] = []
        if info["branch"] != r["branch"]:
            reasons.append(f"branch expected={r['branch']} actual={info['branch']}")
        actual_head = info["head"].lower()
        if actual_head != r["head"] and not actual_head.startswith(r["head"]):
            reasons.append(f"head expected={r['head']} actual={actual_head}")
        if reasons:
            drifted_repos.add(r["repo"])
            repo_results.append(
                {
                    "repo": r["repo"],
                    "status": "DRIFT",
                    "freeze_scope": "repo",
                    "reason": "; ".join(reasons),
                    "expected_branch": r["branch"],
                    "actual_branch": info["branch"],
                    "expected_head": r["head"],
                    "actual_head": actual_head,
                }
            )
        else:
            repo_results.append(
                {
                    "repo": r["repo"],
                    "status": "OK",
                    "freeze_scope": "none",
                    "branch": info["branch"],
                    "head": actual_head,
                }
            )

    file_results: list[dict[str, Any]] = []
    has_invalid_file = False
    has_drift = bool(drifted_repos)

    for w in parsed["writable"]:
        wp = Path(w["path"])
        git_tag = (w.get("git") or "").strip().lower()
        lex_repo = _match_lexical_repo(wp, declared_repos)

        if lex_repo is not None:
            if not _resolve_within(wp, lex_repo):
                has_invalid_file = True
                file_results.append(
                    {
                        "path": w["path"],
                        "status": "INVALID",
                        "writable_allowed": False,
                        "freeze_scope": "all",
                        "reason": f"symlink escapes declared worktree {lex_repo}",
                    }
                )
                continue
            declared_rel_by_repo[str(lex_repo)].add(
                os.path.relpath(str(wp.resolve(strict=False)), str(lex_repo.resolve(strict=False)))
            )
        elif git_tag not in EXTERNAL_GIT_TAGS:
            # Non-external/vault files must belong to a declared worktree.
            has_invalid_file = True
            file_results.append(
                {
                    "path": w["path"],
                    "status": "INVALID",
                    "writable_allowed": False,
                    "freeze_scope": "all",
                    "reason": "writable path is outside all declared worktrees and not tagged external/vault",
                }
            )
            continue
        else:
            # For external/vault files, still reject broken or unreadable targets below.
            pass

        kind, actual_val = _probe_file_state(wp)
        if kind == "error":
            has_invalid_file = True
            file_results.append(
                {
                    "path": w["path"],
                    "status": "INVALID",
                    "writable_allowed": False,
                    "freeze_scope": "all",
                    "reason": actual_val,
                }
            )
            continue

        if lex_repo is not None and str(lex_repo) in drifted_repos:
            file_results.append(
                {
                    "path": w["path"],
                    "status": "BLOCKED_BY_REPO_DRIFT",
                    "writable_allowed": False,
                    "freeze_scope": "repo",
                    "repo": str(lex_repo),
                    "expected": w["sha256"],
                    "actual": actual_val,
                }
            )
            continue

        if actual_val.lower() != w["sha256"]:
            has_drift = True
            file_results.append(
                {
                    "path": w["path"],
                    "status": "DRIFT",
                    "writable_allowed": False,
                    "freeze_scope": "file",
                    "expected": w["sha256"],
                    "actual": actual_val,
                }
            )
        else:
            file_results.append(
                {
                    "path": w["path"],
                    "status": "OK",
                    "writable_allowed": True,
                    "freeze_scope": "none",
                    "sha256": actual_val,
                }
            )

    undeclared_dirty_avoid: list[dict[str, str]] = []
    for repo_str, dirty_map in live_dirty_by_repo.items():
        declared = declared_rel_by_repo.get(repo_str, set())
        for rel, code in sorted(dirty_map.items()):
            if rel not in declared:
                undeclared_dirty_avoid.append(
                    {"repo": repo_str, "path": str(Path(repo_str) / rel), "git": code}
                )

    if has_invalid_file:
        overall = "INVALID"
        rc = 2
        for item in file_results:
            item["writable_allowed"] = False
            item["freeze_scope"] = "all"
    elif has_drift:
        overall = "DRIFT"
        rc = 1
    else:
        overall = "PASS"
        rc = 0

    return rc, {
        "status": overall,
        "format": parsed["format"],
        "repos": repo_results,
        "avoid_repos": parsed["avoid_repos"],
        "files": file_results,
        "undeclared_dirty_avoid": undeclared_dirty_avoid,
    }


def cmd_verify(args: argparse.Namespace) -> int:
    rc, report = verify_handoff_file(Path(args.handoff_file).expanduser())
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return rc

    status = report["status"]
    if status == "INVALID" and "error" in report:
        print(f"SNAPSHOT_VERIFY: INVALID — {report['error']}")
        return rc

    repos = report["repos"]
    files = report["files"]
    print(
        f"SNAPSHOT_VERIFY: {status} (format={report['format']}, repos={len(repos)}, files={len(files)})"
    )
    for r in repos:
        if r["status"] == "OK":
            print(f"  [REPO OK] {r['repo']} ({r['branch']} @ {r['head'][:9]})")
        else:
            print(f"  [REPO {r['status']}] {r['repo']} — freeze={r['freeze_scope']} ({r['reason']})")
    for f in files:
        if f["status"] == "OK":
            print(f"  [FILE OK] {f['path']} (writable_allowed=true)")
        else:
            detail = f.get("reason") or f"expected={f.get('expected')} actual={f.get('actual')}"
            print(
                f"  [FILE {f['status']}] {f['path']} "
                f"(writable_allowed=false, freeze={f['freeze_scope']}; {detail})"
            )
    if report.get("undeclared_dirty_avoid"):
        print("  [AVOID UNDECLARED DIRTY]:")
        for item in report["undeclared_dirty_avoid"]:
            print(f"    - {item['path']} ({item['git']})")
    return rc


def allocate_handoff_path(handoffs_dir: Path, topic: str) -> Path:
    """Allocate a collision-free timestamped handoff path."""
    handoffs_dir.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", topic.strip()).strip("-").lower() or "handoff"
    stamp = datetime.datetime.now().strftime("%Y-%m-%d-%H%M")
    candidate = handoffs_dir / f"{stamp}-{slug}.md"
    if not candidate.exists():
        return candidate
    for _ in range(16):
        suffix = secrets.token_hex(2)
        alt = handoffs_dir / f"{stamp}-{slug}-{suffix}.md"
        if not alt.exists():
            return alt
    raise RuntimeError(f"Could not allocate unique handoff path in {handoffs_dir}")


def atomic_link_latest(target_file: Path, handoffs_dir: Path | None = None) -> Path:
    """Atomically point <handoffs_dir>/latest.md to target_file via temp symlink + os.replace."""
    resolved_target = target_file.expanduser().resolve()
    if not resolved_target.is_file():
        raise FileNotFoundError(f"Target handoff file does not exist: {resolved_target}")
    dest_dir = handoffs_dir.expanduser().resolve() if handoffs_dir else resolved_target.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    latest_path = dest_dir / "latest.md"
    tmp_link = dest_dir / f".latest.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        os.symlink(str(resolved_target), str(tmp_link))
        os.replace(str(tmp_link), str(latest_path))
    except Exception:
        if tmp_link.exists() or tmp_link.is_symlink():
            tmp_link.unlink()
        raise
    return latest_path


def cmd_link_latest(args: argparse.Namespace) -> int:
    try:
        latest = atomic_link_latest(
            Path(args.target_file),
            Path(args.dir) if args.dir else None,
        )
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"LATEST_LINK: {latest} -> {os.readlink(latest)}")
    return 0


def cmd_allocate_path(args: argparse.Namespace) -> int:
    try:
        path = allocate_handoff_path(Path(args.dir).expanduser().resolve(), args.topic)
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(str(path))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Single-ledger handoff snapshot generator, strict verifier, and atomic latest pointer."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Emit <!-- handoff-snapshot:v1 --> Markdown tables.")
    p_snap.add_argument("--repo", action="append", default=[], help="Repository or worktree path")
    p_snap.add_argument("--writable", action="append", default=[], help="Transferred writable file path")
    p_snap.add_argument("--json", action="store_true", help="Output structured JSON")
    p_snap.set_defaults(func=cmd_snapshot)

    p_ver = sub.add_parser("verify", help="Verify snapshot block or known legacy tables in HANDOFF.md.")
    p_ver.add_argument("handoff_file", help="Path to HANDOFF.md")
    p_ver.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ver.set_defaults(func=cmd_verify)

    p_link = sub.add_parser("link-latest", help="Atomically symlink latest.md to target handoff file.")
    p_link.add_argument("target_file", help="Existing handoff Markdown file")
    p_link.add_argument("--dir", default=None, help="Directory holding latest.md (default: target parent)")
    p_link.set_defaults(func=cmd_link_latest)

    p_alloc = sub.add_parser("allocate-path", help="Allocate a collision-free handoff file path.")
    p_alloc.add_argument("--dir", required=True, help="Target handoffs directory")
    p_alloc.add_argument("--topic", required=True, help="Short topic slug")
    p_alloc.set_defaults(func=cmd_allocate_path)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
