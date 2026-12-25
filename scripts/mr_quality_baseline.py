#!/usr/bin/env python3
"""Portable weekly MR quality baseline and issue-grouped defect telemetry.

Author: elvis
Computes engineering quality metrics from live GitLab MRs (`glab api`) or an
offline JSON dump, paired with local autoloop pre-mr receipts via exact R1
HEAD SHA matching:
- Primary: per-Issue total valid GitLab findings (R1 + R2+) & R2 recurrence
- Gate integrity: exact SHA dual-arbiter PASS coverage & unclosed FAIL count
- Scale & density: XL (>1500) share, R1>=2 rate, R1 per 1k churn, cycle time
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median
from typing import Any

ISSUE_NUM_RE = re.compile(r"(?:#|work_items/|issues/|GL[-_]?)(\d{2,5})\b", re.IGNORECASE)
REVIEWER_AUTHORS = frozenset({"reviewer", "agent-reviewer", "ai-reviewer"})
LOW_TIER_MODEL_RE = re.compile(r"(?:^|[-_/:])(carbon|flash|lite|mini|haiku)(?:$|[-_/:])", re.IGNORECASE)


def _resolve_home() -> Path:
    raw = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.home().resolve()


def extract_issue_key(title: str, description: str, fallback_iid: int) -> str:
    for text in (title or "", description or ""):
        m = ISSUE_NUM_RE.search(text)
        if m:
            return f"#{m.group(1)}"
    return f"!{fallback_iid}"


def _is_test_path(path: str) -> bool:
    norm = path.strip().replace("\\", "/").lstrip("./").lower()
    padded = f"/{norm}"
    fname = Path(norm).name
    return (
        any(seg in padded for seg in ("/test/", "/tests/", "/__tests__/"))
        or fname.startswith("test_")
        or fname.endswith(("test.java", "test.py", "test.ts", "test.js", ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx"))
    )


def classify_domain(paths: list[str]) -> str:
    if not paths:
        return "Other"
    has_java = any(p.endswith(".java") and not _is_test_path(p) for p in paths)
    has_skill = any("SKILL.md" in p or "/skills/" in f"/{p}" for p in paths)
    has_py = any(p.endswith(".py") and not _is_test_path(p) for p in paths)
    has_fe = any(p.endswith((".ts", ".tsx", ".vue", ".jsx", ".css", ".scss")) and not _is_test_path(p) for p in paths)
    has_mobile = any(p.endswith((".kt", ".swift", ".m")) and not _is_test_path(p) for p in paths)
    if has_java and has_skill:
        return "Java+Skill"
    if has_java:
        return "Java"
    if has_skill:
        return "Skill"
    if has_py:
        return "Python"
    if has_fe:
        return "Frontend"
    if has_mobile:
        return "Mobile"
    return "Other"


def _parse_paginated_json_array(raw: str) -> list[Any]:
    """Decode one or more concatenated JSON arrays emitted by `glab api --paginate`."""
    decoder = json.JSONDecoder()
    text = raw or ""
    idx = 0
    length = len(text)
    merged: list[Any] = []
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(text, idx)
        if isinstance(obj, list):
            merged.extend(obj)
        elif obj is not None:
            merged.append(obj)
        idx = end
    return merged


def _lookup_receipt_hits(sha: str, receipt_index: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    norm = (sha or "").strip().lower()
    if not norm:
        return []
    direct = receipt_index.get(norm)
    if direct:
        return direct
    if 7 <= len(norm) < 40:
        matches = [k for k in receipt_index if k.lower().startswith(norm)]
        if len(matches) == 1:
            return receipt_index[matches[0]]
    return []


def index_local_pre_mr_receipts(state_root: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    """Index local autoloop receipts by git.meta.json head_sha (newest run first)."""
    if state_root is None:
        raw = (os.environ.get("AUTOLOOP_STATE_ROOT") or "").strip()
        ev_root = (
            Path(os.path.realpath(os.path.expanduser(raw))) / "evidence"
            if raw
            else _resolve_home() / ".local" / "state" / "governed-cli-autoloop" / "runtime" / "evidence"
        )
    else:
        ev_root = state_root / "evidence"

    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if not ev_root.is_dir():
        return by_sha

    def _run_num(p: Path) -> int:
        m = re.match(r"^run-(\d+)$", p.name)
        return int(m.group(1)) if m else -1

    for run_dir in sorted(
        (d for d in ev_root.iterdir() if d.is_dir() and d.name.startswith("run-")),
        key=_run_num,
        reverse=True,
    ):
        rp = run_dir / "receipt.json"
        if not rp.is_file():
            continue
        try:
            rec = json.loads(rp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(rec, dict):
            continue
        att = rec.get("attempt") or 1
        gm_p = run_dir / f"attempt-{att}" / "git.meta.json"
        if not gm_p.is_file():
            continue
        try:
            gm = json.loads(gm_p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        sha = str(gm.get("head_sha") or "").strip().lower()
        if not sha:
            continue
        pm = rec.get("pre_mr_execution")
        is_pm = isinstance(pm, dict)
        eff_mode = str(pm.get("effective_mode") or "") if is_pm else ""
        rm = (pm.get("role_models") or {}) if is_pm else {}
        downgraded = any(
            isinstance(info, dict) and LOW_TIER_MODEL_RE.search(str(info.get("effective") or ""))
            for info in rm.values()
        )
        valid_dual_pass = bool(
            is_pm
            and eff_mode == "dual-arbiter"
            and str(rec.get("verdict") or "").upper() == "PASS"
            and rec.get("verify_exit_code") == 0
            and gm.get("working_dirty") is False
            and gm.get("truncated") is False
            and not downgraded
        )
        by_sha[sha].append({
            "run": rec.get("run") or run_dir.name,
            "verdict": str(rec.get("verdict") or "").upper(),
            "is_pre_mr": is_pm,
            "effective_mode": eff_mode,
            "downgraded": downgraded,
            "valid_dual_pass": valid_dual_pass,
            "requested_base_ref": gm.get("requested_base_ref") or "",
            "truncated": gm.get("truncated"),
        })
    return by_sha


def _parse_iso(ts: str | None) -> datetime.datetime | None:
    if not ts:
        return None
    try:
        return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def fetch_gitlab_mrs(project: str, since: str, author: str) -> list[dict[str, Any]]:
    enc = project.replace("/", "%2F")
    endpoint = f"projects/{enc}/merge_requests?created_after={since}T00:00:00Z&per_page=100&scope=all"
    if author:
        endpoint += f"&author_username={author}"
    raw = subprocess.check_output(["glab", "api", "--paginate", endpoint], text=True, timeout=60)
    mrs = _parse_paginated_json_array(raw)
    enriched: list[dict[str, Any]] = []
    for mr in mrs:
        iid = mr["iid"]
        notes_raw = subprocess.check_output(
            ["glab", "api", "--paginate", f"projects/{enc}/merge_requests/{iid}/notes?per_page=100&sort=asc"],
            text=True,
            timeout=30,
        )
        notes = _parse_paginated_json_array(notes_raw)
        reviews: list[dict[str, Any]] = []
        r1_head_sha = ""
        for n in notes:
            uname = ((n.get("author") or {}).get("username") or "").lower()
            body = n.get("body") or ""
            if uname in REVIEWER_AUTHORS and ("Agent Review" in body or "确认的问题" in body or "代码审查" in body or "审查结果" in body):
                m_cnt = re.search(r"确认的问题\**\s*[:：]\s*(\d+)", body)
                if not m_cnt:
                    m_cnt = re.search(r"最终保留\s*(\d+)\s*个", body)
                if m_cnt:
                    cnt = int(m_cnt.group(1))
                elif "未发现本次 MR 引入的实质性问题" in body or "未发现" in body:
                    cnt = 0
                else:
                    cnt = len(re.findall(r"(?m)^\*\*\d+\.\s+\[P[012]\]", body))
                m_sha = re.search(r"审核 Head（MR Head）\**\s*[:：]\s*`([0-9a-f]{7,40})`", body)
                rev_sha = m_sha.group(1).lower() if m_sha else ""
                if not r1_head_sha and rev_sha:
                    r1_head_sha = rev_sha
                reviews.append({"created_at": n.get("created_at"), "confirmed": cnt, "head_sha": rev_sha})
        if not reviews:
            continue
        diffs_raw = subprocess.check_output(
            ["glab", "api", "--paginate", f"projects/{enc}/merge_requests/{iid}/diffs?per_page=100"],
            text=True,
            timeout=30,
        )
        diffs_list = _parse_paginated_json_array(diffs_raw)
        paths: list[str] = []
        added = deleted = 0
        for ch in diffs_list:
            p = ch.get("new_path") or ch.get("old_path") or ""
            if p:
                paths.append(p)
            diff_txt = ch.get("diff") or ""
            for ln in diff_txt.splitlines():
                if ln.startswith("+") and not ln.startswith("+++"):
                    added += 1
                elif ln.startswith("-") and not ln.startswith("---"):
                    deleted += 1
        mr_full_sha = str(mr.get("sha") or "").strip().lower()
        resolved_sha = (
            mr_full_sha
            if (r1_head_sha and mr_full_sha and mr_full_sha.startswith(r1_head_sha))
            else (r1_head_sha or mr_full_sha)
        )
        enriched.append({
            "iid": iid,
            "author": (mr.get("author") or {}).get("username") or author,
            "state": mr.get("state") or "",
            "created_at": mr.get("created_at") or "",
            "merged_at": mr.get("merged_at") or "",
            "target_branch": mr.get("target_branch") or "",
            "title": mr.get("title") or "",
            "description": mr.get("description") or "",
            "sha": resolved_sha,
            "churn": added + deleted,
            "file_count": len(paths),
            "paths": paths,
            "reviews": reviews,
        })
    return enriched


def compute_baseline(
    records: list[dict[str, Any]],
    *,
    author_filter: str = "",
    receipt_index: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    mrs = [
        m for m in records
        if m.get("reviews") and (not author_filter or m.get("author") == author_filter)
    ]
    n = len(mrs)
    if n == 0:
        return {"mr_count": 0, "issue_count": 0, "issues": [], "by_domain": {}, "summary": {}}

    receipt_index = receipt_index or {}
    r1_total = r2_plus_total = r1_zero = r1_ge2 = xl_count = xl_r1 = total_churn = 0
    sha_tracked = exact_dual_pass = unclosed_fail = no_exact_receipt = 0

    by_issue: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_domain: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for m in mrs:
        revs = m["reviews"]
        r1 = int(revs[0].get("confirmed", 0))
        r2p = sum(int(r.get("confirmed", 0)) for r in revs[1:])
        churn = int(m.get("churn", 0))
        r1_total += r1
        r2_plus_total += r2p
        total_churn += churn
        if r1 == 0:
            r1_zero += 1
        if r1 >= 2:
            r1_ge2 += 1
        if churn > 1500:
            xl_count += 1
            xl_r1 += r1

        issue_key = extract_issue_key(m.get("title", ""), m.get("description", ""), m["iid"])
        domain = classify_domain(m.get("paths") or [])
        by_issue[issue_key].append(m)
        by_domain[domain].append(m)

        sha = str(m.get("sha") or "").strip().lower()
        if sha:
            sha_tracked += 1
            hits = _lookup_receipt_hits(sha, receipt_index)
            pm_hits = [h for h in hits if h.get("is_pre_mr")]
            if pm_hits:
                latest = pm_hits[0]
                if latest["valid_dual_pass"]:
                    exact_dual_pass += 1
                elif latest["verdict"] != "PASS":
                    unclosed_fail += 1
                else:
                    no_exact_receipt += 1
            else:
                no_exact_receipt += 1

    issue_rows: list[dict[str, Any]] = []
    cycle_hours_list: list[float] = []
    for ikey, imrs in sorted(
        by_issue.items(),
        key=lambda kv: (
            -sum(sum(int(r.get("confirmed", 0)) for r in m["reviews"]) for m in kv[1]),
            -sum(int(m["reviews"][0].get("confirmed", 0)) for m in kv[1]),
            kv[0],
        ),
    ):
        ir1 = sum(int(m["reviews"][0].get("confirmed", 0)) for m in imrs)
        ir2 = sum(sum(int(r.get("confirmed", 0)) for r in m["reviews"][1:]) for m in imrs)
        ichurn = sum(int(m.get("churn", 0)) for m in imrs)
        created_ts = [t for t in (_parse_iso(m.get("created_at")) for m in imrs) if t is not None]
        merged_ts = [t for t in (_parse_iso(m.get("merged_at")) for m in imrs) if t is not None]
        cyc_h = None
        if created_ts and merged_ts:
            cyc_h = round((max(merged_ts) - min(created_ts)).total_seconds() / 3600.0, 2)
            if cyc_h >= 0:
                cycle_hours_list.append(cyc_h)
        issue_rows.append({
            "issue": ikey,
            "mr_count": len(imrs),
            "iids": [m["iid"] for m in sorted(imrs, key=lambda x: x["iid"])],
            "r1_findings": ir1,
            "r2_plus_findings": ir2,
            "total_findings": ir1 + ir2,
            "total_churn": ichurn,
            "cycle_hours": cyc_h,
        })

    domain_summary: dict[str, dict[str, Any]] = {}
    for dom, dmrs in sorted(by_domain.items()):
        dz = sum(1 for m in dmrs if int(m["reviews"][0].get("confirmed", 0)) == 0)
        dr1 = sum(int(m["reviews"][0].get("confirmed", 0)) for m in dmrs)
        dch = sum(int(m.get("churn", 0)) for m in dmrs)
        domain_summary[dom] = {
            "mr_count": len(dmrs),
            "r1_zero_rate": round(dz / len(dmrs) * 100.0, 1),
            "r1_total": dr1,
            "r1_per_1k_churn": round(dr1 / (dch / 1000.0), 2) if dch > 0 else 0.0,
        }

    r1_per_1k = round(r1_total / (total_churn / 1000.0), 2) if total_churn > 0 else 0.0
    issues_with_r2 = sum(1 for row in issue_rows if row["r2_plus_findings"] > 0)

    return {
        "mr_count": n,
        "issue_count": len(issue_rows),
        "summary": {
            "r1_zero_count": r1_zero,
            "r1_zero_rate_pct": round(r1_zero / n * 100.0, 1),
            "r1_total": r1_total,
            "r2_plus_total": r2_plus_total,
            "total_valid_findings": r1_total + r2_plus_total,
            "issues_with_r2_recurrence": issues_with_r2,
            "r1_ge2_count": r1_ge2,
            "r1_ge2_rate_pct": round(r1_ge2 / n * 100.0, 1),
            "xl_mr_count": xl_count,
            "xl_mr_share_pct": round(xl_count / n * 100.0, 1),
            "xl_r1_share_pct": round(xl_r1 / r1_total * 100.0, 1) if r1_total > 0 else 0.0,
            "total_churn": total_churn,
            "r1_per_1k_churn": r1_per_1k,
            "median_issue_cycle_hours": round(median(cycle_hours_list), 2) if cycle_hours_list else None,
            "sha_tracked_mrs": sha_tracked,
            "exact_dual_pass_count": exact_dual_pass,
            "exact_dual_pass_rate_pct": round(exact_dual_pass / sha_tracked * 100.0, 1) if sha_tracked > 0 else None,
            "unclosed_fail_count": unclosed_fail,
            "no_exact_receipt_count": no_exact_receipt,
        },
        "by_domain": domain_summary,
        "issues": issue_rows,
    }


def render_markdown(report: dict[str, Any], label: str) -> str:
    s = report.get("summary") or {}
    if not report.get("mr_count"):
        return f"# MR 质量周报基线（{label}）\n\n未匹配到已审 MR 记录。"
    lines = [
        f"# MR 质量周报基线（{label}）",
        "",
        "## 核心指标（按独立需求归集 + 同口径密度）",
        "",
        "| 指标 | 当前数值 | 说明 |",
        "| --- | ---: | --- |",
        f"| 独立需求数 / MR 数 | `{report['issue_count']}` / `{report['mr_count']}` | 按 Issue 归集防拆分刷分 |",
        f"| GitLab 有效缺陷总数（R1 + R2+） | **`{s['total_valid_findings']}`**（R1=`{s['r1_total']}`, R2+=`{s['r2_plus_total']}`） | 核心北极星指标 |",
        f"| 含 R2+ 复发需求数 | `{s['issues_with_r2_recurrence']}/{report['issue_count']}` | 追踪同族缺陷复发 |",
        f"| 首轮直过率（`R1=0`） | `{s['r1_zero_count']}/{report['mr_count']} ({s['r1_zero_rate_pct']}%)` | 辅助指标 |",
        f"| 单 MR `R1 >= 2` 占比 | `{s['r1_ge2_count']}/{report['mr_count']} ({s['r1_ge2_rate_pct']}%)` | 目标 `< 10%` |",
        f"| 每千行 R1 密度 | `{s['r1_per_1k_churn']}`（总 Churn `{s['total_churn']}`） | 同口径体量归一化 |",
        f"| XL MR（`>1500`）占比 / R1 占比 | `{s['xl_mr_share_pct']}%` / `{s['xl_r1_share_pct']}%` | 观察大变更分布 |",
        f"| 需求中位交付耗时（创建→合入） | `{s['median_issue_cycle_hours']} h` | 监控流程不拖慢吞吐 |",
    ]
    if s["sha_tracked_mrs"] > 0:
        lines.append(
            f"| 精确 SHA 双路 `pre-mr PASS` 覆盖 | `{s['exact_dual_pass_count']}/{s['sha_tracked_mrs']} ({s['exact_dual_pass_rate_pct']}%)`（FAIL 未闭环=`{s['unclosed_fail_count']}`） | 门禁完整性 |"
        )
    else:
        lines.append("| 精确 SHA 双路 `pre-mr PASS` 覆盖 | `N/A（输入数据不含 MR SHA，拉取实时 GitLab 可自动校验）` | 门禁完整性 |")

    lines.extend(["", "## 按业务域分布", "", "| 业务域 | MR 数 | `R1=0` | R1 总数 | 每千行 R1 |", "| --- | ---: | ---: | ---: | ---: |"])
    for dom, d in report["by_domain"].items():
        lines.append(f"| `{dom}` | {d['mr_count']} | `{d['r1_zero_rate']}%` | {d['r1_total']} | `{d['r1_per_1k_churn']}` |")

    lines.extend(["", "## Top 需复盘需求（按 R1+R2 缺陷数降序）", "", "| 需求 | MR 列表 | 总 Churn | R1 | R2+ | 合计 | 耗时(h) |", "| --- | --- | ---: | ---: | ---: | ---: | ---: |"])
    for row in report["issues"][:12]:
        m_str = ", ".join(f"!{i}" for i in row["iids"])
        cyc = f"{row['cycle_hours']}" if row["cycle_hours"] is not None else "-"
        lines.append(f"| `{row['issue']}` | {m_str} | {row['total_churn']} | {row['r1_findings']} | {row['r2_plus_findings']} | **{row['total_findings']}** | {cyc} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate weekly MR quality baseline and issue-grouped defect metrics.")
    parser.add_argument("--input-json", default="", help="Offline MR JSON file (skips live glab api fetch).")
    parser.add_argument("--project", default=os.environ.get("GITLAB_PROJECT", ""), help="GitLab project path (group/repo).")
    parser.add_argument("--since", default=(datetime.date.today() - datetime.timedelta(days=7)).isoformat(), help="Start date YYYY-MM-DD.")
    parser.add_argument("--author", default="", help="Optional GitLab author username filter.")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown.")
    args = parser.parse_args(argv)

    if args.input_json:
        records = json.loads(Path(os.path.expanduser(args.input_json)).read_text(encoding="utf-8"))
        label = f"{Path(args.input_json).name} | author={args.author or 'all'}"
    else:
        if not args.project.strip():
            print("ERROR: --project <group/repo> (or GITLAB_PROJECT env) is required when --input-json is omitted.", file=sys.stderr)
            return 2
        records = fetch_gitlab_mrs(args.project.strip(), args.since, args.author.strip())
        label = f"{args.project.strip()} >= {args.since} | author={args.author or 'all'}"

    receipts = index_local_pre_mr_receipts()
    report = compute_baseline(records, author_filter=args.author.strip(), receipt_index=receipts)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report, label))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
