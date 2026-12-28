#!/usr/bin/env python3
"""Read-only offline benchmark runner for local Pre-MR Dual-Blind + Arbiter Review.

Author: elvis.

Loads local private benchmark cases from `~/.gemini/harness/.bench/cases.local.json` (or `--cases-file`
/ inline `--cwd`/`--base-ref`/`--head-ref` flags) so zero private repository paths are hardcoded in source.
Replays fixed historical git diffs through `pre_mr_review.py` + `agy-readonly-review` without modifying
any source repository or `.git` directory.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

HARNESS_ROOT = Path(__file__).resolve().parent.parent
AUTOLOOP_DIR = HARNESS_ROOT / "autoloop"
BENCH_ROOT = HARNESS_ROOT / ".bench"
DEFAULT_CASES_FILE = BENCH_ROOT / "cases.local.json"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def _resolve_engine_metadata(engine_root: Path) -> dict[str, object]:
    resolved = engine_root.resolve()
    git_head = ""
    try:
        proc = subprocess.run(
            ["git", "-C", str(resolved), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            git_head = proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        git_head = ""
    hashes = {
        name: _sha256_file(resolved / name)
        for name in ("autoloop_ctl.py", "pre_mr_review.py", "gov_runner.py")
    }
    hunt_candidates = (
        resolved / "review-hunt.md",
        resolved.parent / "references" / "autoloop-review-hunt.md",
    )
    hunt_path = next((p for p in hunt_candidates if p.is_file()), None)
    if hunt_path is not None:
        hashes["autoloop-review-hunt.md"] = _sha256_file(hunt_path)
    return {
        "engine_root": str(resolved),
        "git_head": git_head,
        "hunt_ref": str(hunt_path.resolve()) if hunt_path is not None else "",
        "script_sha256": hashes,
    }


def load_engine(engine_root: Path | None = None):
    root = (engine_root.expanduser().resolve() if engine_root is not None else AUTOLOOP_DIR)
    pm = _load("bench_pre_mr_review", root / "pre_mr_review.py")
    gr = _load("bench_gov_runner", root / "gov_runner.py")
    ac = _load("bench_autoloop_ctl", root / "autoloop_ctl.py")
    return pm, gr, ac, _resolve_engine_metadata(root)


pre_mr = None
gov_runner = None
autoloop_ctl = None
DEFAULT_ENGINE_METADATA: dict[str, object] = {}


def _ensure_engine(engine_root: Path | None = None):
    """Lazily load autoloop engine modules so pure scoring works standalone without autoloop/ installed."""
    global pre_mr, gov_runner, autoloop_ctl, DEFAULT_ENGINE_METADATA
    if engine_root is not None:
        return load_engine(engine_root)
    if pre_mr is None or gov_runner is None or autoloop_ctl is None:
        pre_mr, gov_runner, autoloop_ctl, DEFAULT_ENGINE_METADATA = load_engine(AUTOLOOP_DIR)
    return pre_mr, gov_runner, autoloop_ctl, DEFAULT_ENGINE_METADATA


def score_findings_against_goldens(
    findings: list[dict],
    goldens: list[dict],
    *,
    verdict: str,
    cli_code: int,
    failure_kind: str = "",
) -> dict[str, object]:
    """Deterministically score findings against structured golden defects (6-class classification).

    Never credits count equality, verdict-only match, or CLI execution errors as recall success.
    """
    valid_goldens = [g for g in (goldens or []) if isinstance(g, dict)]
    if cli_code != 0:
        return {
            "golden_total": len(valid_goldens),
            "matched": [],
            "missed": [],
            "evidence_gap_blocked": [],
            "additional_confirmed": [],
            "false_positive": [],
            "inconclusive": [
                {"golden_id": str(g.get("golden_id") or ""), "reason": f"cli_error:{cli_code}"}
                for g in valid_goldens
            ] or [{"reason": f"cli_error:{cli_code}"}],
            "recall_numerator": 0,
            "recall_denominator": len(valid_goldens),
        }

    def _norm(val: object) -> str:
        return " ".join(str(val or "").strip().lower().split())

    _stopwords = {
        "the", "and", "for", "with", "from", "that", "this", "when", "then",
        "into", "not", "are", "was", "were", "has", "have", "had", "will",
        "can", "may", "but", "all", "any", "its", "via", "per", "due",
        "after", "before", "under", "over", "only", "also", "been", "some",
    }

    def _tokens(val: object) -> list[str]:
        import re as _re
        return [
            tok for tok in _re.findall(r"[a-z0-9_]+", _norm(val))
            if len(tok) >= 4 and tok not in _stopwords
        ]

    _sev_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

    def _norm_path(val: object) -> str:
        return _norm(val).replace("\\", "/").lstrip("./")

    def _path_matches_expected(finding_path: str, expected_paths: list[str]) -> bool:
        fp = _norm_path(finding_path)
        if not fp:
            return False
        for raw_ep in expected_paths:
            ep = _norm_path(raw_ep)
            if ep and (fp == ep or fp.endswith("/" + ep)):
                return True
        return False

    def _anchor_in_blob(anchor: str, blob: str) -> bool:
        import re as _re
        a = _norm(anchor)
        if not a:
            return False
        # Pure ASCII identifier anchors use word boundaries so "lte" never matches inside "filter"
        if _re.fullmatch(r"[a-z0-9_]+", a):
            return bool(_re.search(rf"(?<![a-z0-9_]){_re.escape(a)}(?![a-z0-9_])", blob))
        return a in blob

    def _match_score(finding: dict, golden: dict, *, ignore_severity: bool = False) -> str:
        """Return 'match', 'partial', or 'none' (conservative, avoids false recall on single token overlap)."""
        import math as _math
        g_sev = _norm(golden.get("severity")).upper()
        f_sev = _norm(finding.get("severity")).upper()
        if not ignore_severity and g_sev:
            if not f_sev:
                return "none"  # Missing severity must never bypass severity-gated recall
            if g_sev in _sev_rank:
                # Allow equal or stricter severity (e.g. P1 catches P2 golden), reject weaker or unrecognized
                if f_sev not in _sev_rank or _sev_rank[f_sev] > _sev_rank[g_sev]:
                    return "none"
            elif g_sev != f_sev:
                return "none"
        expected_paths = [str(p) for p in (golden.get("expected_paths") or []) if str(p or "").strip()]
        if expected_paths and not _path_matches_expected(str(finding.get("path") or ""), expected_paths):
            return "none"
        sym = _norm(golden.get("affected_symbol"))
        blob = " ".join([
            _norm(finding.get("path")),
            _norm(finding.get("root_cause")),
            _norm(finding.get("evidence")),
            _norm(finding.get("violated_invariant")),
            _norm(finding.get("triage_reason")),
        ])
        if sym and not _anchor_in_blob(sym, blob):
            return "none"
        req_anchors = [_norm(a) for a in (golden.get("required_anchors") or []) if _norm(a)]
        if req_anchors and not all(_anchor_in_blob(a, blob) for a in req_anchors):
            return "partial" if any(_anchor_in_blob(a, blob) for a in req_anchors) else "none"
        raw_groups = golden.get("required_anchor_groups") or []
        anchor_groups: list[list[str]] = [
            [_norm(tok) for tok in grp if _norm(tok)]
            for grp in raw_groups
            if isinstance(grp, list)
        ]
        anchor_groups = [g for g in anchor_groups if g]
        if anchor_groups:
            group_hits = sum(1 for grp in anchor_groups if any(_anchor_in_blob(tok, blob) for tok in grp))
            if group_hits == 0:
                return "none"
            if group_hits < len(anchor_groups):
                return "partial"
        has_structured_anchors = bool(req_anchors or anchor_groups)
        raw_rc = _norm(golden.get("root_cause"))
        raw_trig = _norm(golden.get("expected_trigger"))
        rc_tokens = _tokens(raw_rc)
        trig_tokens = _tokens(raw_trig)
        if not has_structured_anchors and ((raw_rc and not rc_tokens) or (raw_trig and not trig_tokens)):
            return "partial" if sym else "none"
        if has_structured_anchors:
            return "match"
        rc_hits = sum(1 for tok in rc_tokens if _anchor_in_blob(tok, blob))
        trig_hits = sum(1 for tok in trig_tokens if _anchor_in_blob(tok, blob))
        if not (sym or rc_tokens or trig_tokens):
            return "none"
        needed_rc = max(2, _math.ceil(len(rc_tokens) * 0.5)) if len(rc_tokens) >= 2 else len(rc_tokens)
        rc_ok = (rc_hits >= needed_rc) if rc_tokens else (not raw_rc)
        trig_ok = (trig_hits >= 1) if trig_tokens else (not raw_trig)
        if rc_ok and trig_ok:
            return "match"
        if rc_hits >= 1 or trig_hits >= 1:
            return "partial"
        return "none"

    matched_g: list[dict] = []
    missed_g: list[dict] = []
    gap_blocked: list[dict] = []
    inconclusive_list: list[dict] = []
    used_findings: set[int] = set()
    is_evidence_gap = failure_kind in ("needs_human_verify", "approval_drift", "mock_only_verification")

    for g in valid_goldens:
        gid = str(g.get("golden_id") or "")
        hit_idx = next(
            (i for i, f in enumerate(findings) if i not in used_findings and _match_score(f, g) == "match"),
            None,
        )
        if hit_idx is not None:
            used_findings.add(hit_idx)
            matched_g.append({"golden_id": gid, "finding_index": hit_idx, "severity": g.get("severity", "")})
            continue
        partial_idx = next(
            (i for i, f in enumerate(findings) if i not in used_findings and _match_score(f, g) == "partial"),
            None,
        )
        if partial_idx is not None:
            used_findings.add(partial_idx)
            inconclusive_list.append({
                "golden_id": gid,
                "finding_index": partial_idx,
                "reason": "partial_token_overlap_insufficient_for_recall",
            })
        elif is_evidence_gap:
            gap_blocked.append({"golden_id": gid, "reason": f"evidence_gap_blocked:{failure_kind}"})
        else:
            missed_g.append({"golden_id": gid, "severity": g.get("severity", "")})

    unmatched_findings: list[tuple[dict, dict]] = [
        (
            f,
            {"finding_index": i, "severity": f.get("severity"), "path": f.get("path"), "root_cause": f.get("root_cause")},
        )
        for i, f in enumerate(findings)
        if i not in used_findings
    ]
    if not valid_goldens:
        false_positives = [meta for _, meta in unmatched_findings]
        additional_confirmed: list[dict] = []
    else:
        false_positives = []
        additional_confirmed = []
        for raw_f, meta in unmatched_findings:
            if raw_f.get("confirmed") is True or raw_f.get("verified_fact") is True:
                additional_confirmed.append(meta)
            else:
                inconclusive_list.append({**meta, "reason": "unconfirmed_extra_finding"})

    return {
        "golden_total": len(valid_goldens),
        "matched": matched_g,
        "missed": missed_g,
        "evidence_gap_blocked": gap_blocked,
        "additional_confirmed": additional_confirmed,
        "false_positive": false_positives,
        "inconclusive": inconclusive_list,
        "recall_numerator": len(matched_g),
        "recall_denominator": len(valid_goldens),
    }


def _load_role_raw_candidates(pre_mr_dir: Path, role: str, *, strict: bool = False) -> list[dict]:
    """Read raw blind-reviewer candidates persisted under `raw/pre-mr/{role}.json`."""
    p = pre_mr_dir / f"{role}.json"
    if not p.is_file():
        if strict:
            raise FileNotFoundError(f"missing required raw reviewer evidence: {p}")
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        if strict:
            raise ValueError(f"corrupt raw reviewer evidence {p}: {exc}") from exc
        return []
    payload = data.get("payload") if isinstance(data, dict) else None
    if not isinstance(payload, dict):
        if strict:
            raise ValueError(f"invalid raw reviewer payload in {p}")
        return []
    cands = payload.get("candidates")
    if not isinstance(cands, list):
        cands = payload.get("findings")
    if not isinstance(cands, list):
        if strict:
            raise ValueError(f"missing candidates list in {p}")
        return []
    return [c for c in cands if isinstance(c, dict)]


def _candidates_canonical_sha256(rev_a: list[dict], rev_b: list[dict]) -> str:
    payload = json.dumps({"reviewer_a": rev_a, "reviewer_b": rev_b}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def score_role_attribution(
    goldens: list[dict] | None,
    *,
    reviewer_a_candidates: list[dict],
    reviewer_b_candidates: list[dict],
    final_blocking: list[dict],
    final_advisory: list[dict],
    verdict: str,
    cli_code: int,
    failure_kind: str = "",
) -> dict[str, object] | None:
    """Attribute golden defect hits across Reviewer A raw, Reviewer B raw, union raw, and final Arbiter blocking."""
    if goldens is None:
        return None
    valid_sevs = frozenset({"P0", "P1", "P2", "P3"})
    all_raw = list(reviewer_a_candidates) + list(reviewer_b_candidates)
    valid_sev_raw = [
        c for c in all_raw if str(c.get("severity") or "").strip().upper() in valid_sevs
    ]
    a_score = score_findings_against_goldens(
        reviewer_a_candidates, goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    b_score = score_findings_against_goldens(
        reviewer_b_candidates, goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    union_score = score_findings_against_goldens(
        all_raw,
        goldens,
        verdict=verdict,
        cli_code=cli_code,
        failure_kind=failure_kind,
    )
    final_score = score_findings_against_goldens(
        final_blocking, goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    final_advisory_score = score_findings_against_goldens(
        final_advisory, goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    sev_relaxed_goldens = [{**g, "severity": ""} for g in goldens if isinstance(g, dict)]
    # Distinguish valid weaker severity (e.g. P3 for P2 -> under-graded) from missing/invalid severity
    union_valid_sev_relaxed = score_findings_against_goldens(
        valid_sev_raw, sev_relaxed_goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    union_all_relaxed = score_findings_against_goldens(
        all_raw, sev_relaxed_goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    # Relaxed advisory check so raw P2 downgraded to advisory P3 is accurately attributed as advisory downgrade
    advisory_relaxed_score = score_findings_against_goldens(
        final_advisory, sev_relaxed_goldens, verdict=verdict, cli_code=cli_code, failure_kind=failure_kind
    )
    raw_hit_ids = {str(m.get("golden_id") or "") for m in union_score["matched"] if m.get("golden_id")}
    valid_relaxed_hit_ids = {str(m.get("golden_id") or "") for m in union_valid_sev_relaxed["matched"] if m.get("golden_id")}
    all_relaxed_hit_ids = {str(m.get("golden_id") or "") for m in union_all_relaxed["matched"] if m.get("golden_id")}
    severity_under_graded = sorted(valid_relaxed_hit_ids - raw_hit_ids)
    severity_missing_or_invalid = sorted(all_relaxed_hit_ids - valid_relaxed_hit_ids - raw_hit_ids)
    final_hit_ids = {str(m.get("golden_id") or "") for m in final_score["matched"] if m.get("golden_id")}
    advisory_hit_ids = {str(m.get("golden_id") or "") for m in advisory_relaxed_score["matched"] if m.get("golden_id")}
    over_refuted = sorted(raw_hit_ids - final_hit_ids)
    downgraded_to_advisory = sorted((raw_hit_ids - final_hit_ids) & advisory_hit_ids)
    fully_rejected = sorted((raw_hit_ids - final_hit_ids) - advisory_hit_ids)
    return {
        "reviewer_a_raw_count": len(reviewer_a_candidates),
        "reviewer_b_raw_count": len(reviewer_b_candidates),
        "reviewer_a_raw_score": a_score,
        "reviewer_b_raw_score": b_score,
        "raw_union_score": union_score,
        "final_blocking_score": final_score,
        "final_advisory_score": final_advisory_score,
        "severity_under_graded_golden_ids": severity_under_graded,
        "severity_under_graded_count": len(severity_under_graded),
        "severity_missing_or_invalid_golden_ids": severity_missing_or_invalid,
        "severity_missing_or_invalid_count": len(severity_missing_or_invalid),
        "arbiter_over_refutation_golden_ids": over_refuted,
        "arbiter_downgraded_to_advisory_golden_ids": downgraded_to_advisory,
        "arbiter_rejected_golden_ids": fully_rejected,
        "arbiter_loss_count": len(over_refuted),
    }


def _partition_production_arbiter_findings(pm, arb_payload: dict, files: list[str]) -> tuple[list[dict], list[dict], list[dict]]:
    raw_findings = (arb_payload or {}).get("findings") or []
    if not isinstance(raw_findings, list):
        raw_findings = []
    blk_all, adv, flt = pm.partition_pre_mr_findings(raw_findings, files)
    blk = [f for f in blk_all if isinstance(f, dict) and f.get("triage_bucket") != "needs_verification"]
    return blk, adv, flt


def verify_frozen_arbiter_regression(
    frozen_pre_mr_dir: Path,
    golden: dict,
    *,
    post_fix_pre_mr_dir: Path | None = None,
    engine_pre_mr=None,
    changed_files: list[str] | None = None,
    work_cwd: Path | None = None,
    post_fix_work_cwd: Path | None = None,
) -> dict[str, object]:
    """Replay frozen legacy Arbiter RED + persisted post-fix Arbiter GREEN through production validation & partitioning.

    Never fabricates a synthetic GREEN blocking list: when `post_fix_pre_mr_dir` is provided, both
    `validate_arbitration` and `partition_pre_mr_findings` execute on persisted real post-fix Arbiter output,
    and `same_candidate_inputs` explicitly reports whether frozen vs post-fix A/B candidates were identical.
    """
    pm = engine_pre_mr if engine_pre_mr is not None else _ensure_engine()[0]
    rev_a = _load_role_raw_candidates(frozen_pre_mr_dir, "reviewer_a", strict=True)
    rev_b = _load_role_raw_candidates(frozen_pre_mr_dir, "reviewer_b", strict=True)
    arb_raw = json.loads((frozen_pre_mr_dir / "arbiter.json").read_text(encoding="utf-8"))
    arb_payload = arb_raw.get("payload") if isinstance(arb_raw, dict) else {}
    files = list(changed_files or (arb_payload or {}).get("reviewed_files") or [])
    legacy_blocking, legacy_advisory, _ = _partition_production_arbiter_findings(pm, arb_payload, files)
    arb_val = pm.validate_arbitration(
        arb_payload,
        files,
        len(rev_a),
        len(rev_b),
        a_candidates=rev_a,
        b_candidates=rev_b,
        work_cwd=work_cwd,
    )
    errs = list(arb_val.get("errors") or [])
    caught_over_refutation = (not bool(arb_val.get("complete"))) and any(
        "unsubstantiated_confirm_product_rejection" in str(e) for e in errs
    )
    legacy_attr = score_role_attribution(
        [golden],
        reviewer_a_candidates=rev_a,
        reviewer_b_candidates=rev_b,
        final_blocking=legacy_blocking,
        final_advisory=legacy_advisory,
        verdict="PASS" if not legacy_blocking else "FAIL",
        cli_code=0,
    )
    frozen_cands_sha = _candidates_canonical_sha256(rev_a, rev_b)
    out: dict[str, object] = {
        "schema": "frozen-arbiter-regression/v3",
        "frozen_pre_mr_dir": str(frozen_pre_mr_dir),
        "a_candidate_count": len(rev_a),
        "b_candidate_count": len(rev_b),
        "frozen_candidates_sha256": frozen_cands_sha,
        "legacy_arbiter_validation_complete": bool(arb_val.get("complete")),
        "legacy_arbiter_validation_errors": errs,
        "caught_confirm_product_over_rejection": caught_over_refutation,
        "legacy_raw_union_matched": int((legacy_attr or {})["raw_union_score"]["recall_numerator"]),
        "legacy_final_blocking_matched": int((legacy_attr or {})["final_blocking_score"]["recall_numerator"]),
        "legacy_arbiter_loss_count": int((legacy_attr or {})["arbiter_loss_count"]),
        "legacy_arbiter_rejected_golden_ids": list((legacy_attr or {})["arbiter_rejected_golden_ids"]),
        "post_fix_verified": False,
        "post_fix_pre_mr_dir": str(post_fix_pre_mr_dir) if post_fix_pre_mr_dir is not None else "",
        "same_candidate_inputs": None,
        "comparison_scope": "frozen_red_only",
    }

    if post_fix_pre_mr_dir is not None:
        post_a = _load_role_raw_candidates(post_fix_pre_mr_dir, "reviewer_a", strict=True)
        post_b = _load_role_raw_candidates(post_fix_pre_mr_dir, "reviewer_b", strict=True)
        post_arb_raw = json.loads((post_fix_pre_mr_dir / "arbiter.json").read_text(encoding="utf-8"))
        post_payload = post_arb_raw.get("payload") if isinstance(post_arb_raw, dict) else {}
        post_files = list(changed_files or (post_payload or {}).get("reviewed_files") or files)
        post_val = pm.validate_arbitration(
            post_payload,
            post_files,
            len(post_a),
            len(post_b),
            a_candidates=post_a,
            b_candidates=post_b,
            work_cwd=post_fix_work_cwd if post_fix_work_cwd is not None else work_cwd,
        )
        post_blocking, post_advisory, _ = _partition_production_arbiter_findings(pm, post_payload, post_files)
        post_attr = score_role_attribution(
            [golden],
            reviewer_a_candidates=post_a,
            reviewer_b_candidates=post_b,
            final_blocking=post_blocking,
            final_advisory=post_advisory,
            verdict="FAIL" if post_blocking else "PASS",
            cli_code=0,
        )
        post_cands_sha = _candidates_canonical_sha256(post_a, post_b)
        same_inputs = post_cands_sha == frozen_cands_sha
        out.update({
            "post_fix_verified": True,
            "post_fix_a_candidate_count": len(post_a),
            "post_fix_b_candidate_count": len(post_b),
            "post_fix_candidates_sha256": post_cands_sha,
            "same_candidate_inputs": same_inputs,
            "comparison_scope": (
                "same_input_controlled"
                if same_inputs
                else "frozen_red_plus_real_e2e_green_distinct_candidates"
            ),
            "post_fix_arbiter_validation_complete": bool(post_val.get("complete")),
            "post_fix_arbiter_validation_errors": list(post_val.get("errors") or []),
            "post_fix_raw_union_matched": int((post_attr or {})["raw_union_score"]["recall_numerator"]),
            "post_fix_final_blocking_matched": int((post_attr or {})["final_blocking_score"]["recall_numerator"]),
            "post_fix_arbiter_loss_count": int((post_attr or {})["arbiter_loss_count"]),
        })
    return out


def summarize_benchmark_results(results: list[dict]) -> dict[str, object]:
    """Compute aggregate recall, arbiter loss, clean-MR false block rate, routing integrity, and latency."""
    import re as _re
    import statistics as _stats

    low_tier_re = _re.compile(r"(?:^|[-_/:])(carbon|flash|lite|mini|haiku|helium|hydrogen)(?:$|[-_/:])", _re.IGNORECASE)
    cli_error_cases: list[str] = []
    pos_total = 0
    pos_valid = 0
    neg_total = 0
    neg_valid = 0
    golden_total = 0
    raw_a_matched = 0
    raw_b_matched = 0
    raw_union_matched = 0
    final_blocking_matched = 0
    arbiter_loss_total = 0
    arbiter_loss_cases: list[dict] = []
    sev_under_graded_total = 0
    sev_under_graded_cases: list[dict] = []
    clean_false_blocked = 0
    clean_false_blocked_cases: list[str] = []
    clean_fp_findings = 0
    fallback_roles_count = 0
    undisclosed_downgrades: list[dict] = []
    elapsed_vals: list[float] = []
    role_elapsed_lists: dict[str, list[float]] = {"reviewer_a": [], "reviewer_b": [], "arbiter": []}

    for r in results:
        cname = str(r.get("case") or "")
        raw_cli = r.get("cli_code")
        gs = r.get("golden_score")
        has_valid_cli = isinstance(raw_cli, int) and not isinstance(raw_cli, bool) and raw_cli == 0
        has_valid_score = isinstance(gs, dict)
        is_valid = has_valid_cli and has_valid_score
        if not is_valid:
            cli_error_cases.append(cname)
        if isinstance(r.get("elapsed_seconds"), (int, float)):
            elapsed_vals.append(float(r["elapsed_seconds"]))
        re_map = r.get("role_elapsed_seconds") or {}
        if isinstance(re_map, dict):
            for rk in role_elapsed_lists:
                if isinstance(re_map.get(rk), (int, float)):
                    role_elapsed_lists[rk].append(float(re_map[rk]))
        rm_map = r.get("role_models") or {}
        if isinstance(rm_map, dict):
            for rk, rm in rm_map.items():
                if not isinstance(rm, dict):
                    continue
                cfg = str(rm.get("configured") or "").strip()
                eff = str(rm.get("effective") or "").strip()
                fb = bool(rm.get("fallback_used", False))
                if fb:
                    fallback_roles_count += 1
                if (cfg and eff and cfg != eff and not fb) or (eff and low_tier_re.search(eff) and not low_tier_re.search(cfg)):
                    undisclosed_downgrades.append({"case": cname, "role": rk, "configured": cfg, "effective": eff, "fallback_used": fb})

        attr = r.get("role_attribution")
        if not has_valid_score:
            continue
        g_den = int(gs.get("recall_denominator") or 0)
        if g_den > 0:
            pos_total += 1
            if is_valid:
                pos_valid += 1
                golden_total += g_den
                final_blocking_matched += int(gs.get("recall_numerator") or 0)
                if isinstance(attr, dict):
                    raw_a_matched += int(attr["reviewer_a_raw_score"]["recall_numerator"])
                    raw_b_matched += int(attr["reviewer_b_raw_score"]["recall_numerator"])
                    raw_union_matched += int(attr["raw_union_score"]["recall_numerator"])
                    loss = int(attr.get("arbiter_loss_count") or 0)
                    arbiter_loss_total += loss
                    if loss > 0:
                        arbiter_loss_cases.append({
                            "case": cname,
                            "over_refuted_goldens": list(attr.get("arbiter_over_refutation_golden_ids") or []),
                            "rejected": list(attr.get("arbiter_rejected_golden_ids") or []),
                            "downgraded_to_advisory": list(attr.get("arbiter_downgraded_to_advisory_golden_ids") or []),
                        })
                    ug = int(attr.get("severity_under_graded_count") or 0)
                    sev_under_graded_total += ug
                    if ug > 0:
                        sev_under_graded_cases.append({
                            "case": cname,
                            "under_graded_goldens": list(attr.get("severity_under_graded_golden_ids") or []),
                        })
        else:
            neg_total += 1
            if is_valid:
                neg_valid += 1
                fps = gs.get("false_positive") or []
                clean_fp_findings += len(fps)
                if str(r.get("verdict") or "") != "PASS" or int(r.get("blocking_count") or 0) > 0 or len(fps) > 0:
                    clean_false_blocked += 1
                    clean_false_blocked_cases.append(cname)

    return {
        "total_cases": len(results),
        "valid_cases": len(results) - len(cli_error_cases),
        "cli_error_count": len(cli_error_cases),
        "cli_error_cases": cli_error_cases,
        "positive_cases_total": pos_total,
        "positive_cases_valid": pos_valid,
        "golden_total": golden_total,
        "reviewer_a_raw_matched": raw_a_matched,
        "reviewer_b_raw_matched": raw_b_matched,
        "raw_union_matched": raw_union_matched,
        "raw_union_recall": round(raw_union_matched / golden_total, 4) if golden_total else None,
        "final_blocking_matched": final_blocking_matched,
        "final_blocking_recall": round(final_blocking_matched / golden_total, 4) if golden_total else None,
        "arbiter_loss_count": arbiter_loss_total,
        "arbiter_loss_cases": arbiter_loss_cases,
        "arbiter_over_refutation_rate": round(arbiter_loss_total / raw_union_matched, 4) if raw_union_matched else 0.0,
        "severity_under_graded_count": sev_under_graded_total,
        "severity_under_graded_cases": sev_under_graded_cases,
        "negative_cases_total": neg_total,
        "negative_cases_valid": neg_valid,
        "clean_mr_false_blocked_count": clean_false_blocked,
        "clean_mr_false_blocked_cases": clean_false_blocked_cases,
        "clean_mr_false_block_rate": round(clean_false_blocked / neg_valid, 4) if neg_valid else None,
        "clean_mr_false_positive_findings_total": clean_fp_findings,
        "fallback_used_roles_count": fallback_roles_count,
        "undisclosed_model_downgrades_count": len(undisclosed_downgrades),
        "undisclosed_model_downgrades": undisclosed_downgrades,
        "elapsed_seconds_total": round(sum(elapsed_vals), 1),
        "elapsed_seconds_median": round(_stats.median(elapsed_vals), 1) if elapsed_vals else 0.0,
        "role_elapsed_median_seconds": {
            rk: round(_stats.median(vals), 1) if vals else 0.0
            for rk, vals in role_elapsed_lists.items()
        },
    }


def _git_bytes(cwd: str, *args: str) -> bytes:
    res = subprocess.run(["git", "-C", cwd, *args], capture_output=True, check=True)
    return res.stdout


def _git_text(cwd: str, *args: str) -> str:
    return _git_bytes(cwd, *args).decode("utf-8", errors="replace").strip()


def _load_cases(cases_file: Path) -> dict[str, dict]:
    if not cases_file.is_file():
        return {}
    raw = json.loads(cases_file.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return {k: {"name": k, **v} for k, v in raw.items() if isinstance(v, dict)}
    return {}


def _prepare_raw_snapshot(case: dict, case_dir: Path) -> tuple[Path, Path, dict]:
    raw = case_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    src_cwd = str(Path(case["cwd"]).expanduser())
    base_ref = case["base_ref"]
    head_ref = (case.get("head_ref") or "").strip()

    if not head_ref:
        work_cwd = Path(src_cwd).resolve()
        snap_meta = gov_runner.capture_git_snapshot(str(work_cwd), raw, base_ref=base_ref, review_profile="pre-mr")
    else:
        work_cwd = (Path(tempfile.gettempdir()) / "agy-review-bench" / case_dir.parent.name / case["name"] / "snapshot").resolve()
        work_cwd.mkdir(parents=True, exist_ok=True)
        tar_path = case_dir / "snapshot.tar"
        tar_bytes = _git_bytes(src_cwd, "archive", "--format=tar", head_ref)
        tar_path.write_bytes(tar_bytes)
        with tarfile.open(tar_path, "r") as tf:
            tf.extractall(work_cwd)
        tar_path.unlink(missing_ok=True)

        base_sha = _git_text(src_cwd, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
        head_sha = _git_text(src_cwd, "rev-parse", "--verify", f"{head_ref}^{{commit}}")
        merge_base_sha = _git_text(src_cwd, "merge-base", base_sha, head_sha)
        ns_raw = _git_bytes(src_cwd, "diff", "--name-status", "-z", "--find-renames", f"{base_sha}...{head_sha}")
        entries = gov_runner._parse_name_status_z(ns_raw)
        changed_lines = [entries[k] for k in sorted(entries)]
        (raw / "git.changed_files.txt").write_text(("\n".join(changed_lines) + "\n") if changed_lines else "", encoding="utf-8")
        diff_raw = _git_bytes(src_cwd, "diff", "--find-renames", f"{base_sha}...{head_sha}")
        b_bytes, b_trunc = gov_runner._write_bounded_patch(raw / "git.branch_diff.patch", diff_raw)
        (raw / "git.working_diff.patch").write_text("", encoding="utf-8")
        gov_runner._write_bounded_patch(raw / "git.diff.patch", diff_raw)
        (raw / "git.log.txt").write_text(_git_text(src_cwd, "log", "--no-decorate", "--format=full", f"{merge_base_sha}..{head_sha}") + "\n", encoding="utf-8")
        (raw / "git.status.txt").write_text("", encoding="utf-8")
        snap_meta = {
            "base_status": "resolved",
            "requested_base_ref": base_ref,
            "resolved_base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "head_sha": head_sha,
            "detached": True,
            "branch_commit_count": 1,
            "working_dirty": False,
            "untracked_count": 0,
            "changed_file_count": len(changed_lines),
            "branch_diff_bytes": b_bytes,
            "working_diff_bytes": 0,
            "truncated": b_trunc,
        }
        (raw / "git.meta.json").write_text(json.dumps(snap_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    (raw / "verify.exit").write_text("0\n", encoding="utf-8")
    (raw / "verify.stdout").write_text(f"Offline benchmark replay: pre-verified baseline ({case.get('accept_text', '')})\nRan 1 tests\n", encoding="utf-8")
    (raw / "verify.stderr").write_text("", encoding="utf-8")
    return raw, work_cwd, snap_meta


def run_case(
    case: dict,
    out_root: Path,
    model_override: str = "",
    reviewer_a_override: str = "",
    reviewer_b_override: str = "",
    arbiter_override: str = "",
    pre_mr_mode: str = "auto",
    engine_metadata: dict[str, object] | None = None,
) -> dict:
    _ensure_engine()
    case_dir = out_root / case["name"]
    case_dir.mkdir(parents=True, exist_ok=True)
    raw, work_cwd, snap_meta = _prepare_raw_snapshot(case, case_dir)

    models_cfg = autoloop_ctl.load_models_config()
    resolved_roles = autoloop_ctl.resolve_pre_mr_role_models(models_cfg, explicit_model=model_override)
    rev_a_spec = (reviewer_a_override or "").strip() or resolved_roles["reviewer_a"]
    rev_b_spec = (reviewer_b_override or "").strip() or resolved_roles["reviewer_b"]
    arb_spec = (arbiter_override or "").strip() or resolved_roles["arbiter"]
    base_pre_mr_spec = (model_override or "").strip() or str(models_cfg["pre_mr"])
    fb_spec = str(models_cfg["fallback"])

    reviewer_a_cmd = autoloop_ctl.build_agy_cmd(rev_a_spec)
    reviewer_b_cmd = autoloop_ctl.build_agy_cmd(rev_b_spec)
    arbiter_cmd = autoloop_ctl.build_agy_cmd(arb_spec)
    pre_mr_base_cmd = autoloop_ctl.build_agy_cmd(base_pre_mr_spec)
    fallback_cmd = autoloop_ctl.build_agy_cmd(fb_spec)

    engine_hunt = str((engine_metadata or {}).get("hunt_ref") or "").strip()
    hunt_ref = Path(engine_hunt).resolve() if (engine_hunt and Path(engine_hunt).is_file()) else (AUTOLOOP_DIR / "review-hunt.md").resolve()
    extra_dirs = [str(raw.resolve()), str(hunt_ref.parent.resolve())]
    req_path = str(Path(case.get("req_path") or "").expanduser()) if (case.get("req_path") or "").strip() else ""
    if req_path and Path(req_path).is_file():
        extra_dirs.append(str(Path(req_path).resolve().parent))
    dir_flags: list[str] = []
    seen_dirs: set[str] = set()
    work_real = os.path.realpath(str(work_cwd))
    for d in extra_dirs:
        rd = os.path.realpath(d)
        if os.path.isdir(rd) and os.path.commonpath([rd, work_real]) != work_real and rd not in seen_dirs:
            seen_dirs.add(rd)
            dir_flags.extend(["--add-dir", rd])

    pre_mr_dir = raw / "pre-mr"
    pre_mr_dir.mkdir(parents=True, exist_ok=True)
    role_lock = threading.Lock()
    role_effective_base: dict[str, list[str]] = {}
    role_models: dict[str, dict[str, object]] = {}
    role_elapsed: dict[str, float] = {}

    def _run_one(cmd: list[str], role: str) -> tuple[int, str | None, str, str, float]:
        (pre_mr_dir / f"{role}.argv.json").write_text(json.dumps(cmd, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        rt0 = time.monotonic()
        print(f"  [{case['name']}] -> start {role} ({gov_runner._extract_model_arg(cmd)})", flush=True)
        proc = subprocess.run(cmd, cwd=str(work_cwd), capture_output=True, text=True)
        dt_s = round(time.monotonic() - rt0, 1)
        (pre_mr_dir / f"{role}.stdout").write_text(proc.stdout, encoding="utf-8")
        (pre_mr_dir / f"{role}.stderr").write_text(proc.stderr, encoding="utf-8")
        (pre_mr_dir / f"{role}.exit").write_text(f"{proc.returncode}\n", encoding="utf-8")
        print(f"  [{case['name']}] <- done  {role} (code={proc.returncode}, {dt_s:.1f}s)", flush=True)
        if proc.returncode != 0:
            return proc.returncode, None, "", proc.stderr, dt_s
        sess = None
        events = []
        for ln in proc.stdout.splitlines():
            ev = gov_runner._safe_parse_json_line(ln)
            if ev:
                events.append(ev)
                if ev.get("event") == "init":
                    sess = ev.get("conversation_id") or (ev.get("init") or {}).get("conversation_id")
        res_events = [e for e in events if e.get("event") == "result"]
        res_obj = (res_events[-1].get("result") or {}) if res_events else {}
        if res_obj.get("conversation_id"):
            sess = res_obj["conversation_id"]
        if not res_events or res_obj.get("status") != "SUCCESS":
            return 4, sess, "", str(res_obj.get("error") or res_obj.get("status") or "missing result event"), dt_s
        return 0, sess, (res_obj.get("response") or "").strip(), "", dt_s

    def invoke_role(role: str, prompt: str, resume: str | None, is_arbiter: bool, fallback_prompt: str | None = None):
        role_root = role.split("_supplement_", 1)[0]
        if is_arbiter or role_root == "arbiter":
            default_base = arbiter_cmd
        elif role_root == "reviewer_a":
            default_base = reviewer_a_cmd
        elif role_root == "reviewer_b":
            default_base = reviewer_b_cmd
        else:
            default_base = reviewer_a_cmd
        with role_lock:
            base = list(role_effective_base.get(role_root) or default_base)
        timeout_flags = ["--print-timeout", "900s"]
        cmd = list(base) + timeout_flags + list(dir_flags) + (["--conversation", resume] if resume else []) + ["-p", prompt]
        code, sess, resp, err, dt_s = _run_one(cmd, role)
        used_cmd = cmd
        used_fb = False
        chosen_fb = (
            gov_runner._select_dedup_fallback_cmd(base, [fallback_cmd, pre_mr_base_cmd])
            if (
                code != 0
                and not model_override
                and gov_runner.MODEL_FALLBACK_ERR_RE.search(err)
                and not gov_runner.GUARD_DENY_ERR_RE.search(err)
            )
            else None
        )
        if chosen_fb:
            fb = list(chosen_fb) + timeout_flags + list(dir_flags) + ["-p", fallback_prompt or prompt]
            code, sess, resp, err, fb_dt = _run_one(fb, f"{role}_fallback")
            dt_s = round(dt_s + fb_dt, 1)
            used_cmd = fb
            used_fb = True
            with role_lock:
                role_effective_base[role_root] = list(chosen_fb)
        with role_lock:
            prev_rm = role_models.get(role_root)
            configured_model = (prev_rm or {}).get("configured") or gov_runner._extract_model_arg(default_base)
            prev_fb = bool((prev_rm or {}).get("fallback_used", False))
            role_models[role_root] = {
                "configured": configured_model,
                "effective": gov_runner._extract_model_arg(used_cmd),
                "fallback_used": prev_fb or used_fb,
            }
            role_elapsed[role_root] = round(role_elapsed.get(role_root, 0.0) + dt_s, 1)
        return code, sess, resp, err

    manifest_files = pre_mr.parse_changed_files_manifest(raw / "git.changed_files.txt")
    diff_text = ""
    for pname in ("git.branch_diff.patch", "git.working_diff.patch"):
        pf = raw / pname
        if pf.is_file():
            diff_text += pf.read_text(encoding="utf-8", errors="replace") + "\n"
    use_dual, routing_reason = pre_mr.should_use_dual_pre_mr(pre_mr_mode, manifest_files, diff_text=diff_text)
    effective_routing = {
        "requested_mode": pre_mr_mode,
        "effective_mode": "dual-arbiter" if use_dual else "single",
        "reason": routing_reason,
    }

    t0 = time.monotonic()
    if use_dual:
        res = pre_mr.run_dual_pre_mr_review(
            batch_id=f"bench-{case['name']}",
            raw=raw,
            work_cwd=work_cwd,
            req_path=req_path or "(none)",
            accept_text=case.get("accept_text", ""),
            hunt_ref=str(hunt_ref),
            snap_meta=snap_meta,
            require_real_chain=False,
            invoke_role=invoke_role,
        )
    else:
        repo_context = pre_mr.discover_repo_context_manifest(work_cwd, manifest_files)
        single_prompt = pre_mr.build_blind_reviewer_prompt(
            role="reviewer_a",
            axis_focus=(
                "单路独立预审（positive-allowlist 低风险命中）：覆盖 Spec / Standards / Systemic 变更文件，"
                "确认不存在运行时行为改动、治理规则改动、权限或测试断言削弱；如发现高危候选则输出 P0/P1 并标记 needs_verification。"
            ),
            batch_id=f"bench-{case['name']}",
            raw=raw,
            work_cwd=work_cwd,
            req_path=req_path or "(none)",
            accept_text=case.get("accept_text", ""),
            hunt_ref=str(hunt_ref),
            changed_files=manifest_files,
            repo_context=repo_context,
            snap_meta=snap_meta,
        )
        s_code, s_sess, s_text, s_err = invoke_role("reviewer_a", single_prompt, None, False, single_prompt)
        if s_code != 0:
            res = {
                "cli_code": s_code,
                "cli_err": s_err,
                "session": s_sess,
                "text": f"AUTOLOOP_VERDICT: FAIL\n\nsingle reviewer exited {s_code}: {s_err[:240]}\n",
                "coverage_summary": {"changed_file_count": len(manifest_files), "mode": "single", "ok": False},
                "blocking": [],
                "advisory": [],
                "filtered_out": [],
                "unresolved_high_severity_count": 0,
                "auto_repair_allowed": True,
            }
        else:
            s_payload = pre_mr.extract_json_payload(s_text)
            s_val = pre_mr.validate_blind_review(s_payload, manifest_files)
            s_raw_findings = (s_payload or {}).get("candidates") or (s_payload or {}).get("findings") or []
            if not isinstance(s_raw_findings, list):
                s_raw_findings = []
            s_blk_all, s_adv, s_flt = pre_mr.partition_pre_mr_findings(s_raw_findings, manifest_files)
            s_blk: list[dict] = []
            s_unres: list[dict] = []
            for item in s_blk_all:
                if item.get("triage_bucket") == "needs_verification":
                    s_unres.append({**item, "triage_bucket": "needs_human_verify"})
                else:
                    s_blk.append(item)
            s_report = pre_mr.render_pre_mr_report(
                arbiter_payload={
                    "hunt_summary": f"single-pass ({routing_reason})",
                    "verification_summary": str((s_payload or {}).get("verification_summary") or ""),
                },
                blocking=s_blk,
                advisory=s_adv,
                filtered_out=s_flt,
                unresolved_high_severity=s_unres,
                a_count=len(s_raw_findings),
                b_count=0,
                require_real_chain=False,
                validation_errors=([] if s_val["complete"] else [f"reviewer_a(single) 覆盖校验未闭合：{'; '.join(s_val.get('errors') or [])}"]),
            )
            res = {
                "cli_code": 0,
                "cli_err": "",
                "session": s_sess,
                "text": s_report,
                "coverage_summary": {
                    "changed_file_count": len(manifest_files),
                    "mode": "single",
                    "ok": bool(s_val["complete"]),
                    "validation": s_val,
                },
                "raw_candidates_a": s_raw_findings,
                "blocking": s_blk,
                "advisory": s_adv,
                "filtered_out": s_flt,
                "unresolved_high_severity": s_unres,
                "unresolved_high_severity_count": len(s_unres),
                "auto_repair_allowed": len(s_unres) == 0,
            }
    elapsed_s = round(time.monotonic() - t0, 1)

    report_path = case_dir / "report.md"
    report_path.write_text((res.get("text") or "") + "\n", encoding="utf-8")
    first_line = gov_runner._extract_verdict_line(res.get("text") or "")
    verdict = "PASS" if gov_runner._is_pass_verdict_line(first_line) else "FAIL"
    blocking = res.get("blocking") or []
    advisory = res.get("advisory") or []
    filtered = res.get("filtered_out") or []
    raw_cands_a = (
        _load_role_raw_candidates(pre_mr_dir, "reviewer_a")
        if use_dual
        else [c for c in (res.get("raw_candidates_a") or []) if isinstance(c, dict)]
    )
    raw_cands_b = _load_role_raw_candidates(pre_mr_dir, "reviewer_b") if use_dual else []
    failure_kind = "needs_human_verify" if int(res.get("unresolved_high_severity_count") or 0) > 0 else ""
    case_goldens = case.get("goldens")
    role_attr = score_role_attribution(
        case_goldens,
        reviewer_a_candidates=raw_cands_a,
        reviewer_b_candidates=raw_cands_b,
        final_blocking=blocking,
        final_advisory=advisory,
        verdict=verdict,
        cli_code=int(res.get("cli_code") or 0),
        failure_kind=failure_kind,
    )

    summary = {
        "case": case["name"],
        "description": case.get("description", ""),
        "engine_metadata": engine_metadata or DEFAULT_ENGINE_METADATA,
        "effective_routing": effective_routing,
        "reviewer_a_model": rev_a_spec,
        "reviewer_b_model": rev_b_spec,
        "arbiter_model": arb_spec,
        "role_models": role_models,
        "role_elapsed_seconds": role_elapsed,
        "elapsed_seconds": elapsed_s,
        "cli_code": res.get("cli_code"),
        "verdict": verdict,
        "expected_verdict": case.get("expected_verdict", ""),
        "verdict_match": (verdict == case.get("expected_verdict")) if case.get("expected_verdict") else None,
        "golden_count": case.get("golden_count"),
        "golden_score": role_attr["final_blocking_score"] if isinstance(role_attr, dict) else None,
        "role_attribution": role_attr,
        "blocking_count": len(blocking),
        "advisory_count": len(advisory),
        "filtered_out_count": len(filtered),
        "unresolved_high_severity_count": int(res.get("unresolved_high_severity_count") or 0),
        "blocking_findings": [
            {
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "source": f.get("source"),
                "path": f.get("path"),
                "line": f.get("line"),
                "root_cause": f.get("root_cause"),
            }
            for f in blocking
        ],
        "advisory_findings": [
            {
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "likelihood": f.get("likelihood"),
                "recommended_action": f.get("recommended_action"),
                "source": f.get("source"),
                "path": f.get("path"),
                "line": f.get("line"),
                "root_cause": f.get("root_cause"),
            }
            for f in advisory
        ],
        "report_path": str(report_path),
        "coverage_summary": res.get("coverage_summary"),
    }
    (case_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def rescore_benchmark_dir(out_dir: Path, cases_file: Path) -> dict[str, object]:
    """Deterministically rescore persisted `raw/pre-mr/*.json` outputs against `cases_file` (0 LLM calls, fail-closed on missing raw evidence)."""
    loaded = _load_cases(cases_file)
    summary_path = out_dir / "benchmark_summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"missing benchmark_summary.json: {summary_path}")
    existing = json.loads(summary_path.read_text(encoding="utf-8"))
    existing_results = existing.get("results") if isinstance(existing.get("results"), list) else []
    rescored: list[dict] = []
    for item in existing_results:
        if not isinstance(item, dict):
            continue
        cname = str(item.get("case") or "")
        case_cfg = loaded.get(cname) or {}
        case_dir = out_dir / cname
        pre_mr_dir = case_dir / "raw" / "pre-mr"
        eff_mode = str((item.get("effective_routing") or {}).get("effective_mode") or "dual-arbiter")
        is_dual = eff_mode != "single"
        raw_cli = item.get("cli_code")
        cli_ok = isinstance(raw_cli, int) and not isinstance(raw_cli, bool) and raw_cli == 0
        if cli_ok:
            rev_a = _load_role_raw_candidates(pre_mr_dir, "reviewer_a", strict=True)
            rev_b = _load_role_raw_candidates(pre_mr_dir, "reviewer_b", strict=is_dual) if is_dual else []
            if is_dual:
                arb_path = pre_mr_dir / "arbiter.json"
                if not arb_path.is_file():
                    raise FileNotFoundError(f"missing required raw arbiter evidence: {arb_path}")
                arb_data = json.loads(arb_path.read_text(encoding="utf-8"))
                blocking = [x for x in (arb_data.get("blocking") or []) if isinstance(x, dict)]
                advisory = [x for x in (arb_data.get("advisory") or []) if isinstance(x, dict)]
            else:
                blocking = [x for x in (item.get("blocking_findings") or []) if isinstance(x, dict)]
                advisory = [x for x in (item.get("advisory_findings") or []) if isinstance(x, dict)]
        else:
            rev_a, rev_b, blocking, advisory = [], [], [], []
        failure_kind = "needs_human_verify" if int(item.get("unresolved_high_severity_count") or 0) > 0 else ""
        role_attr = score_role_attribution(
            case_cfg.get("goldens"),
            reviewer_a_candidates=rev_a,
            reviewer_b_candidates=rev_b,
            final_blocking=blocking,
            final_advisory=advisory,
            verdict=str(item.get("verdict") or ""),
            cli_code=int(raw_cli) if (isinstance(raw_cli, int) and not isinstance(raw_cli, bool)) else 1,
            failure_kind=failure_kind,
        )
        updated = dict(item)
        updated["golden_count"] = case_cfg.get("golden_count", item.get("golden_count"))
        updated["golden_score"] = role_attr["final_blocking_score"] if isinstance(role_attr, dict) else None
        updated["role_attribution"] = role_attr
        case_summary_path = case_dir / "summary.json"
        if case_summary_path.is_file():
            case_summary_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        rescored.append(updated)
    agg = {
        "schema": "agy-review-bench-summary/v2",
        "cases_file": str(cases_file.expanduser().resolve()),
        "out_dir": str(out_dir.resolve()),
        "engine_metadata": existing.get("engine_metadata") or DEFAULT_ENGINE_METADATA,
        "aggregate": summarize_benchmark_results(rescored),
        "results": rescored,
    }
    summary_path.write_text(json.dumps(agg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return agg


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline Pre-MR dual-blind review benchmark.")
    ap.add_argument("--cases-file", default=str(DEFAULT_CASES_FILE), help="Local JSON file defining benchmark cases")
    ap.add_argument("--rescore-dir", default="", help="Deterministically rescore an existing benchmark output dir against --cases-file without invoking models")
    ap.add_argument("--case", action="append", default=[], help="Case ID from --cases-file")
    ap.add_argument("--all", action="store_true", help="Run all cases in --cases-file")
    ap.add_argument("--cwd", default="", help="Ad-hoc repo cwd for single custom replay")
    ap.add_argument("--base-ref", default="", help="Ad-hoc base ref")
    ap.add_argument("--head-ref", default="", help="Optional ad-hoc head ref (archived read-only)")
    ap.add_argument("--name", default="custom", help="Ad-hoc case name")
    ap.add_argument("--accept-text", default="", help="Optional ad-hoc intent summary")
    ap.add_argument("--model", default="", help="Optional model override for all roles")
    ap.add_argument("--reviewer-a", default="", help="Optional model override for Reviewer A (Spec/Standards)")
    ap.add_argument("--reviewer-b", default="", help="Optional model override for Reviewer B (Runtime/Counterfactuals)")
    ap.add_argument("--arbiter", default="", help="Optional model override for Arbiter")
    ap.add_argument("--pre-mr-mode", choices=["auto", "dual", "single"], default="auto", help="Routing mode evaluated through should_use_dual_pre_mr")
    ap.add_argument("--engine-root", default="", help="Optional explicit directory containing autoloop_ctl.py/pre_mr_review.py/gov_runner.py (e.g. worktree scripts/)")
    ap.add_argument("--out-dir", default="", help="Optional output directory")
    args = ap.parse_args()

    if args.rescore_dir.strip():
        agg = rescore_benchmark_dir(Path(args.rescore_dir.strip()).expanduser().resolve(), Path(args.cases_file).expanduser())
        print(json.dumps(agg["aggregate"], ensure_ascii=False, indent=2), flush=True)
        print(f"BENCHMARK_SUMMARY: {Path(args.rescore_dir.strip()).expanduser().resolve() / 'benchmark_summary.json'}", flush=True)
        return 0

    global pre_mr, gov_runner, autoloop_ctl
    if args.engine_root.strip():
        pre_mr, gov_runner, autoloop_ctl, active_engine_meta = load_engine(Path(args.engine_root.strip()))
    else:
        pre_mr, gov_runner, autoloop_ctl, active_engine_meta = _ensure_engine()

    out_root = Path(args.out_dir).expanduser().resolve() if args.out_dir else (BENCH_ROOT / time.strftime("%Y%m%d-%H%M%S"))
    out_root.mkdir(parents=True, exist_ok=True)

    cases_to_run: list[dict] = []
    if args.cwd and args.base_ref:
        cases_to_run.append(
            {
                "name": args.name,
                "cwd": args.cwd,
                "base_ref": args.base_ref,
                "head_ref": args.head_ref,
                "accept_text": args.accept_text,
            }
        )
    else:
        loaded = _load_cases(Path(args.cases_file).expanduser())
        selected = list(loaded.keys()) if (args.all or not args.case) else args.case
        if not selected:
            sys.stderr.write(f"No cases found in {args.cases_file}; pass --cwd/--base-ref or create cases.local.json\n")
            return 2
        for cid in selected:
            if cid not in loaded:
                sys.stderr.write(f"Unknown case: {cid!r}\n")
                return 2
            cases_to_run.append(loaded[cid])

    results = []
    for case in cases_to_run:
        print(f"=== Running benchmark case: {case['name']} ===", flush=True)
        res = run_case(
            case,
            out_root,
            model_override=args.model,
            reviewer_a_override=args.reviewer_a,
            reviewer_b_override=args.reviewer_b,
            arbiter_override=args.arbiter,
            pre_mr_mode=args.pre_mr_mode,
            engine_metadata=active_engine_meta,
        )
        results.append(res)
        gs = res.get("golden_score") or {}
        ra = res.get("role_attribution") or {}
        g_str = (
            f"golden={gs.get('recall_numerator')}/{gs.get('recall_denominator')} "
            f"raw={((ra.get('raw_union_score') or {}).get('recall_numerator'))}/{gs.get('recall_denominator')} "
            f"arb_loss={ra.get('arbiter_loss_count', 0)}"
            if isinstance(res.get("golden_score"), dict)
            else "golden=none"
        )
        print(
            f"[{case['name']}] verdict={res['verdict']} (expected={res['expected_verdict']}) "
            f"{g_str} blocking={res['blocking_count']} filtered={res['filtered_out_count']} "
            f"elapsed={res['elapsed_seconds']}s report={res['report_path']}",
            flush=True,
        )

    aggregate = summarize_benchmark_results(results)
    agg = {
        "schema": "agy-review-bench-summary/v2",
        "cases_file": str(Path(args.cases_file).expanduser().resolve()) if not (args.cwd and args.base_ref) else "(ad-hoc)",
        "out_dir": str(out_root),
        "engine_metadata": active_engine_meta,
        "aggregate": aggregate,
        "results": results,
    }
    (out_root / "benchmark_summary.json").write_text(json.dumps(agg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"BENCHMARK_SUMMARY: {out_root / 'benchmark_summary.json'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
