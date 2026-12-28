#!/usr/bin/env python3
"""Read-only, zero-dependency Self-Improvement Memory (SIM) lookup & CRSI decision-reuse CLI.

Author: elvis

Reads `~/.gemini/harness/docs/SIM.md` (`agy-sim/v1` JSON blocks) strictly read-only without
writing any files, persistent indexes, caches, network calls, or model invocations.
Prioritizes failures (`reverted`, `ablation_fail`, `missed`), retired rules (surfacing
`reopen_condition` for human judgment), and high-contrast attempts within a strict output budget
(default: <=3 hits, <=1,200 total characters, <1s local execution).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

HARNESS_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SIM_PATH = HARNESS_ROOT / "docs" / "SIM.md"
SIM_SCHEMA = "agy-sim/v1"
FENCE_OPEN_RE = re.compile(r"^```([a-zA-Z0-9_-]*)[ \t]*$")
FENCE_CLOSE_RE = re.compile(r"^```[ \t]*$")
HEADING_RE = re.compile(r"(?m)^###[ \t]+([^\r\n]+)$")
ASCII_TOKEN_RE = re.compile(r"[a-z0-9_.-]+")
ASCII_SPLIT_RE = re.compile(r"[a-z0-9]+")
CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
QUERY_IDENT_RE = re.compile(r"[a-z0-9_-]{2,}", re.IGNORECASE)

OUTCOME_SIGNAL_PRIORITY = {
    "reverted": 5,
    "ablation_fail": 4,
    "missed": 4,
    "retired": 3,
    "ablation_pass": 2,
    "fixed": 1,
}

OUTCOME_RANK_BOOST = {
    "reverted": 3.5,
    "ablation_fail": 3.0,
    "missed": 3.0,
    "retired": 2.5,
    "ablation_pass": 1.2,
    "fixed": 0.0,
}

FAILURE_OUTCOMES = frozenset({"reverted", "ablation_fail", "missed"})

# General bilingual engineering glossary (no case-specific MR IDs or score literals).
BILINGUAL_SYNONYMS: dict[str, tuple[str, ...]] = {
    "召回": ("recall", "escape", "golden", "benchmark"),
    "漏检": ("recall", "escape", "missed", "discovery"),
    "仲裁": ("arbiter", "refutation", "arbitration", "arbiter_loss"),
    "驳回": ("arbiter", "refutation", "rejection", "confirm_product"),
    "严重度": ("severity", "under_graded", "downgrade"),
    "定级": ("severity", "under_graded", "downgrade"),
    "假召回": ("false", "ablation_fail", "golden", "scoring", "over-credit"),
    "伪召回": ("false", "ablation_fail", "golden", "scoring", "over-credit"),
    "误阻断": ("false_block", "false_positive", "clean_mr", "negative"),
    "退役": ("retired", "retirement", "reopen_condition"),
    "恢复": ("reopen_condition", "retired", "restoration"),
    "门禁": ("harness-guard", "delivery-gate", "pre_mr", "gate", "hook"),
    "推送": ("pre-push", "git_push", "delivery-gate", "git_dir"),
    "跨仓": ("git_dir", "cross-repo", "worktree", "pre-push"),
    "异构": ("heterogeneous", "models.json", "cross-family", "reviewer_b"),
    "降级": ("fallback", "downgrade", "cross-family", "helium"),
    "路由": ("routing", "models.json", "reviewer_a", "reviewer_b"),
    "交接": ("handoff", "extract_session_tail", "ssot"),
    "接力": ("handoff", "extract_session_tail", "ssot"),
    "尾部": ("extract_session_tail", "handoff"),
    "软链": ("symlink", "ssot", "handoff"),
    "外发": ("humanizer", "glab", "external-zh"),
    "去味": ("humanizer", "glab", "ai-slop"),
    "人话": ("humanizer", "glab"),
    "拦截": ("guard", "gate", "block", "harness-guard"),
    "预算": ("budget", "gemini.md", "constitution"),
    "宪法": ("constitution", "gemini.md", "budget"),
    "分诊": ("triage", "watermark", "morning"),
    "水位": ("watermark", "triage", "morning"),
    "基准": ("benchmark", "golden", "recall", "baseline"),
    "评测": ("benchmark", "golden", "recall", "ablation"),
    "标题": ("set_session_title", "hud", "title"),
    "审批": ("override", "ed25519", "delivery"),
    "例外": ("override", "ed25519", "ttl"),
    "挂载": ("mount", "ccg", "retired"),
}

STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "when", "then", "into",
    "not", "are", "was", "were", "has", "have", "had", "will", "can", "may",
    "but", "all", "any", "its", "via", "per", "due", "after", "before", "only",
    "also", "been", "some", "use", "run", "add", "fix", "update", "check",
    "scripts", "docs", "hooks", "config", "skills", "gemini", "harness", "users", "elvis",
})


def _extract_model_family(raw: str) -> str:
    s = (raw or "").strip().lower()
    if "/" in s:
        s = s.rsplit("/", 1)[-1]
    s = s.split(":", 1)[0]
    if not s or s in {"unknown", "none", "n/a"}:
        return ""
    if any(k in s for k in ("gpt", "codex", "openai")) or re.search(r"(?:^|-)o[134](?:$|-)", s):
        return "openai"
    if any(k in s for k in ("claude", "sonnet", "opus", "haiku")):
        return "claude"
    if any(k in s for k in ("gemini", "neon", "carbon", "helium", "hydrogen", "flash")):
        return "gemini"
    for fam in ("grok", "deepseek", "qwen", "llama"):
        if fam in s:
            return fam
    return s.split("-", 1)[0]


def _tokenize_text(text: str, *, expand_synonyms: bool = False) -> set[str]:
    low = (text or "").lower()
    tokens: set[str] = set()
    for m in ASCII_TOKEN_RE.findall(low):
        clean = m.strip(".-_")
        if len(clean) >= 2 and clean not in STOPWORDS:
            tokens.add(clean)
        for part in ASCII_SPLIT_RE.findall(clean):
            if len(part) >= 2 and part not in STOPWORDS:
                tokens.add(part)
    cjk_runs = CJK_RUN_RE.findall(low)
    for run in cjk_runs:
        if len(run) >= 2:
            tokens.add(run)
            for i in range(len(run) - 1):
                tokens.add(run[i : i + 2])
    if expand_synonyms:
        compact = re.sub(r"\s+", "", low)
        extra: set[str] = set()
        for zh_key, en_vals in BILINGUAL_SYNONYMS.items():
            if zh_key in compact or zh_key in tokens:
                for val in en_vals:
                    extra.add(val.lower())
                    for part in ASCII_SPLIT_RE.findall(val.lower()):
                        if len(part) >= 2 and part not in STOPWORDS:
                            extra.add(part)
        # Special phrase normalization ("去 AI 味" -> "humanizer")
        if "ai味" in compact or "去ai" in compact:
            extra.update({"humanizer", "glab", "external"})
        tokens.update(extra)
    return tokens


def _extract_surface_terms(raw_surface: str) -> set[str]:
    low = (raw_surface or "").strip().lower()
    if not low:
        return set()
    terms: set[str] = set()
    for raw_part in re.split(r"[\s,|+{}]+", low):
        part = raw_part.strip("`'\"()[]")
        if not part:
            continue
        p_no_frag = part.split("#", 1)[0]
        base = Path(p_no_frag).name if "/" in p_no_frag else p_no_frag
        if len(base) >= 2 and base not in STOPWORDS:
            terms.add(base)
        stem = base.rsplit(".", 1)[0] if "." in base else base
        if len(stem) >= 2 and stem not in STOPWORDS:
            terms.add(stem)
        if "#" in part:
            frag = part.split("#", 1)[1].strip()
            if len(frag) >= 2:
                terms.add(frag)
        terms.update(_tokenize_text(part, expand_synonyms=False))
    return terms


def _extract_query_identifiers(query_raw: str) -> list[str]:
    """Extract high-specificity explicit identifiers (event/MR numbers, snake/kebab symbols) generically."""
    idents: list[str] = []
    seen: set[str] = set()
    for raw in QUERY_IDENT_RE.findall((query_raw or "").lower()):
        tok = raw.strip("_-")
        if not tok or tok in STOPWORDS:
            continue
        has_digit = any(ch.isdigit() for ch in tok)
        has_sep = ("_" in tok) or ("-" in tok)
        if (has_digit and len(tok) >= 2) or (has_sep and len(tok) >= 4):
            if tok not in seen:
                seen.add(tok)
                idents.append(tok)
    return idents


def _identifier_pattern(ident: str) -> re.Pattern[str]:
    if ident.isdigit():
        return re.compile(r"(?<![0-9])" + re.escape(ident) + r"(?![0-9])", re.IGNORECASE)
    return re.compile(r"(?<![a-z0-9_])" + re.escape(ident) + r"(?![a-z0-9_])", re.IGNORECASE)


def load_sim_entries(sim_path: Path | None = None) -> tuple[list[dict], int]:
    """Strictly read-only, fail-closed parser for `SIM.md`. Returns (entries, total_attempts)."""
    target = sim_path if sim_path is not None else DEFAULT_SIM_PATH
    if not target.is_file():
        raise FileNotFoundError(f"SIM ledger not found: {target}")
    text = target.read_text(encoding="utf-8")
    lines = text.splitlines()

    entries: list[dict] = []
    total_attempts = 0
    current_heading = ""
    in_fence = False
    fence_lang = ""
    fence_start_line = 0
    buf: list[str] = []
    entry_idx = 0

    for lineno, line in enumerate(lines, 1):
        if not in_fence:
            hm = re.match(r"^###[ \t]+(.+)$", line)
            if hm:
                current_heading = hm.group(1).strip()
                continue
            om = FENCE_OPEN_RE.match(line)
            if om:
                in_fence = True
                fence_lang = om.group(1).lower()
                fence_start_line = lineno
                buf = []
                continue
        else:
            if FENCE_CLOSE_RE.match(line):
                if fence_lang == "json":
                    entry_idx += 1
                    payload = "\n".join(buf)
                    try:
                        raw = json.loads(payload)
                    except json.JSONDecodeError as exc:
                        raise ValueError(
                            f"{target}:{fence_start_line} (entry #{entry_idx}): invalid JSON: {exc}"
                        ) from exc
                    if not isinstance(raw, dict):
                        raise ValueError(
                            f"{target}:{fence_start_line} (entry #{entry_idx}): expected JSON object"
                        )
                    if raw.get("schema") != SIM_SCHEMA:
                        raise ValueError(
                            f"{target}:{fence_start_line} (entry #{entry_idx}): unsupported schema {raw.get('schema')!r}"
                        )
                    eid = raw.get("id")
                    if not isinstance(eid, str) or not eid.strip():
                        raise ValueError(
                            f"{target}:{fence_start_line} (entry #{entry_idx}): missing or invalid 'id'"
                        )
                    raw_atts = raw.get("attempts")
                    if not isinstance(raw_atts, list):
                        raise ValueError(
                            f"{target}:{fence_start_line} (entry #{entry_idx}): 'attempts' must be a list"
                        )
                    for att_i, att in enumerate(raw_atts, 1):
                        if not isinstance(att, dict):
                            raise ValueError(
                                f"{target}:{fence_start_line} (entry #{entry_idx}): "
                                f"attempt #{att_i} must be a JSON object, got {type(att).__name__}"
                            )
                    total_attempts += len(raw_atts)
                    entry = dict(raw)
                    entry["_title"] = current_heading
                    entry["_lineno"] = fence_start_line
                    entry["_attempts_count"] = len(raw_atts)
                    entries.append(entry)
                in_fence = False
                fence_lang = ""
                fence_start_line = 0
                buf = []
                continue
            buf.append(line)

    if in_fence and fence_lang == "json":
        raise ValueError(
            f"{target}:{fence_start_line}: unclosed ```json fence (truncated or corrupted SIM ledger)"
        )

    return entries, total_attempts


def _attempt_matches_idents(att: dict, ident_pats: list[re.Pattern[str]]) -> bool:
    if not ident_pats:
        return False
    blob = " ".join(
        str(att.get(k) or "") for k in ("change", "predicted", "observed", "ablation_ref")
    )
    return any(p.search(blob) for p in ident_pats)


def _select_high_signal_attempts(
    attempts: list[dict],
    max_attempts: int = 2,
    *,
    query_idents: list[str] | None = None,
) -> list[dict]:
    if not attempts:
        return []
    ident_pats = [_identifier_pattern(i) for i in (query_idents or [])]
    indexed = list(enumerate(attempts))
    # Sort by outcome signal priority desc, identifier match desc, then recency desc
    ranked = sorted(
        indexed,
        key=lambda pair: (
            OUTCOME_SIGNAL_PRIORITY.get(str(pair[1].get("outcome") or "").strip(), 0),
            1 if _attempt_matches_idents(pair[1], ident_pats) else 0,
            pair[0],
        ),
        reverse=True,
    )
    chosen_indices = [idx for idx, _ in ranked[:max_attempts]]
    if max_attempts >= 2 and len(attempts) >= 2:
        # Prefer the most recent identifier-matching attempt for slot 2 if query named an explicit event/ID;
        # otherwise include the latest attempt for current state visibility.
        matching_other = [
            i for i in range(len(attempts) - 1, -1, -1)
            if i not in chosen_indices and _attempt_matches_idents(attempts[i], ident_pats)
        ]
        if matching_other and not _attempt_matches_idents(attempts[chosen_indices[-1]], ident_pats):
            chosen_indices[-1] = matching_other[0]
        elif not ident_pats:
            latest_idx = len(attempts) - 1
            if latest_idx not in chosen_indices:
                chosen_indices[-1] = latest_idx
    chosen_indices = sorted(set(chosen_indices))
    return [attempts[i] for i in chosen_indices]


def _score_entry(
    entry: dict,
    *,
    surface_raw: str,
    surface_terms: set[str],
    query_raw: str,
    query_tokens: set[str],
) -> tuple[float, list[str]]:
    reasons: list[str] = []
    score = 0.0

    eid = str(entry.get("id") or "").lower()
    title = str(entry.get("_title") or "")
    surface = str(entry.get("surface") or "")
    root_cause = str(entry.get("root_cause") or "")
    origin = str(entry.get("origin_anchor") or "")
    reopen = str(entry.get("reopen_condition") or "")
    status = str(entry.get("status") or "").strip().lower()
    attempts = [a for a in (entry.get("attempts") or []) if isinstance(a, dict)]

    id_title_tokens = _tokenize_text(f"{eid} {title}")
    surface_field_tokens = _extract_surface_terms(surface)
    rc_tokens = _tokenize_text(f"{root_cause} {origin} {reopen}")
    att_text = " ".join(
        f"{a.get('change', '')} {a.get('predicted', '')} {a.get('observed', '')} {a.get('outcome', '')} {a.get('ablation_ref', '')}"
        for a in attempts
    )
    att_tokens = _tokenize_text(att_text)
    all_entry_low = f"{eid} {title} {surface} {root_cause} {reopen} {att_text}".lower()

    # 1. Surface matching
    if surface_raw:
        s_low = surface_raw.strip().lower()
        s_base = Path(s_low.split("#", 1)[0]).name if "/" in s_low else s_low.split("#", 1)[0]
        if s_base and s_base in surface.lower():
            score += 8.0
            reasons.append(f"surface_exact:{s_base}")
        elif s_base and s_base in all_entry_low:
            score += 3.5
            reasons.append(f"surface_mentioned:{s_base}")
        surf_overlap = surface_terms & surface_field_tokens
        if surf_overlap:
            score += min(6.0, 2.0 * len(surf_overlap))
            reasons.append(f"surface_tokens:{','.join(sorted(surf_overlap)[:3])}")
        else:
            att_surf_overlap = surface_terms & (id_title_tokens | rc_tokens | att_tokens)
            if att_surf_overlap:
                score += min(3.0, 1.0 * len(att_surf_overlap))

    # 2. Query matching (with field weights & gentle normalization)
    if query_tokens:
        hit_id_title = query_tokens & id_title_tokens
        hit_surface = query_tokens & surface_field_tokens
        hit_rc = query_tokens & rc_tokens
        hit_att = query_tokens & att_tokens
        q_score = (
            3.0 * len(hit_id_title)
            + 2.4 * len(hit_surface)
            + 2.2 * len(hit_rc)
            + min(6.0, 1.1 * len(hit_att))
        )
        # Bonus for explicit ID/PR/code literal substring hits (e.g. "pr42", "issue-123", "spec-lite", "git_dir")
        for lit in re.findall(r"[a-z0-9_-]{3,}", query_raw.lower()):
            if lit not in STOPWORDS and lit in all_entry_low:
                q_score += 2.2
        score += q_score
        matched_summary = sorted((hit_id_title | hit_surface | hit_rc | hit_att))[:4]
        if matched_summary:
            reasons.append(f"query_hits:{','.join(matched_summary)}")

    # If neither surface nor query matched at all, return 0 (never return unrelated entries!)
    if score <= 0.0:
        return 0.0, []

    # 3. High-signal outcome boost (prioritize failures, contrasts, rollbacks, and retired rules)
    outcomes = {str(a.get("outcome") or "").strip().lower() for a in attempts}
    max_boost = max((OUTCOME_RANK_BOOST.get(o, 0.0) for o in outcomes), default=0.0)
    if status == "retired":
        max_boost = max(max_boost, OUTCOME_RANK_BOOST["retired"])
    if max_boost > 0.0:
        score += max_boost
        reasons.append(f"signal_boost:+{max_boost:.1f}")

    return round(score, 3), reasons


def search_sim_entries(
    entries: list[dict],
    *,
    surface: str = "",
    query: str = "",
    limit: int = 3,
    target_model: str = "",
    include_retired: bool = True,
) -> dict[str, object]:
    """Search parsed SIM entries read-only and return structured top-K decision-reuse context."""
    t0 = time.monotonic()
    surface_clean = (surface or "").strip()
    query_clean = (query or "").strip()
    eff_limit = max(1, min(int(limit), 10))
    surface_terms = _extract_surface_terms(surface_clean) if surface_clean else set()
    query_tokens = _tokenize_text(query_clean, expand_synonyms=True) if query_clean else set()
    target_family = _extract_model_family(target_model)

    scored: list[tuple[float, int, dict, list[str]]] = []
    for idx, entry in enumerate(entries):
        if not include_retired and str(entry.get("status") or "").strip().lower() == "retired":
            continue
        if not surface_clean and not query_clean:
            # No filter: prioritize highest-signal entries (failures/retired/watching first, then recency)
            atts = [a for a in (entry.get("attempts") or []) if isinstance(a, dict)]
            outcomes = {str(a.get("outcome") or "").strip().lower() for a in atts}
            sig = max((OUTCOME_RANK_BOOST.get(o, 0.0) for o in outcomes), default=0.0)
            if str(entry.get("status") or "").strip().lower() == "retired":
                sig = max(sig, OUTCOME_RANK_BOOST["retired"])
            scored.append((sig + 0.01 * idx, idx, entry, ["default_signal_rank"]))
        else:
            sc, reasons = _score_entry(
                entry,
                surface_raw=surface_clean,
                surface_terms=surface_terms,
                query_raw=query_clean,
                query_tokens=query_tokens,
            )
            if sc > 0.0:
                scored.append((sc, idx, entry, reasons))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    top_items = scored[:eff_limit]

    query_idents = _extract_query_identifiers(query_clean)
    hits: list[dict[str, object]] = []
    for sc, _idx, entry, reasons in top_items:
        attempts = [a for a in (entry.get("attempts") or []) if isinstance(a, dict)]
        selected_atts = _select_high_signal_attempts(attempts, max_attempts=2, query_idents=query_idents)
        outcomes = [str(a.get("outcome") or "").strip() for a in attempts]
        hist_models = list(dict.fromkeys(str(a.get("model") or "").strip() for a in attempts if a.get("model")))
        hist_families = {_extract_model_family(m) for m in hist_models if _extract_model_family(m)}
        has_fail_or_revert = any(o in FAILURE_OUTCOMES for o in outcomes)
        is_retired = str(entry.get("status") or "").strip().lower() == "retired"
        cross_model = bool(target_family and hist_families and target_family not in hist_families)
        transfer_note = ""
        if target_model.strip():
            src_lbl = "/".join(hist_models[:2]) or "unknown"
            if cross_model:
                transfer_note = (
                    f"跨模型迁移({src_lbl}->{target_model.strip()}): 沿用根因/理由,实现须按目标模型重评。"
                )
            elif not hist_families:
                transfer_note = f"历史模型未记录(->{target_model.strip()}): 沿用根因,实现须重评。"
            else:
                transfer_note = f"同家族({src_lbl}->{target_model.strip()}): 复用根因,核对环境变化。"

        ablation_refs = list(
            dict.fromkeys(str(a.get("ablation_ref") or "").strip() for a in selected_atts if a.get("ablation_ref"))
        )
        hits.append({
            "id": str(entry.get("id") or ""),
            "lineno": int(entry.get("_lineno") or 0),
            "title": str(entry.get("_title") or ""),
            "status": str(entry.get("status") or ""),
            "surface": str(entry.get("surface") or ""),
            "root_cause": str(entry.get("root_cause") or ""),
            "origin_anchor": str(entry.get("origin_anchor") or ""),
            "retirement_basis": str(entry.get("retirement_basis") or ""),
            "reopen_condition": str(entry.get("reopen_condition") or ""),
            "total_attempts": len(attempts),
            "outcomes": outcomes,
            "has_failure_or_revert": has_fail_or_revert,
            "is_retired": is_retired,
            "historical_models": hist_models,
            "cross_model_transfer": cross_model,
            "model_transfer_note": transfer_note,
            "selected_attempts": [
                {
                    "date": str(a.get("date") or ""),
                    "model": str(a.get("model") or ""),
                    "outcome": str(a.get("outcome") or ""),
                    "change": str(a.get("change") or ""),
                    "predicted": str(a.get("predicted") or ""),
                    "observed": str(a.get("observed") or ""),
                    "ablation_ref": str(a.get("ablation_ref") or ""),
                }
                for a in selected_atts
            ],
            "ablation_refs": ablation_refs,
            "score": sc,
            "match_reasons": reasons,
        })

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "schema": "agy-sim-lookup/v1",
        "surface": surface_clean,
        "query": query_clean,
        "target_model": target_model.strip(),
        "limit": eff_limit,
        "entries_scanned": len(entries),
        "attempts_scanned": sum(int(e.get("_attempts_count") or 0) for e in entries),
        "total_matched": len(scored),
        "returned_count": len(hits),
        "elapsed_ms": elapsed_ms,
        "crsi_principles": [
            "优先复用已有根因诊断（root_cause），仅当旧诊断无法解释新问题时新建条目。",
            "理由（rationale）可跨模型沿用，但具体实现与阈值须按当前模型与环境重新评估。",
            "已失败/回滚（reverted/ablation_fail/missed）方向无新证据禁止直接重试。",
            "命中已退役（retired）规则时核查 reopen_condition，仅人工确认触发条件后方可重审。",
        ],
        "hits": hits,
    }


DIAGNOSTIC_CLAUSE_RE = re.compile(
    r"(?:recall=|arbiter_loss=|severity_under_graded=|discovery|false_block=|reverted|ablation_fail|over-credit|false-match|reopen|legacy_loss=|fallback=)",
    re.IGNORECASE,
)


def _clip_line(text: str, max_len: int) -> str:
    clean = " ".join((text or "").strip().split())
    if max_len <= 0:
        return ""
    if len(clean) <= max_len:
        return clean
    if max_len <= 1:
        return clean[:max_len]
    return clean[: max_len - 1].rstrip() + "…"


def _extract_signal_snippet(
    text: str,
    query_tokens: set[str],
    max_len: int,
    *,
    query_idents: list[str] | None = None,
) -> str:
    """Pick the highest-signal clause(s) from verbose `observed` text within `max_len`."""
    clean = " ".join((text or "").strip().split())
    if max_len <= 0:
        return ""
    if len(clean) <= max_len:
        return clean
    ident_pats = [_identifier_pattern(i) for i in (query_idents or [])]
    clauses = [c.strip() for c in re.split(r"(?:\.\s+|;\s+|；|。)", clean) if c.strip()]
    if len(clauses) <= 1:
        clauses = [clean]

    scored: list[tuple[float, int, str]] = []
    for idx, cl in enumerate(clauses):
        toks = _tokenize_text(cl, expand_synonyms=False)
        s = 0.0
        if ident_pats:
            s += 6.0 * sum(1 for p in ident_pats if p.search(cl))
        if query_tokens:
            s += 2.2 * len(toks & query_tokens)
        s += 2.5 * len(DIAGNOSTIC_CLAUSE_RE.findall(cl))
        if idx == 0:
            s += 0.6
        scored.append((s, idx, cl))

    scored.sort(key=lambda item: (item[0], -item[1]), reverse=True)
    best_s, best_idx, best_cl = scored[0]
    if best_s <= 0.6:
        return _clip_line(clean, max_len)
    # Try combining top clause with second best (preserving original order) if budget allows
    picked = [(best_idx, best_cl)]
    if len(scored) >= 2 and scored[1][0] > 0.6 and len(best_cl) + 25 < max_len:
        picked.append((scored[1][1], scored[1][2]))
        picked.sort(key=lambda x: x[0])
        joined = "; ".join(c for _, c in picked)
        if len(joined) <= max_len:
            return joined
    if len(best_cl) > max_len:
        # First, if an explicit query identifier matches later inside a long clause, anchor the window there
        if ident_pats:
            match_positions = [m.start() for p in ident_pats for m in [p.search(best_cl)] if m]
            if match_positions:
                first_pos = min(match_positions)
                if first_pos > 24:
                    win_lo = max(0, first_pos - 36)
                    prefix_slice = best_cl[win_lo:first_pos]
                    # Prefer starting cleanly after a local sub-clause delimiter (': ', ', ', ' — ')
                    anchor = None
                    for sep in (": ", " — ", " - ", ", "):
                        sp = prefix_slice.rfind(sep)
                        if sp >= 0:
                            cand = win_lo + sp + len(sep)
                            if anchor is None or cand > anchor:
                                anchor = cand
                    if anchor is None:
                        sp_space = best_cl.rfind(" ", max(0, first_pos - 20), first_pos)
                        anchor = (sp_space + 1) if sp_space >= 0 else max(0, first_pos - 12)
                    return _clip_line(best_cl[anchor:], max_len)
        # Otherwise, if a long comma-separated clause contains key=value diagnostic metrics, jump to the first metric segment
        sub_parts = [p.strip() for p in best_cl.split(",") if p.strip()]
        if len(sub_parts) >= 3:
            first_sig = next(
                (i for i, p in enumerate(sub_parts) if DIAGNOSTIC_CLAUSE_RE.search(p)),
                0,
            )
            if first_sig > 0:
                best_cl = ", ".join(sub_parts[first_sig:])
    return _clip_line(best_cl, max_len)


def _short_surface(surface: str, max_len: int = 44) -> str:
    clean = (surface or "").strip()
    if len(clean) <= max_len:
        return clean
    parts = [p.strip() for p in re.split(r"\s*\+\s*", clean) if p.strip()]
    compact_parts: list[str] = []
    for p in parts[:2]:
        base = Path(p.split("#", 1)[0]).name if "/" in p.split("#", 1)[0] else p.split("#", 1)[0]
        frag = f"#{p.split('#', 1)[1]}" if "#" in p else ""
        compact_parts.append(f"{base}{frag}")
    joined = " + ".join(compact_parts)
    return _clip_line(joined or clean, max_len)


def _render_hit_block(
    idx: int,
    h: dict[str, object],
    *,
    budget: int,
    query_tokens: set[str],
    query_idents: list[str] | None = None,
) -> str:
    """Render one hit strictly within `budget` chars while preserving full reopen_condition and mandatory warnings."""
    hid = str(h.get("id") or "")
    lineno = int(h.get("lineno") or 0)
    st = str(h.get("status") or "")
    surf = _short_surface(str(h.get("surface") or ""), 38)
    head_line = _clip_line(f"{idx}. [{hid}] ({st}) {surf}", max(24, min(budget, 86)))

    # Build non-reopen mandatory lines first so we know exact space available for full reopen_condition
    other_mandatory: list[str] = []
    if h.get("has_failure_or_revert"):
        other_mandatory.append("⚠含失败/反差: 无新证据禁直接重试原方案。")
    if h.get("model_transfer_note"):
        other_mandatory.append(f"⇄{_clip_line(str(h['model_transfer_note']), min(92, max(44, budget // 3)))}")

    mandatory_lines: list[str] = []
    if h.get("is_retired"):
        rc_cond = " ".join(str(h.get("reopen_condition") or "").strip().split())
        if rc_cond:
            other_cost = sum(len(x) + 1 for x in other_mandatory)
            avail_rc = budget - len(head_line) - other_cost - 1
            full_rc_line = f"⚠重开(人工): {rc_cond}"
            if len(full_rc_line) <= avail_rc:
                # Preserve the FULL reopen_condition unclipped; compress background prose first
                mandatory_lines.append(full_rc_line)
            else:
                loc = f"#{hid}:L{lineno}" if lineno > 0 else f"#{hid}"
                inc_prefix = f"⚠重开(人工,未完整,须查SIM原文{loc}): "
                if avail_rc > len(inc_prefix) + 12:
                    mandatory_lines.append(f"{inc_prefix}{_clip_line(rc_cond, avail_rc - len(inc_prefix))}")
                else:
                    mandatory_lines.append(_clip_line(f"⚠重开(未完整,查{loc}): {rc_cond}", max(12, avail_rc)))
        else:
            mandatory_lines.append("⚠已退役(缺reopen_condition,禁自动恢复)")
    mandatory_lines.extend(other_mandatory)

    # Shrink mandatory lines gracefully only under extreme tiny custom --max-chars
    mandatory_cost = sum(len(x) + 1 for x in mandatory_lines)
    if len(head_line) + mandatory_cost > budget:
        shrunk_mandatory: list[str] = []
        rem_m = max(0, budget - len(head_line))
        for ml in mandatory_lines:
            if rem_m <= 4:
                break
            take = min(len(ml), max(12, rem_m - 1))
            shrunk_mandatory.append(_clip_line(ml, take))
            rem_m -= len(shrunk_mandatory[-1]) + 1
        mandatory_lines = shrunk_mandatory
        mandatory_cost = sum(len(x) + 1 for x in mandatory_lines)

    rem = budget - len(head_line) - mandatory_cost
    body_lines: list[str] = []

    sel_atts = list(h.get("selected_attempts") or [])[:2]
    rc_raw = str(h.get("root_cause") or "")

    if rem >= 32:
        # Allocate ~28% of remaining prose budget to root_cause, ~72% to attempts (with metrics)
        if sel_atts:
            rc_alloc = min(len(rc_raw) + 3, max(24, int(rem * 0.28)))
            rc_line = f"根因:{_clip_line(rc_raw, max(16, rc_alloc - 3))}"
            body_lines.append(rc_line)
            rem -= len(rc_line) + 1
        else:
            rc_line = f"根因:{_clip_line(rc_raw, max(16, rem - 4))}"
            body_lines.append(rc_line)
            rem -= len(rc_line) + 1

    if sel_atts and rem >= 26:
        # Decide cleanly whether 2 attempts both fit (never silently drop a failure/revert attempt due to longer label)
        can_fit_two = False
        if len(sel_atts) >= 2:
            p0 = f"- [{sel_atts[0].get('outcome', '')}|{sel_atts[0].get('model', '')}] "
            p1 = f"- [{sel_atts[1].get('outcome', '')}|{sel_atts[1].get('model', '')}] "
            can_fit_two = (len(p0) + len(p1) + 34) <= rem

        if not can_fit_two:
            # Pick the highest-signal attempt (reverted > ablation_fail/missed > retired > ablation_pass > fixed, tie -> latest)
            best_idx = max(
                range(len(sel_atts)),
                key=lambda i: (
                    OUTCOME_SIGNAL_PRIORITY.get(str(sel_atts[i].get("outcome") or "").strip(), 0),
                    i,
                ),
            )
            att = sel_atts[best_idx]
            prefix = f"- [{att.get('outcome', '')}|{att.get('model', '')}] "
            obs_alloc = rem - len(prefix) - 1
            if obs_alloc >= 10:
                snip = _extract_signal_snippet(
                    str(att.get("observed") or ""),
                    query_tokens,
                    obs_alloc,
                    query_idents=query_idents,
                )
                body_lines.append(f"{prefix}{snip}")
        else:
            # Both fit: allocate proportional to prefix length + payload weight (40% / 60% of payload)
            p0 = f"- [{sel_atts[0].get('outcome', '')}|{sel_atts[0].get('model', '')}] "
            p1 = f"- [{sel_atts[1].get('outcome', '')}|{sel_atts[1].get('model', '')}] "
            payload_rem = rem - len(p0) - len(p1) - 2
            # If slot 0 is a failure/revert and query has explicit identifiers, give slot 0 at least 55% payload
            w0 = 0.56 if (query_idents and str(sel_atts[0].get("outcome") or "") in FAILURE_OUTCOMES) else 0.40
            alloc0 = max(14, int(payload_rem * w0))
            obs_allocs = [alloc0, max(14, payload_rem - alloc0)]
            for att, prefix, obs_alloc in zip(sel_atts[:2], (p0, p1), obs_allocs):
                ref = str(att.get("ablation_ref") or "").strip()
                ref_name = Path(ref).name if ref else ""
                ref_tag = f" [{ref_name}]" if ref_name and (obs_alloc - len(ref_name) - 3) >= 135 else ""
                eff_obs = obs_alloc - len(ref_tag)
                if eff_obs < 10:
                    continue
                snip = _extract_signal_snippet(
                    str(att.get("observed") or ""),
                    query_tokens,
                    eff_obs,
                    query_idents=query_idents,
                )
                body_lines.append(f"{prefix}{snip}{ref_tag}")

    lines = [head_line, *body_lines, *mandatory_lines]
    block = "\n".join(lines)
    # Final hard invariant check: if rounding caused > budget by a few chars, trim body_lines first (never mandatory_lines!)
    while len(block) > budget and body_lines:
        over = len(block) - budget
        last = body_lines[-1]
        if len(last) - over >= 18:
            body_lines[-1] = _clip_line(last, len(last) - over)
        else:
            body_lines.pop()
        block = "\n".join([head_line, *body_lines, *mandatory_lines])
    if len(block) > budget:
        block = _clip_line(block, budget)
    return block


def format_lookup_text(result: dict[str, object], *, max_chars: int = 1200) -> str:
    """Format SIM lookup result into concise human/agent text strictly within `max_chars`."""
    hits = result.get("hits") if isinstance(result.get("hits"), list) else []
    n_entries = int(result.get("entries_scanned") or 0)
    n_atts = int(result.get("attempts_scanned") or 0)
    target_model = str(result.get("target_model") or "").strip()
    query_raw = str(result.get("query") or "")
    query_tokens = _tokenize_text(query_raw, expand_synonyms=True)
    query_idents = _extract_query_identifiers(query_raw)

    header = f"[SIM检索] 命中{len(hits)}/{n_entries}条({n_atts}次尝试,只读)"
    if target_model:
        header += f" | 目标:{target_model}"

    if not hits:
        lines = [
            header,
            "未命中相关 SIM 历史尝试。",
            "历史依据建议：未命中相关尝试，新增假设为 <待写明>。",
            "CRSI：仅当结果会改变下次优化决策时沉淀至 SIM。",
        ]
        rendered = "\n".join(lines)
        return rendered if len(rendered) <= max_chars else _clip_line(rendered, max_chars)

    footer = "CRSI: 沿用根因/理由,跨模型重评实现; 失败无新证据禁重试; 计划补1句「历史依据」。"
    # Total separators = (len(hits) + 1) newlines between header, blocks..., footer
    sep_cost = len(hits) + 1
    avail = max_chars - len(header) - len(footer) - sep_cost
    if avail < 60:
        footer = ""
        sep_cost = len(hits)
        avail = max(16, max_chars - len(header) - sep_cost)

    # Weight rank-1 higher so primary root-cause evidence gets richer detail
    if len(hits) == 1:
        weights = [1.0]
    elif len(hits) == 2:
        weights = [0.58, 0.42]
    elif len(hits) == 3:
        weights = [0.50, 0.25, 0.25]
    else:
        weights = [1.0 / len(hits)] * len(hits)

    min_slot = min(48, max(16, avail // len(hits)))
    blocks: list[str] = []
    remaining_avail = avail
    for idx, (h, w) in enumerate(zip(hits, weights), 1):
        left_count = len(hits) - idx
        b_budget = remaining_avail if left_count == 0 else max(min_slot, int(avail * w))
        b_budget = min(b_budget, max(min_slot, remaining_avail - left_count * min_slot))
        blk = _render_hit_block(
            idx,
            h,
            budget=b_budget,
            query_tokens=query_tokens,
            query_idents=query_idents,
        )
        blocks.append(blk)
        remaining_avail = max(0, remaining_avail - len(blk))

    parts = [header, *blocks] + ([footer] if footer else [])
    rendered = "\n".join(parts)
    if len(rendered) <= max_chars:
        return rendered

    # Final safety clamp: trim last block's prose if somehow over by 1-2 chars
    over = len(rendered) - max_chars
    if blocks and len(blocks[-1]) > over + 16:
        blocks[-1] = _render_hit_block(
            len(blocks),
            hits[-1],
            budget=max(16, len(blocks[-1]) - over),
            query_tokens=query_tokens,
            query_idents=query_idents,
        )
        rendered = "\n".join([header, *blocks] + ([footer] if footer else []))
    return rendered[:max_chars] if len(rendered) > max_chars else rendered


def lookup_sim(
    *,
    sim_path: Path | None = None,
    surface: str = "",
    query: str = "",
    limit: int = 3,
    target_model: str = "",
    include_retired: bool = True,
    max_chars: int = 1200,
    reserve_newline: bool = False,
) -> tuple[dict[str, object], str]:
    if int(limit) < 1 or int(limit) > 10:
        raise ValueError(f"limit must be in 1..10, got {limit}")
    if int(max_chars) < 120:
        raise ValueError(f"max_chars must be >= 120, got {max_chars}")
    entries, _ = load_sim_entries(sim_path)
    res = search_sim_entries(
        entries,
        surface=surface,
        query=query,
        limit=limit,
        target_model=target_model,
        include_retired=include_retired,
    )
    res["sim_path"] = str((sim_path or DEFAULT_SIM_PATH).resolve())
    eff_budget = int(max_chars) - (1 if reserve_newline else 0)
    text = format_lookup_text(res, max_chars=eff_budget)
    return res, text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only SIM lookup CLI (<=3 hits, <=1,200 chars, <1s, zero writes)."
    )
    ap.add_argument("--sim-file", default=str(DEFAULT_SIM_PATH), help="Path to SIM.md ledger")
    ap.add_argument("--surface", default="", help="Target file/module/mechanism surface to match")
    ap.add_argument("--query", default="", help="Free-text problem/symptom/mechanism query")
    ap.add_argument("--limit", type=int, default=3, help="Max entries to return (default: 3)")
    ap.add_argument("--max-chars", type=int, default=1200, help="Hard character budget for text output (default: 1200)")
    ap.add_argument("--target-model", default="", help="Optional current/target model to emit CRSI transfer note")
    ap.add_argument("--exclude-retired", action="store_true", help="Exclude retired SIM entries")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON instead of compact text")
    args = ap.parse_args(argv)

    try:
        res, text = lookup_sim(
            sim_path=Path(args.sim_file).expanduser(),
            surface=args.surface,
            query=args.query,
            limit=args.limit,
            target_model=args.target_model,
            include_retired=not args.exclude_retired,
            max_chars=args.max_chars,
            reserve_newline=not args.json,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        sys.stderr.write(f"SIM_LOOKUP_ERROR: {exc}\n")
        return 2

    if args.json:
        sys.stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
