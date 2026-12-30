#!/usr/bin/env python3
"""AGY Harness 2.0 self-check & anti-bloat budget gate.

Author: elvis
Supports two modes:
1. Default runtime check (`--home <dir>`, default `$HOME`):
   - L1 GEMINI.md byte budget hard ceiling (<= 3,500 bytes, zero retired residue).
   - L0 hooks.json integrity (readonly-review-guard + harness-guard PreToolUse & flat Stop active) & agy-readonly-review SHA-256 check.
   - models.json well-formed model spec validation.
   - AGY skill discovery directories clean: 4 base core skills + 1 Track-3 change gate (`openspec-change-gate` recommended or standalone `spec-lite`), no dangling symlinks.
2. Repository check (`--repo-check`):
   - Validates this repository's shipped templates, models.json, hooks.example.json, PINNED_SHA256 consistency,
     hook permissions, and all 5 bundled SKILL.md frontmatters without touching $HOME.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shlex
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GEMINI_MD_BYTE_LIMIT = 3500
COMBINED_L1_BYTE_LIMIT = 6500
BASE_CORE_SKILLS = (
    "autoloop",
    "deep-probe",
    "deep-research",
    "handoff-new-window",
)
TRACK3_GATE_SKILLS = (
    "openspec-change-gate",
    "spec-lite",
)
REQUIRED_CORE_SKILLS = (
    "autoloop",
    "spec-lite",
    "deep-probe",
    "deep-research",
    "handoff-new-window",
)
HARNESS_ONLY_SKILLS = frozenset({
    "autoloop",
    "spec-lite",
    "deep-probe",
    "handoff-new-window",
})
RETIRED_SKILLS = frozenset({
    "codex-brief-antigravity-review",
    "gemini-pro-speed",
    "grok-cc",
    "openspec-superpower-change",
})
FORBIDDEN_RESIDUE = (
    "CROSS_CLI_GOVERNANCE_BEGIN",
    "[CCG-001]",
    "[CCG-014]",
    "pi -p",
    "grok-cc",
)
SIM_SCHEMA = "agy-sim/v1"
SIM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SIM_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SIM_STATUSES = frozenset({"active", "watching", "retired"})
SIM_RETIREMENT_BASES = frozenset({
    "mechanical-superseded",
    "ablation-internalized",
    "obsolete-surface",
})
SIM_OUTCOMES = frozenset({
    "fixed",
    "missed",
    "reverted",
    "ablation_pass",
    "ablation_fail",
    "retired",
})
SIM_JSON_BLOCK_RE = re.compile(r"(?ms)^```json[ \t]*\r?\n(.*?)\r?\n```[ \t]*$")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_valid_model_spec(val: object) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s or s.startswith("-") or "\x00" in s or any(ch.isspace() or ord(ch) < 32 for ch in s):
        return False
    if "/" in s:
        provider, rest = s.split("/", 1)
        if not provider or not rest or rest.startswith("-") or "/" in rest:
            return False
    else:
        rest = s
    if ":" in rest:
        model, effort = rest.rsplit(":", 1)
        if not model or not effort or ":" in model:
            return False
    return True


def _command_matches_path(raw_cmd: object, expected: Path, home: Path) -> bool:
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return False
    expanded = raw_cmd.strip().replace("$HOME", str(home))
    if expanded.startswith("~/"):
        expanded = str(home / expanded[2:])
    return Path(expanded).resolve() == expected.resolve()


def _stop_command_matches(raw_cmd: object, expected: Path, home: Path) -> bool:
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return False
    expanded = raw_cmd.strip().replace("$HOME", str(home))
    try:
        parts = shlex.split(expanded)
    except ValueError:
        return False
    if not parts:
        return False
    script_tok = parts[0]
    if script_tok.startswith("~/"):
        script_tok = str(home / script_tok[2:])
    if Path(script_tok).resolve() != expected.resolve():
        return False
    rest = parts[1:]
    if "--event=stop" in rest:
        return True
    for i, tok in enumerate(rest):
        if tok == "--event" and i + 1 < len(rest) and rest[i + 1].strip().lower() == "stop":
            return True
    return False


def _load_python_script(mod_name: str, script_path: Path):
    loader = importlib.machinery.SourceFileLoader(mod_name, str(script_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _combined_l1_bytes(gemini_md: Path, config_agents_md: Path | None = None) -> tuple[int, int, int]:
    """Return (gemini_bytes, agents_bytes, deduped_combined_bytes) without double-counting links."""
    gemini_size = len(gemini_md.read_bytes()) if gemini_md.is_file() else 0
    agents_size = len(config_agents_md.read_bytes()) if (config_agents_md is not None and config_agents_md.is_file()) else 0
    if config_agents_md is not None and gemini_md.is_file() and config_agents_md.is_file():
        if os.path.samefile(gemini_md, config_agents_md):
            return gemini_size, agents_size, gemini_size
    return gemini_size, agents_size, gemini_size + agents_size


def _check_extra_global_entry_absent(path: Path, label: str) -> str | None:
    if path.is_symlink():
        target = os.readlink(path)
        if not path.exists():
            return f"Unexpected dangling {label} symlink: {path} -> {target}"
        return f"Unexpected {label} symlink alias: {path} -> {target}"
    if path.exists():
        return f"Unexpected extra {label} present (zero-drift baseline violation): {path}"
    return None


def _check_global_rules_zero_drift(home: Path) -> list[str]:
    errs: list[str] = []
    extra_rule_files = (
        home / ".gemini" / "AGENTS.md",
        home / ".gemini" / "config" / "GEMINI.md",
    )
    extra_manifests = (
        home / ".gemini" / "config" / "rules.json",
        home / ".gemini" / "config" / "skills.json",
    )
    rules_dir = home / ".gemini" / "config" / "rules"

    for rule_file in extra_rule_files:
        msg = _check_extra_global_entry_absent(rule_file, "global rule file")
        if msg:
            errs.append(msg)
    for manifest in extra_manifests:
        msg = _check_extra_global_entry_absent(manifest, "global discovery manifest")
        if msg:
            errs.append(msg)

    if rules_dir.is_symlink():
        target = os.readlink(rules_dir)
        kind = "symlink" if rules_dir.exists() else "dangling symlink"
        errs.append(f"Unexpected {kind} at {rules_dir} -> {target} (zero-drift baseline violation)")
        return errs
    if not rules_dir.exists():
        return errs
    if not rules_dir.is_dir():
        errs.append(f"Expected absent or empty directory at {rules_dir}, found non-directory entry")
        return errs

    def _on_walk_error(exc: OSError) -> None:
        errs.append(f"Failed to scan {rules_dir} (unreadable/error, fail-closed): {exc}")

    for dirpath, dirnames, filenames in os.walk(rules_dir, followlinks=False, onerror=_on_walk_error):
        base = Path(dirpath)
        for dname in sorted(dirnames):
            dpath = base / dname
            if dpath.is_symlink():
                errs.append(
                    f"Unexpected symlink subdirectory inside {rules_dir}: {dpath} -> {os.readlink(dpath)}"
                )
        for fname in sorted(filenames):
            fpath = base / fname
            if fname.lower() == ".ds_store" and not os.path.islink(fpath):
                continue
            errs.append(f"Unexpected entry inside {rules_dir} (zero-drift baseline violation): {fpath}")
    return errs


def check_l1_constitution(gemini_md: Path, config_agents_md: Path | None = None) -> tuple[list[str], int]:
    errs: list[str] = []
    if not gemini_md.is_file():
        return [f"Missing {gemini_md}"], 0
    raw = gemini_md.read_bytes()
    size, _agents_size, combined = _combined_l1_bytes(gemini_md, config_agents_md)
    if size > GEMINI_MD_BYTE_LIMIT:
        errs.append(
            f"{gemini_md} exceeds hard byte ceiling: {size} B > {GEMINI_MD_BYTE_LIMIT} B "
            "(one-in, one-out: prune prose or move constraint into L0 hook/code)"
        )
    text = raw.decode("utf-8")
    for token in FORBIDDEN_RESIDUE:
        if token in text:
            errs.append(f"{gemini_md} contains retired residue token: {token!r}")
    if config_agents_md is not None and config_agents_md.is_file():
        if combined > COMBINED_L1_BYTE_LIMIT:
            errs.append(
                f"Combined L1 ({gemini_md} + {config_agents_md}) exceeds hard byte ceiling: "
                f"{combined} B > {COMBINED_L1_BYTE_LIMIT} B"
            )
        agents_text = config_agents_md.read_bytes().decode("utf-8")
        for token in FORBIDDEN_RESIDUE:
            if token in agents_text:
                errs.append(f"{config_agents_md} contains retired residue token: {token!r}")
    return errs, size


def check_models_config(models_json: Path) -> list[str]:
    errs: list[str] = []
    if not models_json.is_file():
        return [f"Missing {models_json}"]
    try:
        cfg = json.loads(models_json.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Invalid {models_json}: {exc}"]
    if not isinstance(cfg, dict):
        return [f"{models_json}: root must be a JSON object"]
    for key in ("fast", "fast_escalated", "pre_mr", "fallback"):
        val = cfg.get(key)
        if not _is_valid_model_spec(val):
            errs.append(f"{models_json}: missing or invalid model spec for {key!r}: {val!r}")
    for opt_key in (
        "manual_default",
        "pre_mr_reviewer",
        "pre_mr_reviewer_a",
        "pre_mr_reviewer_b",
        "pre_mr_arbiter",
    ):
        if opt_key in cfg and not _is_valid_model_spec(cfg.get(opt_key)):
            errs.append(f"{models_json}: invalid model spec for {opt_key!r}: {cfg.get(opt_key)!r}")
    if "manual_override_effort" in cfg and not isinstance(cfg.get("manual_override_effort"), bool):
        errs.append(f"{models_json}: 'manual_override_effort' must be a boolean")
    return errs


def check_skill_frontmatter(skill_md: Path, expected_name: str) -> list[str]:
    errs: list[str] = []
    if not skill_md.is_file():
        return [f"Missing SKILL.md: {skill_md}"]
    text = skill_md.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return [f"Missing YAML frontmatter start in {skill_md}"]
    end = text.find("\n---\n", 4)
    if end == -1:
        return [f"Unterminated YAML frontmatter in {skill_md}"]
    fm = text[4:end]
    name_m = re.search(r"^name:\s*([A-Za-z0-9._-]+)\s*$", fm, re.MULTILINE)
    desc_m = re.search(r"^description:\s*\S+", fm, re.MULTILINE)
    if not name_m:
        errs.append(f"Missing frontmatter `name` in {skill_md}")
    elif name_m.group(1) != expected_name:
        errs.append(f"Frontmatter name mismatch in {skill_md}: {name_m.group(1)!r} != {expected_name!r}")
    if not desc_m:
        errs.append(f"Missing frontmatter `description` in {skill_md}")
    return errs


def _non_empty_str(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_valid_iso_date(val: object) -> bool:
    if not isinstance(val, str) or not SIM_DATE_RE.fullmatch(val.strip()):
        return False
    try:
        datetime.date.fromisoformat(val.strip())
    except ValueError:
        return False
    return True


def check_sim_ledger(sim_md: Path) -> tuple[list[str], int]:
    errs: list[str] = []
    if not sim_md.is_file():
        return [f"Missing SIM ledger: {sim_md}"], 0
    text = sim_md.read_text(encoding="utf-8")
    matches = list(SIM_JSON_BLOCK_RE.finditer(text))
    if not matches:
        return [f"{sim_md}: must contain at least one `{SIM_SCHEMA}` JSON entry block"], 0

    seen_ids: set[str] = set()
    valid_entries = 0
    for idx, match in enumerate(matches, 1):
        lineno = text.count("\n", 0, match.start()) + 1
        loc = f"{sim_md}:{lineno} (entry #{idx})"
        try:
            entry = json.loads(match.group(1))
        except Exception as exc:
            errs.append(f"{loc}: invalid JSON block: {exc}")
            continue
        if not isinstance(entry, dict):
            errs.append(f"{loc}: SIM entry must be a JSON object")
            continue

        entry_errs: list[str] = []
        if entry.get("schema") != SIM_SCHEMA:
            entry_errs.append(f"{loc}: schema must be {SIM_SCHEMA!r}, got {entry.get('schema')!r}")

        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not SIM_ID_RE.fullmatch(entry_id):
            entry_errs.append(f"{loc}: invalid id {entry_id!r} (expected lowercase slug)")
        elif entry_id in seen_ids:
            entry_errs.append(f"{loc}: duplicate SIM id {entry_id!r}")
        else:
            seen_ids.add(entry_id)

        for field in ("surface", "root_cause", "origin_anchor"):
            if not _non_empty_str(entry.get(field)):
                entry_errs.append(f"{loc}: missing or empty required field {field!r}")

        status = entry.get("status")
        if status not in SIM_STATUSES:
            entry_errs.append(f"{loc}: invalid status {status!r} (expected one of {sorted(SIM_STATUSES)})")

        retirement_basis = entry.get("retirement_basis", "")
        reopen_condition = entry.get("reopen_condition", "")
        if not isinstance(retirement_basis, str):
            entry_errs.append(f"{loc}: 'retirement_basis' must be a string")
            retirement_basis = ""
        if not isinstance(reopen_condition, str):
            entry_errs.append(f"{loc}: 'reopen_condition' must be a string")
            reopen_condition = ""

        attempts = entry.get("attempts")
        valid_attempts: list[dict] = []
        if not isinstance(attempts, list) or not attempts:
            entry_errs.append(f"{loc}: 'attempts' must be a non-empty list")
        else:
            for a_idx, att in enumerate(attempts, 1):
                aloc = f"{loc} attempt #{a_idx}"
                if not isinstance(att, dict):
                    entry_errs.append(f"{aloc}: must be a JSON object")
                    continue
                if not _is_valid_iso_date(att.get("date")):
                    entry_errs.append(f"{aloc}: invalid date {att.get('date')!r} (expected YYYY-MM-DD)")
                for afield in ("model", "change", "predicted", "observed"):
                    if not _non_empty_str(att.get(afield)):
                        entry_errs.append(f"{aloc}: missing or empty field {afield!r}")
                if att.get("outcome") not in SIM_OUTCOMES:
                    entry_errs.append(
                        f"{aloc}: invalid outcome {att.get('outcome')!r} (expected one of {sorted(SIM_OUTCOMES)})"
                    )
                if "ablation_ref" in att and not isinstance(att.get("ablation_ref"), str):
                    entry_errs.append(f"{aloc}: 'ablation_ref' must be a string")
                valid_attempts.append(att)

        if status == "retired":
            if not reopen_condition.strip():
                entry_errs.append(f"{loc}: retired entry requires non-empty 'reopen_condition'")
            if retirement_basis.strip() not in SIM_RETIREMENT_BASES:
                entry_errs.append(
                    f"{loc}: retired entry requires 'retirement_basis' in {sorted(SIM_RETIREMENT_BASES)}, "
                    f"got {retirement_basis!r}"
                )
            if not any(a.get("outcome") == "retired" for a in valid_attempts):
                entry_errs.append(f"{loc}: retired entry requires at least one attempt with outcome='retired'")
            if retirement_basis.strip() == "ablation-internalized":
                has_ablation = any(
                    a.get("outcome") in ("ablation_pass", "retired")
                    and isinstance(a.get("ablation_ref"), str)
                    and bool(a["ablation_ref"].strip())
                    for a in valid_attempts
                )
                if not has_ablation:
                    entry_errs.append(
                        f"{loc}: retirement_basis='ablation-internalized' requires a non-empty 'ablation_ref' "
                        "on an 'ablation_pass' or 'retired' attempt"
                    )
        elif status in SIM_STATUSES:
            if retirement_basis.strip():
                entry_errs.append(f"{loc}: non-retired entry must not set 'retirement_basis' ({retirement_basis!r})")
            if valid_attempts and valid_attempts[-1].get("outcome") == "retired":
                entry_errs.append(
                    f"{loc}: non-retired entry cannot end with outcome='retired' (append a reopen attempt)"
                )

        if entry_errs:
            errs.extend(entry_errs)
        else:
            valid_entries += 1

    return errs, valid_entries


def check_runtime_home(home: Path) -> tuple[list[str], int]:
    errs: list[str] = []
    gemini_md = home / ".gemini" / "GEMINI.md"
    hooks_json = home / ".gemini" / "config" / "hooks.json"
    agy_review_bin = home / ".gemini" / "antigravity-cli" / "bin" / "agy-readonly-review"
    harness_root = home / ".gemini" / "harness"
    models_json = harness_root / "config" / "models.json"
    guard_script = harness_root / "hooks" / "harness-guard.py"

    l1_errs, size = check_l1_constitution(gemini_md, home / ".gemini" / "config" / "AGENTS.md")
    errs.extend(l1_errs)
    errs.extend(_check_global_rules_zero_drift(home))
    errs.extend(check_models_config(models_json))
    sim_errs, _ = check_sim_ledger(harness_root / "docs" / "SIM.md")
    errs.extend(sim_errs)

    if not guard_script.is_file() or not os.access(guard_script, os.X_OK):
        errs.append(f"L0 guard missing or non-executable: {guard_script}")
    if not hooks_json.is_file():
        errs.append(f"Missing hooks config: {hooks_json}")
    else:
        try:
            hooks = json.loads(hooks_json.read_text(encoding="utf-8"))
        except Exception as exc:
            errs.append(f"Invalid {hooks_json}: {exc}")
            hooks = None
        if hooks is not None and not isinstance(hooks, dict):
            errs.append(f"Invalid {hooks_json}: root must be a JSON object")
            hooks = None
        if isinstance(hooks, dict):
            hg = hooks.get("harness-guard")
            if not isinstance(hg, dict) or hg.get("enabled", True) is False:
                errs.append("harness-guard missing or disabled in hooks.json")
            else:
                pre = hg.get("PreToolUse") or []
                found = any(
                    isinstance(g, dict)
                    and g.get("matcher") in ("*", "")
                    and any(
                        isinstance(h, dict) and _command_matches_path(h.get("command"), guard_script, home)
                        for h in (g.get("hooks") or [])
                    )
                    for g in pre
                )
                if not found:
                    errs.append(f"harness-guard PreToolUse wildcard handler mismatch in {hooks_json}")
                stop_entries = hg.get("Stop")
                if not isinstance(stop_entries, list) or not stop_entries:
                    errs.append(f"harness-guard Stop flat handler missing in {hooks_json}")
                else:
                    if any(isinstance(h, dict) and "hooks" in h for h in stop_entries):
                        errs.append(
                            f"harness-guard Stop handler in {hooks_json} must use flat list items (no nested 'hooks' wrapper)"
                        )
                    stop_found = any(
                        isinstance(h, dict)
                        and h.get("type") == "command"
                        and _stop_command_matches(h.get("command"), guard_script, home)
                        for h in stop_entries
                    )
                    if not stop_found:
                        errs.append(f"harness-guard Stop `--event stop` handler mismatch in {hooks_json}")

    if not agy_review_bin.is_file():
        errs.append(f"Missing controlled review launcher: {agy_review_bin}")
    elif not os.access(agy_review_bin, os.X_OK):
        errs.append(f"Controlled review launcher is not executable: {agy_review_bin}")
    else:
        try:
            mod = _load_python_script("agy_rr_runtime_check", agy_review_bin)
            mod.check_global_integrity(home)
        except BaseException as exc:
            errs.append(f"agy-readonly-review global integrity failed: {exc}")

    skill_roots = (
        home / ".gemini" / "config" / "skills",
        home / ".gemini" / "antigravity-cli" / "skills",
    )
    cross_root_track3: set[str] = set()
    for root in skill_roots:
        if not root.is_dir():
            errs.append(f"Skill root missing: {root}")
            continue
        for entry in root.iterdir():
            if entry.is_symlink() and not entry.exists():
                errs.append(f"Dangling skill symlink: {entry} -> {os.readlink(entry)}")
        for name in BASE_CORE_SKILLS:
            link = root / name
            if not link.exists():
                errs.append(f"Missing core skill {name} in {root}")
                continue
            errs.extend(check_skill_frontmatter(link / "SKILL.md", name))
        mounted_track3 = [name for name in TRACK3_GATE_SKILLS if (root / name).exists()]
        cross_root_track3.update(mounted_track3)
        if not mounted_track3:
            errs.append(
                f"Missing Track-3 change-gate skill (expected 'openspec-change-gate' or 'spec-lite') in {root}"
            )
        elif len(mounted_track3) > 1:
            errs.append(
                f"Overlapping Track-3 change-gate skills mounted in {root}: {', '.join(mounted_track3)} (keep one)"
            )
        for name in mounted_track3:
            errs.extend(check_skill_frontmatter(root / name / "SKILL.md", name))
        for retired in RETIRED_SKILLS:
            if (root / retired).exists() or (root / retired).is_symlink():
                errs.append(f"Retired legacy skill still mounted in {root}: {retired}")
    if len(cross_root_track3) > 1:
        errs.append(
            f"Inconsistent Track-3 change-gate skills across skill roots: {', '.join(sorted(cross_root_track3))} "
            "(mount the same gate in every skill root)"
        )

    shared_root = home / ".agents" / "skills"
    if shared_root.is_dir():
        for entry in shared_root.iterdir():
            if entry.is_symlink() and not entry.exists():
                errs.append(f"Dangling shared skill symlink: {entry} -> {os.readlink(entry)}")
        for name in sorted(HARNESS_ONLY_SKILLS):
            if (shared_root / name).exists() or (shared_root / name).is_symlink():
                errs.append(f"Harness-owned skill {name!r} should not be mounted in shared root {shared_root}")
        for retired in sorted(RETIRED_SKILLS):
            if (shared_root / retired).exists() or (shared_root / retired).is_symlink():
                errs.append(f"Retired legacy skill still mounted in shared root {shared_root}: {retired}")

    return errs, size


def check_repo(repo_root: Path) -> tuple[list[str], int]:
    errs: list[str] = []
    l1_errs, size = check_l1_constitution(
        repo_root / "templates" / "GEMINI.md",
        repo_root / "templates" / "AGENTS.md",
    )
    errs.extend(l1_errs)
    errs.extend(check_models_config(repo_root / "config" / "models.json"))
    sim_errs, _ = check_sim_ledger(repo_root / "docs" / "SIM.md")
    errs.extend(sim_errs)

    for name in REQUIRED_CORE_SKILLS:
        errs.extend(check_skill_frontmatter(repo_root / "skills" / name / "SKILL.md", name))

    hooks_example = repo_root / "config" / "hooks.example.json"
    if not hooks_example.is_file():
        errs.append(f"Missing hooks example: {hooks_example}")
    else:
        try:
            hex_data = json.loads(hooks_example.read_text(encoding="utf-8"))
        except Exception as exc:
            errs.append(f"Invalid {hooks_example}: {exc}")
            hex_data = None
        if isinstance(hex_data, dict):
            hg_ex = hex_data.get("harness-guard")
            stop_ex = hg_ex.get("Stop") if isinstance(hg_ex, dict) else None
            if not isinstance(stop_ex, list) or not stop_ex:
                errs.append(f"hooks.example.json missing flat harness-guard.Stop list")
            elif any(isinstance(h, dict) and "hooks" in h for h in stop_ex):
                errs.append(f"hooks.example.json harness-guard.Stop must be flat (no nested 'hooks' wrapper)")
            elif not any(
                isinstance(h, dict)
                and h.get("type") == "command"
                and isinstance(h.get("command"), str)
                and "--event stop" in h["command"]
                for h in stop_ex
            ):
                errs.append(f"hooks.example.json harness-guard.Stop missing `--event stop` command")
        elif hex_data is not None:
            errs.append(f"Invalid {hooks_example}: root must be a JSON object")

    for exec_rel in (
        "bin/agy-readonly-review",
        "hooks/readonly-review-guard.sh",
        "hooks/harness-guard.py",
        "hooks/git-pre-push-guard.py",
        "scripts/install.py",
        "scripts/check_harness.py",
        "scripts/check_privacy.py",
        "scripts/ablation_bench.py",
        "scripts/pre_mr_override.py",
        "scripts/review_bench.py",
        "scripts/sim_lookup.py",
    ):
        p = repo_root / exec_rel
        if not p.is_file():
            errs.append(f"Missing executable asset: {p}")
        elif not os.access(p, os.X_OK):
            errs.append(f"File is not executable (+x required): {p}")

    launcher = repo_root / "bin" / "agy-readonly-review"
    if launcher.is_file():
        mod = _load_python_script("agy_rr_repo_check", launcher)
        expected_map = {
            "agent": repo_root / "agents" / "readonly-reviewer.md",
            "settings": repo_root / "config" / "readonly-review-settings.json",
            "guard": repo_root / "hooks" / "readonly-review-guard.sh",
        }
        for key, path in expected_map.items():
            actual = _sha256_file(path)
            pinned = mod.PINNED_SHA256.get(key)
            if actual != pinned:
                errs.append(f"PINNED_SHA256[{key!r}] mismatch in repo: pinned={pinned}, actual={actual} ({path})")

    return errs, size


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AGY Harness 2.0 mechanical self-check & budget gate.")
    ap.add_argument("--home", default=str(Path.home()), help="Target home directory for runtime check")
    ap.add_argument("--repo-check", action="store_true", help="Validate repository artifacts instead of $HOME")
    args = ap.parse_args(argv)

    if args.repo_check:
        errors, size = check_repo(REPO_ROOT)
        scope = "REPO"
    else:
        errors, size = check_runtime_home(Path(args.home).expanduser().resolve())
        scope = "RUNTIME"

    if errors:
        print(f"HARNESS_CHECK [{scope}]: FAIL ({len(errors)} issue(s), GEMINI.md={size}/{GEMINI_MD_BYTE_LIMIT} B)")
        for e in errors:
            print(f"  - {e}")
        return 1

    print(
        f"HARNESS_CHECK [{scope}]: PASS "
        f"(GEMINI.md={size}/{GEMINI_MD_BYTE_LIMIT} B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
