#!/usr/bin/env python3
"""AGY Harness 2.0 L0 PreToolUse & Stop mechanical guard (policy-driven & machine-portable).

Author: elvis
Deterministic, low-latency checks for boundaries native permissions.deny does not cover:
1. Built-in (PreToolUse): block direct write/shell tampering of autoloop `scope-locks/` and `approvals/` (including `_derived_registry.json` and ancestor rename/delete).
2. Built-in (PreToolUse): yield immediately when AGY_READONLY_REVIEW=1 (defer to readonly-review-guard.sh).
3. Built-in (Stop, `--event stop`): mechanically intercept dangling-colon `NO_TOOL_CALL` replies once per turn (`continuationActive=False`); always emit `{}` on allow/bypass/error.
4. Policy-driven (~/.gemini/harness/config/harness-policy.json or HARNESS_POLICY_PATH):
   - `protected_repos`: block writing AI process/rule docs (including `openspec/**` by default) into designated repositories.
   - `workbench_isolation`: block cross-project writes (direct or via obsidian CLI) into a dedicated workbench.
   - `required_build_tools`: enforce pinned build binary and required flags (e.g., Maven settings).
   - `blocked_commands`: block retired or dormant review CLI invocations (e.g., `pi -p`).
   - `pre_mr_receipt_gate`: require a verified official `pre-mr` PASS receipt matching current HEAD & target before non-draft `glab mr` submission.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


class DeliveryGateInternalError(RuntimeError):
    """Fail-closed exception raised when delivery gate verification encounters a runtime/ledger error."""


_OVERRIDE_MOD_CACHE: dict[str, Any] = {}
_REPO_ID_CACHE: dict[str, str] = {}
PRE_MR_OVERRIDE_ALLOWED_SIGNERS: Path | None = None
PRE_MR_PRE_PUSH_GUARD_MARKER = "# AGY_HARNESS_PRE_PUSH_GUARD"
_GIT_LOCAL_REPO_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
_GIT_CONFIG_OVERRIDE_ENV_KEYS = frozenset({
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
})
_GIT_REPO_POINTER_ENV_KEYS = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
})
_GIT_INLINE_OVERRIDE_ENV_KEYS = _GIT_CONFIG_OVERRIDE_ENV_KEYS | _GIT_REPO_POINTER_ENV_KEYS

SCOPE_LOCKS_ALWAYS_MUTATE_EXES = frozenset({
    "rm", "unlink", "mv", "truncate", "chmod", "chown", "ln", "install",
    "dd", "rsync", "xargs", "find", "tee", "perl", "ruby", "node",
    "sh", "bash", "zsh", "touch", "rmdir",
})
SCOPE_LOCKS_PIPE_SINKS = frozenset({"xargs", "rm", "unlink", "sh", "bash", "zsh", "perl", "ruby", "node"})
PYTHON_EXE_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
REDIRECT_OPS = frozenset({">", ">>", ">|", "<>", ">&", "&>", "&>>"})

OBSIDIAN_CLI_BINS = frozenset({"obsidian", "obsidian-cli"})
OBSIDIAN_WRITE_SUBCOMMANDS = frozenset({
    "create", "append", "prepend", "delete", "move", "rename", "eval",
})
OBSIDIAN_WRITE_SUFFIXES = (
    ":set", ":remove", ":delete", ":append", ":prepend", ":create", ":add", ":update",
)

WRITE_TOOLS = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
})
SHELL_TOOLS = frozenset({
    "run_command",
    "bash",
    "shell",
    "execute_command",
})
DEFAULT_FORBIDDEN_BASENAMES = frozenset({
    "agents.md",
    "claude.md",
    "gemini.md",
    "handoff.md",
    "engineering-invariants.md",
})
DEFAULT_FORBIDDEN_DOCS_SUBDIRS = frozenset({
    "req",
    "learning-candidates",
    "review",
    "agent-collab",
    "superpowers",
    "iteration",
    "design",
})
DEFAULT_FORBIDDEN_DIRS = frozenset({
    "openspec",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SHELL_SEPARATORS = frozenset({";", "&&", "||", "|", "&", "\n", "(", ")"})

# Wrapper flags that take a separate value argument (env -S and -C are handled explicitly in _unwrap_command)
WRAPPER_VAL_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "command": frozenset(),
    "time": frozenset(),
    "nohup": frozenset(),
}
WRAPPER_PREFIXES = frozenset(WRAPPER_VAL_FLAGS)

SAFE_PYTHON_FLAGS = frozenset({"-B", "-u", "-E", "-s", "-S", "-O", "-OO", "-I"})
JSON_TOOL_BOOL_FLAGS = frozenset({"--sort-keys", "--no-ensure-ascii", "--json-lines", "--compact"})
JSON_TOOL_VAL_FLAGS = frozenset({"--indent"})
PROTECTED_AUTOLOOP_SUBDIRS = ("scope-locks", "approvals")
AUTOLOOP_ANCESTOR_MUTATE_EXES = frozenset({"rm", "mv", "rmdir"})
TRUSTED_AUTOLOOP_CTL_REL_PATHS = (
    (".gemini", "harness", "autoloop", "autoloop_ctl.py"),
    (".gemini", "config", "skills", "openspec-change-gate", "scripts", "autoloop_ctl.py"),
    (".gemini", "antigravity-cli", "skills", "openspec-change-gate", "scripts", "autoloop_ctl.py"),
    (".codex", "skills", "openspec-change-gate", "scripts", "autoloop_ctl.py"),
    (".pi", "agent", "skills", "openspec-change-gate", "scripts", "autoloop_ctl.py"),
    (".agents", "skills", "openspec-change-gate", "scripts", "autoloop_ctl.py"),
)
UNTRUSTED_TEMP_PREFIXES = (Path("/tmp"), Path("/private/tmp"), Path("/var/tmp"), Path("/dev/shm"))


def _allow() -> dict[str, str]:
    return {"decision": "allow"}


def _deny(reason: str) -> dict[str, str]:
    return {"decision": "deny", "reason": reason}


def _resolve_home() -> Path:
    raw = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.home().resolve()


def _expand_path(raw: str, home: Path) -> Path:
    text = raw.strip().replace("${HOME}", str(home)).replace("$HOME", str(home))
    if text == "~":
        return home
    if text.startswith("~/"):
        return home / text[2:]
    return Path(os.path.expanduser(text))


def load_policy(policy_path: Path | None = None) -> dict[str, Any]:
    if policy_path is None:
        env_path = (os.environ.get("HARNESS_POLICY_PATH") or "").strip()
        if env_path:
            policy_path = Path(env_path).expanduser()
        else:
            policy_path = _resolve_home() / ".gemini" / "harness" / "config" / "harness-policy.json"
    if not policy_path.is_file():
        return {}
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _autoloop_protected_roots() -> tuple[Path, Path, tuple[Path, ...]]:
    home = _resolve_home()
    raw_env = (os.environ.get("AUTOLOOP_STATE_ROOT") or "").strip()
    if raw_env:
        runtime_real = Path(os.path.realpath(str(_expand_path(raw_env, home))))
        state_real = runtime_real.parent if runtime_real.name == "runtime" else runtime_real
    else:
        state_real = Path(os.path.realpath(str(home / ".local" / "state" / "governed-cli-autoloop")))
        runtime_real = Path(os.path.realpath(str(state_real / "runtime")))
    protected = tuple(Path(os.path.realpath(str(runtime_real / sub))) for sub in PROTECTED_AUTOLOOP_SUBDIRS)
    return state_real, runtime_real, protected


def _autoloop_state_dirs() -> tuple[Path, Path]:
    state_real, _, protected = _autoloop_protected_roots()
    return state_real, protected[0]


def _path_hits_protected_autoloop(
    candidate: Path,
    state_real: Path,
    runtime_real: Path,
    protected_dirs: tuple[Path, ...],
) -> bool:
    for pdir in protected_dirs:
        if candidate == pdir or pdir in candidate.parents:
            return True
        if state_real in candidate.parents and candidate in pdir.parents:
            return True
    return candidate in (state_real, runtime_real)


def _path_hits_scope_locks(candidate: Path, state_real: Path, locks_real: Path) -> bool:
    return _path_hits_protected_autoloop(candidate, state_real, locks_real.parent, (locks_real,))


def _path_is_autoloop_ancestor(candidate: Path, state_real: Path, runtime_real: Path) -> bool:
    return (
        candidate in (state_real, runtime_real)
        or candidate in state_real.parents
        or candidate in runtime_real.parents
    )


_HOME_ENV_RE = re.compile(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])")
_AUTOLOOP_STATE_ENV_RE = re.compile(r"\$\{AUTOLOOP_STATE_ROOT\}|\$AUTOLOOP_STATE_ROOT(?![A-Za-z0-9_])")


def _expand_known_shell_env(raw: str, home: Path | None = None, runtime_real: Path | None = None) -> str:
    out = raw
    h_ref = home if home is not None else _resolve_home()
    if "AUTOLOOP_STATE_ROOT" in out:
        raw_env = (os.environ.get("AUTOLOOP_STATE_ROOT") or "").strip()
        if raw_env:
            target = (
                str(runtime_real)
                if runtime_real is not None
                else str(Path(os.path.realpath(str(_expand_path(raw_env, h_ref)))))
            )
            out = _AUTOLOOP_STATE_ENV_RE.sub(lambda _m: target, out)
    if "HOME" in out:
        out = _HOME_ENV_RE.sub(lambda _m: str(h_ref), out)
    return out


def _resolve_shell_path(
    raw: str, base_dir: Path | None, home: Path, runtime_real: Path | None = None
) -> Path | None:
    cleaned = _expand_known_shell_env(raw.strip().strip("\"'"), home, runtime_real)
    if not cleaned or cleaned.startswith("-"):
        return None
    probe = re.sub(r"/\*+$", "", cleaned)
    if not probe or "$" in probe or any(ch in probe for ch in ("*", "?", "[")):
        return None
    expanded = _expand_path(probe, home)
    if not expanded.is_absolute():
        if base_dir is None:
            return None
        expanded = base_dir / expanded
    return Path(os.path.realpath(str(expanded)))


def _token_targets_protected_autoloop(
    tok: str,
    state_real: Path,
    runtime_real: Path,
    protected_dirs: tuple[Path, ...],
    base_dir: Path | None = None,
) -> bool:
    if not tok:
        return False
    home = _resolve_home()
    expanded_tok = _expand_known_shell_env(tok, home, runtime_real)
    if any(m in expanded_tok for m in ("scope-locks", "approvals", "_derived_registry")):
        cleaned = expanded_tok.strip("\"'")
        probe = re.sub(r"/\*+$", "", cleaned)
        expanded = _expand_path(probe, home)
        if not expanded.is_absolute() and base_dir is not None:
            expanded = base_dir / expanded
        if expanded.is_absolute() and "$" not in probe:
            p = Path(os.path.realpath(str(expanded)))
            if _path_hits_protected_autoloop(p, state_real, runtime_real, protected_dirs):
                return True
            # Only treat generic "approvals" substring as protected if it lives in autoloop state or no abs context proves otherwise
            if (
                "scope-locks" not in expanded_tok
                and "_derived_registry" not in expanded_tok
                and "AUTOLOOP_STATE_ROOT" not in tok
                and "governed-cli-autoloop" not in expanded_tok
                and str(state_real) not in expanded_tok
                and str(runtime_real) not in expanded_tok
            ):
                return False
        if (
            "scope-locks" in expanded_tok
            or "_derived_registry" in expanded_tok
            or "AUTOLOOP_STATE_ROOT" in tok
            or "governed-cli-autoloop" in expanded_tok
            or str(state_real) in expanded_tok
            or str(runtime_real) in expanded_tok
        ):
            return True
    has_strong_anchor = (
        "AUTOLOOP_STATE_ROOT" in tok
        or "governed-cli-autoloop" in expanded_tok
        or str(state_real) in expanded_tok
        or str(runtime_real) in expanded_tok
    )
    if not has_strong_anchor and state_real.name not in expanded_tok and runtime_real.name not in expanded_tok:
        return False
    cleaned = expanded_tok.strip("\"'")
    probe = re.sub(r"/\*+$", "", cleaned)
    expanded = _expand_path(probe, home)
    if not expanded.is_absolute() and base_dir is not None:
        expanded = base_dir / expanded
    if expanded.is_absolute() and "$" not in probe:
        p = Path(os.path.realpath(str(expanded)))
        return _path_hits_protected_autoloop(p, state_real, runtime_real, protected_dirs)
    if not has_strong_anchor:
        return False
    tail = probe.rstrip("/").rsplit("/", 1)[-1]
    if tail in ("scope-locks", "approvals", "_derived_registry.json", "runtime", "governed-cli-autoloop", state_real.name, runtime_real.name, ".", ".."):
        return True
    return False


def _token_targets_scope_locks(tok: str, state_real: Path, locks_real: Path) -> bool:
    return _token_targets_protected_autoloop(tok, state_real, locks_real.parent, (locks_real,))


def _is_trusted_autoloop_ctl(raw_script: str, home: Path, base_dir: Path | None = None) -> bool:
    cleaned = (raw_script or "").strip().strip("\"'")
    if not cleaned or cleaned.startswith("-"):
        return False
    expanded = _expand_path(cleaned, home)
    if not expanded.is_absolute():
        if base_dir is None:
            return False
        expanded = base_dir / expanded
    if expanded.name != "autoloop_ctl.py":
        return False
    resolved = Path(os.path.realpath(str(expanded)))
    if resolved.name != "autoloop_ctl.py":
        return False
    for tmp_root in UNTRUSTED_TEMP_PREFIXES:
        tmp_real = Path(os.path.realpath(str(tmp_root)))
        if resolved == tmp_real or tmp_real in resolved.parents:
            return False
    for rel_parts in TRUSTED_AUTOLOOP_CTL_REL_PATHS:
        expected = Path(os.path.realpath(str(home.joinpath(*rel_parts))))
        if resolved == expected or expanded == home.joinpath(*rel_parts):
            return True
    return False


def _unwrap_command(tokens: list[str]) -> tuple[dict[str, str], str | None, list[str], list[str]]:
    """Strip env assignments & wrappers (env/nice/command/time/nohup), expanding `env -S` and capturing `env -C`."""
    env_vars: dict[str, str] = {}
    chdir_targets: list[str] = []
    work = list(tokens)
    idx = 0
    expansions = 0

    while idx < len(work):
        tok = work[idx]
        if ENV_ASSIGN_RE.match(tok):
            k, v = tok.split("=", 1)
            env_vars[k] = v
            idx += 1
            continue
        exe_base = Path(tok).name
        if exe_base in WRAPPER_PREFIXES:
            val_flags = WRAPPER_VAL_FLAGS[exe_base]
            idx += 1
            while idx < len(work):
                arg = work[idx]
                if arg == "--":
                    idx += 1
                    break
                if exe_base == "env":
                    if ENV_ASSIGN_RE.match(arg):
                        k, v = arg.split("=", 1)
                        env_vars[k] = v
                        idx += 1
                        continue
                    # Explicitly expand `env -S` / `--split-string` (including combined short flags like `-iS`).
                    split_val: str | None = None
                    consumed = 0
                    if arg in ("-S", "--split-string"):
                        if idx + 1 >= len(work):
                            return env_vars, "-unparseable-env-S", [], chdir_targets
                        split_val = work[idx + 1]
                        consumed = 2
                    elif arg.startswith("--split-string="):
                        split_val = arg.split("=", 1)[1]
                        consumed = 1
                    elif arg.startswith("-") and not arg.startswith("--") and "S" in arg[1:]:
                        pos_s = arg.index("S", 1)
                        tail_s = arg[pos_s + 1 :]
                        if tail_s:
                            split_val = tail_s
                            consumed = 1
                        elif idx + 1 < len(work):
                            split_val = work[idx + 1]
                            consumed = 2
                        else:
                            return env_vars, "-unparseable-env-S", [], chdir_targets
                    if split_val is not None:
                        expansions += 1
                        if expansions > 8:
                            return env_vars, "-unparseable-env-S", [], chdir_targets
                        try:
                            expanded_parts = shlex.split(split_val)
                        except ValueError:
                            return env_vars, "-unparseable-env-S", [], chdir_targets
                        if not expanded_parts:
                            return env_vars, "-unparseable-env-S", [], chdir_targets
                        work = work[:idx] + expanded_parts + work[idx + consumed :]
                        continue
                    # Explicitly record `env -C` / `--chdir` (including combined short flags like `-iC`).
                    if arg in ("-C", "--chdir"):
                        if idx + 1 < len(work):
                            chdir_targets.append(work[idx + 1])
                            idx += 2
                            continue
                        return env_vars, "-unparseable-env-C", [], chdir_targets
                    if arg.startswith("--chdir="):
                        chdir_targets.append(arg.split("=", 1)[1])
                        idx += 1
                        continue
                    if arg.startswith("-") and not arg.startswith("--") and "C" in arg[1:]:
                        pos_c = arg.index("C", 1)
                        tail_c = arg[pos_c + 1 :]
                        if tail_c:
                            chdir_targets.append(tail_c)
                            idx += 1
                            continue
                        if idx + 1 < len(work):
                            chdir_targets.append(work[idx + 1])
                            idx += 2
                            continue
                        return env_vars, "-unparseable-env-C", [], chdir_targets
                if arg in val_flags:
                    idx += 2
                    continue
                if arg.startswith("-") and len(arg) > 1:
                    idx += 1
                    continue
                break
            continue
        break
    if idx >= len(work):
        return env_vars, None, [], chdir_targets
    return env_vars, work[idx], work[idx + 1 :], chdir_targets


def _path_has_marker(path: Path, markers: list[str]) -> bool:
    norm_markers = [m.strip().lower() for m in markers if isinstance(m, str) and m.strip()]
    if not norm_markers:
        return False
    for part in path.parts:
        low = part.lower()
        for m in norm_markers:
            if low == m or low.startswith((f"{m}-", f"{m}_")):
                return True
    return False


def _git_common_dir_has_marker(target_path: Path, markers: list[str]) -> bool:
    cur = target_path if target_path.is_dir() else target_path.parent
    for _ in range(12):
        git_marker = cur / ".git"
        if git_marker.is_file():
            try:
                txt = git_marker.read_text(encoding="utf-8", errors="ignore").strip()
                if txt.lower().startswith("gitdir:"):
                    gd = Path(txt.split(":", 1)[1].strip())
                    if not gd.is_absolute():
                        gd = (cur / gd).resolve()
                    if _path_has_marker(gd, markers):
                        return True
                    common_file = gd / "commondir"
                    if common_file.is_file():
                        cd = Path(common_file.read_text(encoding="utf-8", errors="ignore").strip())
                        if not cd.is_absolute():
                            cd = (gd / cd).resolve()
                        if _path_has_marker(cd, markers):
                            return True
            except OSError:
                pass
        elif git_marker.is_dir():
            if _path_has_marker(Path(os.path.realpath(str(cur))), markers):
                return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _is_forbidden_process_doc(
    target_path: Path,
    forbidden_basenames: frozenset[str],
    forbidden_docs_subdirs: frozenset[str],
    forbidden_dirs: frozenset[str] = DEFAULT_FORBIDDEN_DIRS,
) -> bool:
    name_low = target_path.name.lower()
    if name_low in forbidden_basenames or (name_low.startswith("handoff-") and name_low.endswith(".md")):
        return True
    parts_low = [p.lower() for p in target_path.parts]
    if forbidden_dirs and any(p in forbidden_dirs for p in parts_low):
        return True
    for idx in range(len(parts_low) - 1):
        if parts_low[idx] == "docs" and parts_low[idx + 1] in forbidden_docs_subdirs:
            return True
    return False


def _is_workbench_distill_target(resolved: Path, wb_root: Path, prefixes: list[tuple[str, ...]]) -> bool:
    try:
        rel_parts = resolved.relative_to(wb_root).parts
    except ValueError:
        return False
    low_parts = tuple(p.lower() for p in rel_parts)
    return any(low_parts[: len(prefix)] == prefix for prefix in prefixes)


def _cwd_allowed_for_workbench(cwd: str, wb_cfg: dict[str, Any], home: Path) -> bool:
    if not cwd or not cwd.strip():
        return True
    cpath = Path(os.path.realpath(str(_expand_path(cwd, home))))
    markers = wb_cfg.get("allowed_repo_markers") or []
    if _path_has_marker(cpath, markers) or _git_common_dir_has_marker(cpath, markers):
        return True
    wb_root = wb_cfg["wb_root_real"]
    vault_raw = str(wb_cfg.get("vault_root") or "").strip()
    if vault_raw:
        vault_root = Path(os.path.realpath(str(_expand_path(vault_raw, home))))
        if cpath == vault_root:
            return True
    return cpath == wb_root or wb_root in cpath.parents


def _parse_workbench_cfg(policy: dict[str, Any], home: Path) -> dict[str, Any] | None:
    wb = policy.get("workbench_isolation")
    if not isinstance(wb, dict) or not wb.get("enabled", False):
        return None
    wb_root_raw = str(wb.get("workbench_root") or "").strip()
    if not wb_root_raw:
        return None
    raw_prefixes = wb.get("distill_rel_prefixes") or [
        ["docs", "learning-candidates"],
        ["docs", "engineering-invariants.md"],
        ["docs", "req"],
        ["invariants"],
        ["memory", "archive"],
    ]
    prefixes: list[tuple[str, ...]] = []
    for entry in raw_prefixes:
        if isinstance(entry, list) and entry:
            prefixes.append(tuple(str(x).lower() for x in entry))
    return {
        "vault_root": str(wb.get("vault_root") or ""),
        "workbench_root": wb_root_raw,
        "wb_root_real": Path(os.path.realpath(str(_expand_path(wb_root_raw, home)))),
        "allowed_repo_markers": list(wb.get("allowed_repo_markers") or []),
        "daily_kb_targets": [str(x) for x in (wb.get("daily_kb_targets") or [])],
        "distill_prefixes": prefixes,
        "bypass_env": str(wb.get("bypass_env") or "HARNESS_ALLOW_CROSS_WORKBENCH"),
    }


def _candidate_in_redirect_roots(candidate: Path, redirect_real: Path, redirect_lex: Path) -> bool:
    if candidate == redirect_real or redirect_real in candidate.parents:
        return True
    if candidate == redirect_lex or redirect_lex in candidate.parents:
        return True
    trusted_symlink_ids: set[tuple[int, int]] = set()
    for p in (redirect_lex, *redirect_lex.parents):
        if p.is_symlink():
            try:
                st = os.lstat(p)
                trusted_symlink_ids.add((st.st_dev, st.st_ino))
            except OSError:
                return False
    # Check ancestors of the matching redirect_real directory so neither a symlink
    # pointing to a parent of redirect_workbench (e.g. protected/.agents -> wb_parent)
    # bypasses lexical blocking nor a legitimate leaf symlink workbench accessed via an
    # OS root alias (e.g. /var -> /private/var, /tmp -> /private/tmp) is falsely blocked.
    root_fs = Path(candidate.anchor) if candidate.anchor else Path("/")
    cur = candidate
    for _ in range(len(candidate.parts)):
        if Path(os.path.realpath(str(cur))) == redirect_real:
            for anc in (cur, *cur.parents):
                if not anc.is_symlink():
                    continue
                try:
                    st = os.lstat(anc)
                except OSError:
                    return False
                if (st.st_dev, st.st_ino) in trusted_symlink_ids:
                    continue
                if anc != cur and anc.parent == root_fs:
                    continue
                return False
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _check_single_write_path(
    resolved: Path, lexical: Path, cwd: str, policy: dict[str, Any], home: Path
) -> dict[str, str] | None:
    _, _, protected_dirs = _autoloop_protected_roots()
    keys_root = Path(os.path.realpath(str(home / ".gemini" / "harness" / "keys")))
    for pdir in (*protected_dirs, keys_root):
        if resolved == pdir or pdir in resolved.parents:
            return _deny(
                f"Blocked by harness-guard: direct modification of protected autoloop/key state ({resolved}) is prohibited; "
                "use governed `autoloop_ctl.py` for scope-locks/approvals and human-terminal `pre_mr_override.py` for keys."
            )
    if resolved.name in ("pre-push", "git-pre-push-guard.py") and resolved.parent.name == "hooks":
        return _deny(
            f"Blocked by harness-guard: direct modification of Git pre-push gate asset ({resolved}) is prohibited; "
            "maintain Git pre-push hooks from a human terminal."
        )

    wb_cfg = _parse_workbench_cfg(policy, home)
    if wb_cfg and _is_workbench_distill_target(resolved, wb_cfg["wb_root_real"], wb_cfg["distill_prefixes"]):
        bypass_env = wb_cfg["bypass_env"]
        if os.environ.get(bypass_env, "0") != "1" and not _cwd_allowed_for_workbench(cwd, wb_cfg, home):
            targets = ", ".join(wb_cfg["daily_kb_targets"]) or "your general knowledge base"
            return _deny(
                f"Blocked by harness-guard: cwd ({cwd}) is outside allowed repositories for workbench ({resolved}). "
                f"Write general engineering notes to {targets} (or set {bypass_env}=1 to override explicitly)."
            )

    for repo_rule in policy.get("protected_repos") or []:
        if not isinstance(repo_rule, dict) or repo_rule.get("enabled", True) is False:
            continue
        markers = repo_rule.get("dir_markers") or []
        if not markers:
            continue
        redirect_raw = str(repo_rule.get("redirect_workbench") or "").strip()
        redirect_real: Path | None = None
        redirect_lex: Path | None = None
        if redirect_raw:
            redirect_exp = _expand_path(redirect_raw, home)
            redirect_real = Path(os.path.realpath(str(redirect_exp)))
            redirect_lex = Path(os.path.abspath(str(redirect_exp)))
        basenames = frozenset(
            str(x).lower() for x in (repo_rule.get("forbidden_basenames") or DEFAULT_FORBIDDEN_BASENAMES)
        )
        subdirs = frozenset(
            str(x).lower() for x in (repo_rule.get("forbidden_docs_subdirs") or DEFAULT_FORBIDDEN_DOCS_SUBDIRS)
        )
        raw_fdirs = repo_rule.get("forbidden_dirs")
        fdirs = DEFAULT_FORBIDDEN_DIRS if raw_fdirs is None else frozenset(str(x).lower() for x in raw_fdirs)
        for candidate in (resolved, lexical):
            if redirect_real is not None and redirect_lex is not None and _candidate_in_redirect_roots(
                candidate, redirect_real, redirect_lex
            ):
                continue
            if not _is_forbidden_process_doc(candidate, basenames, subdirs, fdirs):
                continue
            if _path_has_marker(candidate, markers) or _git_common_dir_has_marker(candidate, markers):
                redirect = redirect_raw or "an external workbench directory"
                repo_name = str(repo_rule.get("name") or markers[0])
                return _deny(
                    f"Blocked by harness-guard: writing AI rule/process docs into protected repo `{repo_name}` ({candidate}) is prohibited. "
                    f"Redirect to: {redirect}"
                )
    return None


def check_write_target(args: dict[str, Any], cwd: str, policy: dict[str, Any]) -> dict[str, str]:
    # Check EVERY provided path key to prevent parameter smuggling across Path/AbsolutePath/TargetFile/path.
    raw_targets: list[str] = []
    for key in ("Path", "AbsolutePath", "TargetFile", "path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_targets.append(val.strip())
    if not raw_targets:
        return _allow()

    home = _resolve_home()
    cwd_clean = cwd.strip() if isinstance(cwd, str) else ""
    cwd_lex = _expand_path(cwd_clean, home) if cwd_clean else None
    for raw_target in raw_targets:
        p_raw = _expand_path(raw_target, home)
        if not p_raw.is_absolute() and cwd_lex is not None:
            p_lex = cwd_lex / p_raw
        else:
            p_lex = p_raw
        lexical = Path(os.path.abspath(str(p_lex)))
        resolved = Path(os.path.realpath(str(p_lex)))
        denied = _check_single_write_path(resolved, lexical, cwd_clean, policy, home)
        if denied is not None:
            return denied

    return _allow()


def _split_shell_segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&()\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = False
    lexer.wordchars += ":"
    lexer.commenters = "#"
    try:
        tokens = list(lexer)
    except ValueError:
        return []
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in SHELL_SEPARATORS or (tok and set(tok) <= set(";|&()\n")):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _is_safe_python_json_tool(rest: list[str]) -> bool:
    """Allow `python3 -m json.tool <infile>` strictly read-only (at most 1 positional arg, no outfile)."""
    if len(rest) < 2 or rest[0] != "-m" or rest[1] != "json.tool":
        return False
    pos_args: list[str] = []
    i = 2
    while i < len(rest):
        tok = rest[i]
        if tok in JSON_TOOL_BOOL_FLAGS:
            i += 1
            continue
        if tok in JSON_TOOL_VAL_FLAGS:
            i += 2
            continue
        if any(tok.startswith(f"{f}=") for f in JSON_TOOL_VAL_FLAGS):
            i += 1
            continue
        if tok.startswith("-"):
            return False
        pos_args.append(tok)
        i += 1
    return len(pos_args) <= 1


def _is_trusted_pre_mr_override_ro(rem: list[str], home: Path, base_dir: Path | None = None) -> bool:
    """Allow read-only `pre_mr_override.py` subcommands (`list`/`audit`/`verify`/`--help`) on trusted script paths."""
    if not rem:
        return False
    first = (rem[0] or "").strip().strip("\"'")
    if not first or first.startswith("-"):
        return False
    expanded = _expand_path(first, home)
    if not expanded.is_absolute():
        if base_dir is None:
            return False
        expanded = base_dir / expanded
    if expanded.name != "pre_mr_override.py":
        return False
    resolved = Path(os.path.realpath(str(expanded)))
    if resolved.name != "pre_mr_override.py":
        return False
    for tmp_root in UNTRUSTED_TEMP_PREFIXES:
        tmp_real = Path(os.path.realpath(str(tmp_root)))
        if resolved == tmp_real or tmp_real in resolved.parents:
            return False
    trusted_candidates = (
        Path(os.path.realpath(str(Path(__file__).resolve().parent.parent / "scripts" / "pre_mr_override.py"))),
        Path(os.path.realpath(str(home / ".gemini" / "harness" / "scripts" / "pre_mr_override.py"))),
    )
    if resolved not in trusted_candidates:
        return False
    sub_args = rem[1:]
    if any(t in ("issue", "init-key") for t in sub_args):
        return False
    return any(t in ("list", "audit", "verify", "-h", "--help") for t in sub_args)


def _is_safe_python_scope_cmd(rest: list[str], home: Path | None = None, base_dir: Path | None = None) -> bool:
    """Default-deny allowlist: only known safe flags + trusted `autoloop_ctl.py` / read-only `pre_mr_override.py` / `-m json.tool`."""
    idx = 0
    while idx < len(rest) and rest[idx] in SAFE_PYTHON_FLAGS:
        idx += 1
    rem = rest[idx:]
    if not rem:
        return False
    if _is_safe_python_json_tool(rem):
        return True
    eff_home = home or _resolve_home()
    if _is_trusted_pre_mr_override_ro(rem, eff_home, base_dir):
        return True
    first = rem[0]
    if first.startswith("-"):
        return False
    return _is_trusted_autoloop_ctl(first, eff_home, base_dir)


def _extract_destructive_operands(exe_name: str, rest: list[str]) -> list[str]:
    """Return path operands whose deletion or relocation mutates the operand itself (sources for mv; targets for rm/rmdir)."""
    pos_args: list[str] = []
    has_target_dir_flag = False
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            pos_args.extend(rest[i + 1 :])
            break
        if exe_name == "mv" and a in ("-t", "--target-directory"):
            has_target_dir_flag = True
            i += 2
            continue
        if exe_name == "mv" and (a.startswith("--target-directory=") or (a.startswith("-t") and len(a) > 2)):
            has_target_dir_flag = True
            i += 1
            continue
        if exe_name == "mv" and a.startswith("-") and not a.startswith("--") and "t" in a[1:]:
            has_target_dir_flag = True
            i += 2 if a.endswith("t") else 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos_args.append(a)
        i += 1
    if exe_name == "mv":
        if has_target_dir_flag:
            return pos_args
        return pos_args[:-1] if len(pos_args) >= 2 else pos_args
    return pos_args


def _extract_mv_destinations(rest: list[str]) -> list[str]:
    """Return destination operand(s) for `mv` (target-directory flags or final positional operand)."""
    pos_args: list[str] = []
    target_dirs: list[str] = []
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            pos_args.extend(rest[i + 1 :])
            break
        if a in ("-t", "--target-directory"):
            if i + 1 < len(rest):
                target_dirs.append(rest[i + 1])
            i += 2
            continue
        if a.startswith("--target-directory="):
            target_dirs.append(a.split("=", 1)[1])
            i += 1
            continue
        if a.startswith("-") and not a.startswith("--") and "t" in a[1:]:
            t_idx = a.find("t", 1)
            attached = a[t_idx + 1 :]
            if attached:
                target_dirs.append(attached)
                i += 1
            else:
                if i + 1 < len(rest):
                    target_dirs.append(rest[i + 1])
                i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos_args.append(a)
        i += 1
    if target_dirs:
        return target_dirs
    return [pos_args[-1]] if len(pos_args) >= 2 else []


def _is_protected_hook_file(candidate: Path) -> bool:
    return candidate.name in ("pre-push", "git-pre-push-guard.py") and candidate.parent.name == "hooks"


def _is_protected_hooks_dir(candidate: Path, home: Path) -> bool:
    if candidate.name != "hooks":
        return False
    if candidate.parent.name == ".git":
        return True
    harness_hooks = Path(os.path.realpath(str(home / ".gemini" / "harness" / "hooks")))
    if candidate == harness_hooks:
        return True
    try:
        if (candidate / "pre-push").exists() or (candidate / "git-pre-push-guard.py").exists():
            return True
    except OSError:
        pass
    return False


def _path_hits_protected_assets(
    candidate: Path,
    state_real: Path,
    runtime_real: Path,
    protected_dirs: tuple[Path, ...],
    keys_root: Path,
    home: Path | None = None,
) -> bool:
    if _path_hits_protected_autoloop(candidate, state_real, runtime_real, protected_dirs):
        return True
    if candidate == keys_root or keys_root in candidate.parents:
        return True
    if _is_protected_hook_file(candidate):
        return True
    if home is not None and _is_protected_hooks_dir(candidate, home):
        return True
    return False


def _token_targets_protected_assets(
    tok: str,
    state_real: Path,
    runtime_real: Path,
    protected_dirs: tuple[Path, ...],
    keys_root: Path,
    base_dir: Path | None = None,
) -> bool:
    if _token_targets_protected_autoloop(tok, state_real, runtime_real, protected_dirs, base_dir):
        return True
    if not tok:
        return False
    home = _resolve_home()
    expanded_tok = _expand_known_shell_env(tok, home, runtime_real)
    cleaned = expanded_tok.strip("\"'")
    norm = cleaned.replace("\\", "/")
    if any(
        m in norm
        for m in (
            "pre_mr_override_allowed_signers",
            "pre_mr_override_ed25519",
            ".gemini/harness/keys",
            ".git/hooks",
            ".gemini/harness/hooks",
            "hooks/pre-push",
            "git-pre-push-guard.py",
            str(keys_root),
        )
    ):
        return True
    probe = re.sub(r"/\*+$", "", cleaned)
    if probe and "$" not in probe and not any(ch in probe for ch in ("*", "?", "[")):
        expanded = _expand_path(probe, home)
        if not expanded.is_absolute() and base_dir is not None:
            expanded = base_dir / expanded
        if expanded.is_absolute():
            p = Path(os.path.realpath(str(expanded)))
            if _path_hits_protected_assets(p, state_real, runtime_real, protected_dirs, keys_root, home):
                return True
    return False


def _check_scope_locks_shell(cmd_text: str, cwd: str = "") -> dict[str, str] | None:
    home = _resolve_home()
    state_real, runtime_real, protected_dirs = _autoloop_protected_roots()
    keys_root = Path(os.path.realpath(str(home / ".gemini" / "harness" / "keys")))
    cur_dir: Path | None = None
    old_dir: Path | None = None
    dir_stack: list[Path] = []
    cwd_in_protected = False
    if cwd and cwd.strip():
        cur_dir = Path(os.path.realpath(str(_expand_path(cwd, home))))
        cwd_in_protected = _path_hits_protected_assets(cur_dir, state_real, runtime_real, protected_dirs, keys_root, home)
    markers = (
        "scope-locks",
        "approvals",
        "_derived_registry",
        "AUTOLOOP_STATE_ROOT",
        "governed-cli-autoloop",
        ".gemini/harness/keys",
        ".gemini/harness/hooks",
        ".git/hooks",
        "pre_mr_override_allowed_signers",
        "pre_mr_override_ed25519",
        "pre-push",
        "git-pre-push-guard.py",
        str(keys_root),
        str(state_real),
        str(runtime_real),
        *(str(d) for d in protected_dirs),
    )
    may_mutate_ancestor = bool(re.search(r"\b(?:rm|mv|rmdir|cp|chmod|chown|truncate)\b", cmd_text))
    if not cwd_in_protected and not may_mutate_ancestor and not any(m and m in cmd_text for m in markers):
        return None

    deny_msg = (
        "Blocked by harness-guard: direct shell tampering, relocation, or deletion of protected gate assets "
        "(`scope-locks/`, `approvals/`, `keys/`, or `hooks/pre-push`) is prohibited; "
        "use `autoloop_ctl.py` for scope-locks/approvals and human-terminal `pre_mr_override.py` for keys."
    )

    lexed = _lex_shell_tokens(cmd_text)
    if lexed is None:
        if cwd_in_protected or any(m and m in cmd_text for m in markers):
            return _deny(deny_msg)
        return None

    segments: list[tuple[str, list[tuple[str, str]]]] = []
    cur: list[tuple[str, str]] = []
    prev_sep = ""
    for kind, tok in lexed:
        if kind == "SEP":
            if cur:
                segments.append((prev_sep, cur))
                cur = []
            prev_sep = tok
        else:
            cur.append((kind, tok))
    if cur:
        segments.append((prev_sep, cur))

    pipe_tainted = False
    cd_tainted = cwd_in_protected
    for sep, seg in segments:
        if sep != "|":
            pipe_tainted = False

        cmd_tokens: list[str] = []
        seg_words: list[str] = []
        i = 0
        while i < len(seg):
            kind, tok = seg[i]
            if kind == "REDIR":
                if i + 1 < len(seg) and seg[i + 1][0] == "WORD":
                    nxt = seg[i + 1][1]
                    seg_words.append(nxt)
                    if ("`" in nxt or "$(" in nxt) and (
                        cd_tainted
                        or _token_targets_protected_assets(nxt, state_real, runtime_real, protected_dirs, keys_root, cur_dir)
                    ):
                        return _deny(deny_msg)
                    is_fd_dup = tok.endswith((">&", "<&")) and (nxt == "-" or nxt.isdigit())
                    if ">" in tok and not is_fd_dup:
                        if (
                            cd_tainted and not _expand_path(nxt, home).is_absolute()
                        ) or _token_targets_protected_assets(nxt, state_real, runtime_real, protected_dirs, keys_root, cur_dir):
                            return _deny(deny_msg)
                    i += 2
                    continue
                i += 1
                continue
            seg_words.append(tok)
            if ("`" in tok or "$(" in tok) and (
                cd_tainted
                or _token_targets_protected_assets(tok, state_real, runtime_real, protected_dirs, keys_root, cur_dir)
            ):
                return _deny(deny_msg)
            cmd_tokens.append(tok)
            i += 1

        _, raw_exe, rest, chdir_targets = _unwrap_command(cmd_tokens)
        seg_dir = cur_dir
        for d in chdir_targets:
            resolved_d = _resolve_shell_path(d, seg_dir, home, runtime_real)
            if resolved_d is not None:
                seg_dir = resolved_d
        seg_cd_tainted = (
            cd_tainted
            or (seg_dir is not None and _path_hits_protected_assets(seg_dir, state_real, runtime_real, protected_dirs, keys_root, home))
            or any(
                _token_targets_protected_assets(d, state_real, runtime_real, protected_dirs, keys_root, cur_dir)
                for d in chdir_targets
            )
        )
        all_seg_tokens = [*seg_words, *([raw_exe] if raw_exe else []), *rest]
        seg_touches = seg_cd_tainted or any(
            _token_targets_protected_assets(t, state_real, runtime_real, protected_dirs, keys_root, seg_dir)
            for t in all_seg_tokens
        )

        if not raw_exe:
            if seg_touches:
                return _deny(deny_msg)
            continue
        exe_name = Path(raw_exe).name

        if exe_name == "cd":
            prev_dir = cur_dir
            target_dir = next((a for a in rest if not a.startswith("-")), "")
            has_dash = "-" in rest
            if target_dir:
                resolved_cd = _resolve_shell_path(target_dir, prev_dir, home, runtime_real)
            elif has_dash:
                resolved_cd = old_dir
            else:
                resolved_cd = home
            if resolved_cd is not None:
                if prev_dir is not None:
                    old_dir = prev_dir
                cur_dir = resolved_cd
                cd_tainted = bool(
                    _path_hits_protected_assets(resolved_cd, state_real, runtime_real, protected_dirs, keys_root, home)
                    or (
                        target_dir
                        and _token_targets_protected_assets(
                            target_dir, state_real, runtime_real, protected_dirs, keys_root, prev_dir
                        )
                    )
                )
            else:
                cd_tainted = bool(
                    cd_tainted
                    or (
                        target_dir
                        and _token_targets_protected_assets(
                            target_dir, state_real, runtime_real, protected_dirs, keys_root, prev_dir
                        )
                    )
                )
            continue

        if exe_name == "pushd":
            prev_dir = cur_dir
            suppress_cd = "-n" in rest
            non_flag_args = [a for a in rest if a != "--" and a != "-n"]
            rot_arg = next((a for a in non_flag_args if re.fullmatch(r"[+-]\d+", a)), "")
            target_dir = next((a for a in non_flag_args if not a.startswith("-") and not re.fullmatch(r"\+\d+", a)), "")
            if target_dir:
                resolved_cd = _resolve_shell_path(target_dir, prev_dir, home, runtime_real)
                if resolved_cd is not None and not suppress_cd:
                    if prev_dir is not None:
                        dir_stack.append(prev_dir)
                        old_dir = prev_dir
                    cur_dir = resolved_cd
                    cd_tainted = bool(
                        _path_hits_protected_assets(resolved_cd, state_real, runtime_real, protected_dirs, keys_root, home)
                        or _token_targets_protected_assets(
                            target_dir, state_real, runtime_real, protected_dirs, keys_root, prev_dir
                        )
                    )
                else:
                    if resolved_cd is not None and suppress_cd:
                        dir_stack.append(resolved_cd)
                    cd_tainted = bool(
                        cd_tainted
                        or _token_targets_protected_assets(
                            target_dir, state_real, runtime_real, protected_dirs, keys_root, prev_dir
                        )
                    )
            elif rot_arg:
                if not suppress_cd:
                    cd_tainted = bool(
                        cd_tainted
                        or any(
                            _path_hits_protected_assets(p, state_real, runtime_real, protected_dirs, keys_root, home)
                            for p in dir_stack
                        )
                    )
            elif not suppress_cd and dir_stack:
                top = dir_stack.pop()
                if prev_dir is not None:
                    dir_stack.append(prev_dir)
                    old_dir = prev_dir
                cur_dir = top
                cd_tainted = _path_hits_protected_assets(top, state_real, runtime_real, protected_dirs, keys_root, home)
            continue

        if exe_name == "popd":
            suppress_cd = "-n" in rest
            idx_arg = next((a for a in rest if re.fullmatch(r"[+-]\d+", a)), "")
            if idx_arg and idx_arg != "+0":
                if not suppress_cd:
                    cd_tainted = bool(
                        cd_tainted
                        or any(
                            _path_hits_protected_assets(p, state_real, runtime_real, protected_dirs, keys_root, home)
                            for p in dir_stack
                        )
                    )
            elif dir_stack:
                popped = dir_stack.pop()
                if not suppress_cd:
                    if cur_dir is not None:
                        old_dir = cur_dir
                    cur_dir = popped
                    cd_tainted = _path_hits_protected_assets(popped, state_real, runtime_real, protected_dirs, keys_root, home)
            continue

        if exe_name in AUTOLOOP_ANCESTOR_MUTATE_EXES:
            for operand in _extract_destructive_operands(exe_name, rest):
                resolved_op = _resolve_shell_path(operand, seg_dir, home, runtime_real)
                if resolved_op is not None and (
                    _path_is_autoloop_ancestor(resolved_op, state_real, runtime_real)
                    or resolved_op == keys_root
                    or resolved_op in keys_root.parents
                    or _path_hits_protected_assets(resolved_op, state_real, runtime_real, protected_dirs, keys_root, home)
                ):
                    return _deny(deny_msg)
            if exe_name == "mv":
                for dest_op in _extract_mv_destinations(rest):
                    resolved_dest = _resolve_shell_path(dest_op, seg_dir, home, runtime_real)
                    if resolved_dest is not None and _path_hits_protected_assets(
                        resolved_dest, state_real, runtime_real, protected_dirs, keys_root, home
                    ):
                        return _deny(deny_msg)

        if exe_name == "cp":
            def _cp_dest_is_locked(dest: str) -> bool:
                if _token_targets_protected_assets(dest, state_real, runtime_real, protected_dirs, keys_root, seg_dir):
                    return True
                resolved_dest = _resolve_shell_path(dest, seg_dir, home, runtime_real)
                if resolved_dest is not None and _path_hits_protected_assets(
                    resolved_dest, state_real, runtime_real, protected_dirs, keys_root, home
                ):
                    return True
                return seg_cd_tainted and not _expand_path(_expand_known_shell_env(dest, home, runtime_real), home).is_absolute()

            pos_args: list[str] = []
            cp_has_target_dir = False
            j = 0
            while j < len(rest):
                a = rest[j]
                if a == "--":
                    pos_args.extend(rest[j + 1 :])
                    break
                if a in ("-t", "--target-directory"):
                    cp_has_target_dir = True
                    if j + 1 >= len(rest) or _cp_dest_is_locked(rest[j + 1]):
                        return _deny(deny_msg)
                    j += 2
                    continue
                if a.startswith("--target-directory="):
                    cp_has_target_dir = True
                    dest_val = a.split("=", 1)[1]
                    if not dest_val or _cp_dest_is_locked(dest_val):
                        return _deny(deny_msg)
                    j += 1
                    continue
                if a.startswith("-") and not a.startswith("--") and "t" in a[1:]:
                    cp_has_target_dir = True
                    t_idx = a.find("t", 1)
                    attached = a[t_idx + 1 :]
                    if attached:
                        if _cp_dest_is_locked(attached):
                            return _deny(deny_msg)
                        j += 1
                    else:
                        if j + 1 >= len(rest) or _cp_dest_is_locked(rest[j + 1]):
                            return _deny(deny_msg)
                        j += 2
                    continue
                if not a.startswith("-"):
                    pos_args.append(a)
                j += 1
            if not cp_has_target_dir and pos_args and _cp_dest_is_locked(pos_args[-1]):
                return _deny(deny_msg)
            if seg_touches or any(
                (rp := _resolve_shell_path(p, seg_dir, home, runtime_real)) is not None
                and _path_hits_protected_assets(rp, state_real, runtime_real, protected_dirs, keys_root)
                for p in pos_args
            ):
                pipe_tainted = True
            continue

        if pipe_tainted and (exe_name in SCOPE_LOCKS_PIPE_SINKS or PYTHON_EXE_RE.match(exe_name)):
            return _deny(deny_msg)
        if not seg_touches:
            continue
        pipe_tainted = True

        if raw_exe.startswith("-"):
            return _deny(deny_msg)

        if exe_name == "autoloop_ctl.py":
            if _is_trusted_autoloop_ctl(raw_exe, home, seg_dir):
                continue
            return _deny(deny_msg)
        if PYTHON_EXE_RE.match(exe_name):
            if _is_safe_python_scope_cmd(rest, home, seg_dir):
                continue
            return _deny(deny_msg)
        if exe_name == "sed":
            if any(a == "-i" or a.startswith("-i") or a.startswith("--in-place") for a in rest):
                return _deny(deny_msg)
            continue
        if exe_name in SCOPE_LOCKS_ALWAYS_MUTATE_EXES:
            return _deny(deny_msg)
    return None


def _is_obsidian_write_subcommand(subcmd: str) -> bool:
    low = subcmd.strip().lower()
    return low in OBSIDIAN_WRITE_SUBCOMMANDS or any(low.endswith(sfx) for sfx in OBSIDIAN_WRITE_SUFFIXES)


def _obsidian_arg_targets_workbench(val: str, wb_cfg: dict[str, Any], home: Path) -> bool:
    cleaned = val.strip().strip("\"'")
    if not cleaned:
        return False
    norm = cleaned.replace("\\", "/").strip("/")
    p = _expand_path(cleaned, home)
    if p.is_absolute():
        if _is_workbench_distill_target(
            Path(os.path.realpath(str(p))), wb_cfg["wb_root_real"], wb_cfg["distill_prefixes"]
        ):
            return True
    elif wb_cfg["vault_root"]:
        vault_root = _expand_path(wb_cfg["vault_root"], home)
        candidate = Path(os.path.realpath(str(vault_root / norm)))
        if _is_workbench_distill_target(candidate, wb_cfg["wb_root_real"], wb_cfg["distill_prefixes"]):
            return True
    wb_name = wb_cfg["wb_root_real"].name
    if wb_name and wb_name in norm:
        after = norm.split(wb_name, 1)[1].lstrip("/").lower()
        parts = tuple(seg for seg in after.split("/") if seg)
        if any(parts[: len(prefix)] == prefix for prefix in wb_cfg["distill_prefixes"]):
            return True
    return False


def _check_obsidian_cli_cross_write(
    rest: list[str], cwd: str, wb_cfg: dict[str, Any], env_vars: dict[str, str], home: Path
) -> dict[str, str] | None:
    bypass_env = wb_cfg["bypass_env"]
    if env_vars.get(bypass_env) == "1" or os.environ.get(bypass_env, "0") == "1":
        return None
    if _cwd_allowed_for_workbench(cwd, wb_cfg, home):
        return None
    idx = 0
    if idx < len(rest) and rest[idx].lower().startswith("vault="):
        idx += 1
    if idx >= len(rest):
        return None
    subcmd = rest[idx]
    if not _is_obsidian_write_subcommand(subcmd):
        return None
    for tok in rest[idx + 1 :]:
        candidate = tok.split("=", 1)[1] if "=" in tok else tok
        if _obsidian_arg_targets_workbench(candidate, wb_cfg, home):
            targets = ", ".join(wb_cfg["daily_kb_targets"]) or "your general knowledge base"
            return _deny(
                f"Blocked by harness-guard: cwd ({cwd}) cannot write to workbench via `obsidian {subcmd}` ({candidate}). "
                f"Write general notes to {targets} (or set {bypass_env}=1)."
            )
    return None


def _arg_matches_required_flag(arg: str, flag: str) -> bool:
    if arg == flag:
        return True
    if flag.startswith("--"):
        return arg.startswith(f"{flag}=")
    # Short single-letter flag (e.g. `-s`): accept inline path (`-s/path`, `-s~/...`, `-s./...`)
    # without matching unrelated flags like `-strict`.
    if len(flag) == 2 and flag.startswith("-"):
        return arg.startswith((f"{flag}/", f"{flag}~", f"{flag}.", f"{flag}="))
    return False


DEFAULT_PRE_MR_LOW_TIER_MODEL_RE = r"(?:^|[-_/:])(flash|flash_lite|lite|mini|nano|haiku|helium|hydrogen|orchestrator|low|medium|minimal|off)(?:$|[-_/:])"
LEGACY_PRE_MR_LOW_TIER_MODEL_RE = r"(?:^|[-_/:])(carbon|flash|lite|mini|haiku|helium|hydrogen)(?:$|[-_/:])"
PRE_MR_KNOWN_EFFORTS = ("xhigh", "high", "medium", "low", "max", "minimal", "off")
PRE_MR_HIGH_EFFORTS = frozenset({"high", "xhigh", "max"})
PRE_MR_BLOCKED_FAMILY_TOKENS = frozenset({
    "flash", "flash_lite", "lite", "mini", "nano", "haiku", "helium", "hydrogen", "orchestrator",
    "low", "medium", "minimal", "off",
})
PRE_MR_GEMINI_FRONTIER_RE = re.compile(
    r"^gemini-\d+(?:[.-]\d+)?-(?:pro|neon|carbon|argon)(?:-(?:preview|exp|latest|\d{2,8}))*$"
)
PRE_MR_OPENAI_O_SERIES_RE = re.compile(r"^o[134](?:$|[-.])")
DEFAULT_PRE_MR_INTEGRATION_BRANCH_RE = r"^(?:main|master|develop|dev|release/.*|feature/\d+\.\d+(?:\.\d+)?)$"
DEFAULT_PRE_MR_INTEGRATION_REFS = ("origin/main", "origin/master", "origin/develop")
DEFAULT_PRE_MR_PURE_DOC_EXTS = (".md", ".txt", ".rst")
DEFAULT_PRE_MR_PURE_DOC_PREFIXES = ("docs/", "ops/", ".gitlab/", ".github/")
DEFAULT_PRE_MR_NON_DOC_PREFIXES = ("skills/", "prompts/")
DEFAULT_PRE_MR_HIGH_RISK_TOKENS = (
    "auth",
    "security",
    "permission",
    "migration",
    "mapper",
    "dao",
    "repository",
    "connector",
    "gateway",
    "executor",
    "transaction",
    "snapshot",
    "idempotency",
    "hooks/",
    "scripts/",
)
DEFAULT_PRE_MR_HIGH_RISK_EXTS = (".java", ".py", ".sql", ".ts", ".tsx", ".js", ".jsx", ".kt", ".swift")
DEFAULT_PRE_MR_CHURN_REVIEW_LIMIT = 600
DEFAULT_PRE_MR_BIZ_FILE_LIMIT = 6
GLAB_API_MR_CREATE_PATH_RE = re.compile(r"/merge_requests(?:[?#].*)?$", re.IGNORECASE)
_ARGV_PROJECT_ROOT_RE = re.compile(r"(?:项目根目录|Project\s+root)[：:]\s*`([^`\n]+)`", re.IGNORECASE)
SHELL_EXEC_WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
DELIVERY_TEXT_HINT_RE = re.compile(
    r"(?:\bgit\b.*\bpush\b|\bglab\b.*\b(?:mr|merge_requests)\b|\bmerge_requests\b|"
    r"\bpre_mr_override\.py\b|\bpre_mr_overrides\b|\bpre_mr_delivery_state\b|"
    r"\bpre_mr_override_allowed_signers\b|\bpre_mr_override_ed25519\b|\bpre-push\b|\bgit-pre-push-guard\b)",
    re.IGNORECASE | re.DOTALL,
)


_REDIR_OPS_3 = ("<<<", "&>>", "<<-")
_REDIR_OPS_2 = ("&>", ">>", "<<", "<>", ">&", "<&", ">|")
_REDIR_OPS_1 = (">", "<")
_REDIR_VAR_FD_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_]*\}$")
_SEP_OPS_2 = ("&&", "||", "|&", ";;")
_SEP_OPS_1 = (";", "|", "&", "(", ")", "\n")


def _lex_shell_tokens(command: str) -> list[tuple[str, str]] | None:
    """POSIX-aware shell lexer separating segment operators, redirections (with adjacent numeric fd), and words.

    Returns a list of `(kind, text)` where `kind` is `'SEP'`, `'REDIR'`, or `'WORD'`,
    or `None` on unclosed quotes / trailing escape (fail-closed).
    """
    tokens: list[tuple[str, str]] = []
    n = len(command)
    i = 0
    buf: list[str] = []
    has_word = False
    word_quoted = False

    def _flush_word() -> None:
        nonlocal has_word, word_quoted
        if has_word:
            tokens.append(("WORD", "".join(buf)))
            buf.clear()
            has_word = False
            word_quoted = False

    while i < n:
        ch = command[i]
        if ch in " \t\r":
            _flush_word()
            i += 1
            continue
        if ch == "#" and not has_word:
            while i < n and command[i] != "\n":
                i += 1
            continue
        if ch == "'":
            has_word = True
            word_quoted = True
            i += 1
            closed = False
            while i < n:
                if command[i] == "'":
                    i += 1
                    closed = True
                    break
                buf.append(command[i])
                i += 1
            if not closed:
                return None
            continue
        if ch == '"':
            has_word = True
            word_quoted = True
            i += 1
            closed = False
            while i < n:
                c = command[i]
                if c == '"':
                    i += 1
                    closed = True
                    break
                if c == "\\" and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt == "\n":
                        i += 2
                        continue
                    if nxt in ('"', "\\", "$", "`"):
                        buf.append(nxt)
                        i += 2
                        continue
                buf.append(c)
                i += 1
            if not closed:
                return None
            continue
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = command[i + 1]
            if nxt == "\n":
                i += 2
                continue
            buf.append(nxt)
            has_word = True
            word_quoted = True
            i += 2
            continue

        rem3 = command[i : i + 3]
        rem2 = command[i : i + 2]
        redir_op = ""
        if rem3 in _REDIR_OPS_3:
            redir_op = rem3
        elif rem2 in _REDIR_OPS_2:
            redir_op = rem2
        elif ch in _REDIR_OPS_1:
            redir_op = ch
        if redir_op:
            fd_prefix = ""
            if has_word and not word_quoted and not redir_op.startswith("&") and buf:
                cand_fd = "".join(buf)
                if cand_fd.isdigit() or _REDIR_VAR_FD_RE.fullmatch(cand_fd) is not None:
                    fd_prefix = cand_fd
                    buf.clear()
                    has_word = False
                    word_quoted = False
            if has_word:
                _flush_word()
            tokens.append(("REDIR", fd_prefix + redir_op))
            i += len(redir_op)
            continue

        sep_op = ""
        if rem2 in _SEP_OPS_2:
            sep_op = rem2
        elif ch in _SEP_OPS_1:
            sep_op = ch
        if sep_op:
            _flush_word()
            tokens.append(("SEP", sep_op))
            i += len(sep_op)
            continue

        buf.append(ch)
        has_word = True
        i += 1

    _flush_word()
    return tokens


def _split_shell_segments_with_redirs(command: str) -> list[tuple[list[str], list[tuple[str, str]]]]:
    lexed = _lex_shell_tokens(command)
    if lexed is None:
        return []
    segments: list[tuple[list[str], list[tuple[str, str]]]] = []
    cur_words: list[str] = []
    cur_redirs: list[tuple[str, str]] = []
    i = 0
    n = len(lexed)
    while i < n:
        kind, tok = lexed[i]
        if kind == "SEP":
            if cur_words or cur_redirs:
                segments.append((cur_words, cur_redirs))
                cur_words = []
                cur_redirs = []
            i += 1
            continue
        if kind == "REDIR":
            if i + 1 < n and lexed[i + 1][0] == "WORD":
                cur_redirs.append((tok, lexed[i + 1][1]))
                i += 2
            else:
                cur_redirs.append((tok, ""))
                i += 1
            continue
        cur_words.append(tok)
        i += 1
    if cur_words or cur_redirs:
        segments.append((cur_words, cur_redirs))
    return segments


def _split_shell_segments_whitespace(command: str) -> list[list[str]]:
    return [words for words, _ in _split_shell_segments_with_redirs(command) if words]


def _sanitized_git_env() -> dict[str, str]:
    """Return process env with Git hook-injected repo vars stripped so `git -C <repo>` never leaks."""
    env = dict(os.environ)
    for var in _GIT_LOCAL_REPO_ENV_VARS:
        env.pop(var, None)
    return env


def _run_git_short(repo_cwd: str, git_args: list[str], timeout: float = 2.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_cwd, *git_args],
            capture_output=True,
            text=True,
            env=_sanitized_git_env(),
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _git_is_ancestor_strict(
    repo_cwd: str,
    ancestor_sha: str,
    descendant_sha: str,
    *,
    timeout: float = 5.0,
) -> bool:
    """Strict 3-state ancestry check: rc=0 -> True, clean rc=1 -> False, any error/timeout -> fail-closed."""
    anc = (ancestor_sha or "").strip()
    desc = (descendant_sha or "").strip()
    if not anc or not desc:
        raise DeliveryGateInternalError(
            f"Ancestry check missing commit SHA (fail-closed): ancestor={anc!r}, descendant={desc!r}"
        )
    if anc == desc:
        return True
    try:
        proc = subprocess.run(
            ["git", "-C", repo_cwd, "merge-base", "--is-ancestor", anc, desc],
            capture_output=True,
            text=True,
            env=_sanitized_git_env(),
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeliveryGateInternalError(
            f"Git ancestry check failed ({anc[:9]}..{desc[:9]}, fail-closed): {type(exc).__name__}: {exc}"
        ) from exc
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    if proc.returncode == 128:
        # Distinguish pruned/GC'd historical ancestor commit in a healthy non-shallow repo
        # from shallow clone, corrupt repo, or missing descendant commit (fail-closed!).
        rc_sh, sh_out = _run_git_short(repo_cwd, ["rev-parse", "--is-shallow-repository"], timeout=timeout)
        rc_desc, _ = _run_git_short(repo_cwd, ["cat-file", "-e", f"{desc}^{{commit}}"], timeout=timeout)
        rc_anc, _ = _run_git_short(repo_cwd, ["cat-file", "-e", f"{anc}^{{commit}}"], timeout=timeout)
        if rc_sh == 0 and sh_out.strip().lower() == "false" and rc_desc == 0 and rc_anc != 0:
            return False
    err_detail = (proc.stderr or proc.stdout or "").strip()
    raise DeliveryGateInternalError(
        f"Git ancestry check returned unexpected exit {proc.returncode} ({anc[:9]}..{desc[:9]}, fail-closed)"
        + (f": {err_detail[:160]}" if err_detail else "")
    )


def _normalize_branch_ref(ref: str) -> str:
    s = (ref or "").strip().strip("\"'")
    for prefix in ("refs/remotes/origin/", "refs/heads/", "origin/"):
        if s.startswith(prefix):
            return s[len(prefix) :]
    return s


def _parse_pre_mr_gate_cfg(policy: dict[str, Any]) -> dict[str, Any] | None:
    raw = policy.get("pre_mr_receipt_gate")
    if not isinstance(raw, dict) or not raw.get("enabled", False):
        return None
    raw_low_pat = str(raw.get("low_tier_model_pattern") or "").strip()
    low_pat = raw_low_pat or DEFAULT_PRE_MR_LOW_TIER_MODEL_RE
    int_pat = str(raw.get("integration_branch_pattern") or DEFAULT_PRE_MR_INTEGRATION_BRANCH_RE)
    low_pat_compiled_ok = True
    try:
        low_re = re.compile(low_pat, re.IGNORECASE)
    except re.error:
        low_re = re.compile(DEFAULT_PRE_MR_LOW_TIER_MODEL_RE, re.IGNORECASE)
        low_pat_compiled_ok = False
    is_custom_low_pat = bool(
        raw_low_pat
        and low_pat_compiled_ok
        and raw_low_pat not in (DEFAULT_PRE_MR_LOW_TIER_MODEL_RE, LEGACY_PRE_MR_LOW_TIER_MODEL_RE)
    )
    try:
        int_re = re.compile(int_pat, re.IGNORECASE)
    except re.error:
        int_re = re.compile(DEFAULT_PRE_MR_INTEGRATION_BRANCH_RE, re.IGNORECASE)
    raw_int_refs = raw.get("integration_refs")
    if isinstance(raw_int_refs, list) and raw_int_refs:
        int_refs = tuple(str(x).strip() for x in raw_int_refs if str(x).strip())
    else:
        int_refs = DEFAULT_PRE_MR_INTEGRATION_REFS
    default_base = str(raw.get("default_base_ref") or "origin/main").strip() or "origin/main"
    if default_base and default_base not in int_refs:
        int_refs = (default_base, *int_refs)
    return {
        "default_base_ref": default_base,
        "integration_refs": int_refs,
        "allow_env_bypass": bool(raw.get("allow_env_bypass", False)),
        "bypass_env": str(raw.get("bypass_env") or "HARNESS_ALLOW_NO_PRE_MR").strip() or "HARNESS_ALLOW_NO_PRE_MR",
        "tiny_churn_limit": int(raw.get("tiny_churn_limit", 30)),
        "churn_review_limit": int(raw.get("churn_review_limit", DEFAULT_PRE_MR_CHURN_REVIEW_LIMIT)),
        "business_file_limit": int(raw.get("business_file_limit", DEFAULT_PRE_MR_BIZ_FILE_LIMIT)),
        "require_heterogeneous_models": bool(raw.get("require_heterogeneous_models", True)),
        "require_six_tuple": bool(raw.get("require_six_tuple", True)),
        "pure_doc_exts": frozenset(str(x).lower() for x in (raw.get("pure_doc_exts") or DEFAULT_PRE_MR_PURE_DOC_EXTS)),
        "pure_doc_prefixes": tuple(str(x).lower() for x in (raw.get("pure_doc_prefixes") or DEFAULT_PRE_MR_PURE_DOC_PREFIXES)),
        "non_doc_prefixes": tuple(str(x).lower() for x in (raw.get("non_doc_prefixes") or DEFAULT_PRE_MR_NON_DOC_PREFIXES)),
        "high_risk_tokens": tuple(str(x).lower() for x in (raw.get("high_risk_tokens") or DEFAULT_PRE_MR_HIGH_RISK_TOKENS)),
        "high_risk_exts": frozenset(str(x).lower() for x in (raw.get("high_risk_exts") or DEFAULT_PRE_MR_HIGH_RISK_EXTS)),
        "low_tier_re": low_re,
        "custom_low_tier_pattern": is_custom_low_pat,
        "integration_branch_re": int_re,
    }


def _is_pure_non_exec_doc(path: str, cfg: dict[str, Any]) -> bool:
    norm = path.strip().replace("\\", "/").lstrip("./").lower()
    for ndp in cfg["non_doc_prefixes"]:
        if norm.startswith(ndp) or f"/{ndp}" in norm:
            return False
    if norm.startswith(cfg["pure_doc_prefixes"]):
        return True
    return Path(norm).suffix in cfg["pure_doc_exts"]


def _is_pre_mr_high_risk_path(path: str, cfg: dict[str, Any]) -> bool:
    norm = path.strip().replace("\\", "/").lstrip("./").lower()
    if any(norm.startswith(ndp) or f"/{ndp}" in norm for ndp in cfg["non_doc_prefixes"]):
        return True
    if Path(norm).suffix in cfg["high_risk_exts"]:
        return True
    return any(tok in norm for tok in cfg["high_risk_tokens"])


def _is_business_file(path: str, cfg: dict[str, Any]) -> bool:
    if _is_pure_non_exec_doc(path, cfg):
        return False
    norm = path.strip().replace("\\", "/").lstrip("./")
    low = norm.lower()
    padded = f"/{low}"
    fname = Path(low).name
    if any(seg in padded for seg in ("/src/test/", "/tests/", "/test/", "/__tests__/")):
        return False
    if fname.startswith("test_") and fname.endswith(".py"):
        return False
    if fname.endswith(("test.java", "tests.java", ".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx", ".test.js", ".spec.js")):
        return False
    return True


def _is_pre_mr_exempt_diff(
    changed_files: list[str],
    total_churn: int,
    cfg: dict[str, Any],
    biz_count: int | None = None,
) -> bool:
    if not changed_files:
        return False
    if all(_is_pure_non_exec_doc(p, cfg) for p in changed_files):
        return True
    eff_biz = biz_count if biz_count is not None else sum(1 for p in changed_files if _is_business_file(p, cfg))
    if eff_biz >= cfg["business_file_limit"]:
        return False
    if total_churn <= cfg["tiny_churn_limit"] and not any(_is_pre_mr_high_risk_path(p, cfg) for p in changed_files):
        return True
    return False


PI_EFFORT_SUFFIXES = ("xhigh", "high", "medium", "low", "minimal", "off")


def _match_trailing_effort_suffix(
    base_low: str,
    candidates: tuple[str, ...] = PRE_MR_KNOWN_EFFORTS,
) -> str:
    for sfx in candidates:
        if base_low.endswith(f"-{sfx}") and len(base_low) > len(sfx) + 1:
            if sfx == "max" and base_low.endswith("-codex-max"):
                continue
            return sfx
    return ""


def normalize_pre_mr_model_spec(raw: str) -> dict[str, str] | None:
    """Single-boundary model spec normalizer supporting colon and hyphen effort variants."""
    if not isinstance(raw, str):
        return None
    spec = raw.strip()
    if not spec or spec.startswith(("-", "/")) or "\x00" in spec or any(ch.isspace() or ord(ch) < 32 for ch in spec):
        return None
    if spec.count("/") > 1 or spec.count(":") > 1:
        return None
    if "/" in spec:
        provider, rest = spec.split("/", 1)
        provider = provider.strip().lower()
        rest = rest.strip()
        if not provider or not rest or rest.startswith("-"):
            return None
    else:
        provider, rest = "antigravity", spec

    provider_candidates = PRE_MR_KNOWN_EFFORTS if provider == "antigravity" else PI_EFFORT_SUFFIXES
    if ":" in rest:
        base_raw, effort_raw = rest.rsplit(":", 1)
        base_low = base_raw.strip().lower()
        effort = effort_raw.strip().lower()
        if not base_low or not effort or effort not in PRE_MR_KNOWN_EFFORTS:
            return None
        trailing = _match_trailing_effort_suffix(base_low, provider_candidates)
        if trailing:
            if trailing != effort:
                return None
            base_low = base_low[: -(len(trailing) + 1)]
            if not base_low:
                return None
        if _match_trailing_effort_suffix(base_low, provider_candidates):
            return None
        base = base_low
    else:
        rest_low = rest.lower()
        trailing = _match_trailing_effort_suffix(rest_low, provider_candidates)
        if trailing:
            base = rest_low[: -(len(trailing) + 1)]
            effort = trailing
            if not base or _match_trailing_effort_suffix(base, provider_candidates):
                return None
        else:
            base = rest_low
            effort = ""

    cli_id = f"{base}-{effort}" if (effort and "orchestrator" not in base) else base
    canonical_spec = f"{provider}/{base}:{effort}" if effort else f"{provider}/{base}"
    return {
        "provider": provider,
        "base": base,
        "effort": effort,
        "spec": canonical_spec,
        "cli_id": cli_id,
    }


def classify_pre_mr_model_tier_detail(raw: str) -> tuple[bool, str, str]:
    """Structured high-tier allowlist classification returning (ok, code, detail)."""
    parsed = normalize_pre_mr_model_spec(raw)
    if parsed is None:
        return False, "invalid", f"invalid model spec: {raw!r}"
    base = parsed["base"]
    effort = parsed["effort"]
    tokens = {tok for tok in re.split(r"[-_/:.]", base) if tok}
    if (
        tokens & PRE_MR_BLOCKED_FAMILY_TOKENS
        or any(sub in base for sub in ("flash", "helium", "hydrogen", "haiku", "orchestrator"))
    ):
        return False, "blocked_family", f"lightweight/orchestrator model family {base!r} is disallowed for formal pre-mr"
    has_non_codex_max_tail = base.endswith("-max") and not base.endswith("-codex-max")
    is_frontier = (
        not has_non_codex_max_tail
        and (
            bool(PRE_MR_GEMINI_FRONTIER_RE.fullmatch(base))
            or (base.startswith("claude-") and bool(tokens & {"opus", "sonnet"}))
            or base.startswith(("gpt-", "codex"))
            or bool(PRE_MR_OPENAI_O_SERIES_RE.match(base))
        )
    )
    if not is_frontier:
        return False, "non_frontier", f"base model {base!r} is not in the formal pre-mr frontier allowlist"
    if not effort:
        return False, "missing_effort", f"base model {base!r} lacks explicit high/xhigh effort tier"
    allow_max = parsed["provider"] == "antigravity" and (
        bool(PRE_MR_GEMINI_FRONTIER_RE.fullmatch(base)) or base.startswith("claude-")
    )
    valid_high = PRE_MR_HIGH_EFFORTS if allow_max else frozenset({"high", "xhigh"})
    if effort not in valid_high:
        return False, "low_effort", f"reasoning effort {effort!r} is below formal pre-mr high/xhigh tier"
    return True, "ok", parsed["spec"]


def classify_pre_mr_model_tier(raw: str) -> tuple[bool, str]:
    """Positive high-tier allowlist for formal pre-mr blind review & arbitration."""
    ok, _code, detail = classify_pre_mr_model_tier_detail(raw)
    return ok, detail


def _is_low_tier_pre_mr_model(model_name: str, cfg: dict[str, Any]) -> bool:
    ok, _ = classify_pre_mr_model_tier(model_name)
    if not ok:
        return True
    if cfg.get("custom_low_tier_pattern") and cfg["low_tier_re"].search(model_name):
        return True
    return False


def _model_family(model_name: str) -> str:
    low = (model_name or "").strip().lower()
    if "/" in low:
        low = low.split("/", 1)[1]
    if ":" in low:
        low = low.split(":", 1)[0]
    if not low:
        return ""
    if any(tok in low for tok in ("gemini", "neon", "carbon", "argon", "helium", "hydrogen")):
        return "gemini"
    if any(tok in low for tok in ("claude", "sonnet", "opus", "haiku")):
        return "claude"
    if any(tok in low for tok in ("gpt", "openai", "codex", "o1", "o3", "o4")):
        return "openai"
    return re.split(r"[-_/:]", low, maxsplit=1)[0]


def _live_models_expect_heterogeneous(home: Path) -> bool:
    raw_override = (os.environ.get("HARNESS_MODELS_JSON") or "").strip()
    cfg_path = _expand_path(raw_override, home) if raw_override else (home / ".gemini" / "harness" / "config" / "models.json")
    if not cfg_path.is_file():
        return False
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(cfg, dict):
        return False
    ra = str(cfg.get("pre_mr_reviewer_a") or "").strip()
    rb = str(cfg.get("pre_mr_reviewer_b") or "").strip()
    if not ra or not rb:
        return False
    return _model_family(ra) != _model_family(rb)


def _extract_model_from_argv_file(argv_path: Path) -> str:
    if not argv_path.is_file():
        return ""
    try:
        arr = json.loads(argv_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(arr, list):
        return ""
    for idx, tok in enumerate(arr):
        if tok in ("--model", "-m") and idx + 1 < len(arr) and isinstance(arr[idx + 1], str):
            return arr[idx + 1].strip()
        if isinstance(tok, str) and tok.startswith("--model="):
            return tok.split("=", 1)[1].strip()
    return ""


def _coalesce_role_model_with_spec(raw_model: str, spec_obj: object) -> str:
    raw = (raw_model or "").strip()
    if not isinstance(spec_obj, dict):
        return raw
    sp_model_raw = str(spec_obj.get("model") or "").strip()
    sp_effort = str(spec_obj.get("effort") or "").strip().lower()
    sp_prov = str(spec_obj.get("provider") or "").strip().lower()
    if not sp_model_raw and not sp_effort and not sp_prov:
        return raw
    sp_cand = f"{sp_prov}/{sp_model_raw}" if (sp_prov and sp_model_raw and "/" not in sp_model_raw) else sp_model_raw
    parsed_sp = normalize_pre_mr_model_spec(sp_cand) if sp_cand else None
    if sp_model_raw and parsed_sp is None:
        return "__invalid_effective_spec__"
    if sp_effort and sp_effort not in PRE_MR_KNOWN_EFFORTS:
        return "__invalid_effective_spec__"
    sp_model_prov = parsed_sp["provider"] if (parsed_sp is not None and "/" in sp_model_raw) else ""
    if sp_prov and sp_model_prov and sp_prov != sp_model_prov:
        return "__conflicting_effective_spec__"
    if parsed_sp is not None and parsed_sp["effort"] and sp_effort and parsed_sp["effort"] != sp_effort:
        return "__conflicting_effective_spec__"
    explicit_sp_prov = sp_prov or sp_model_prov
    eff_sp_effort = sp_effort or (parsed_sp["effort"] if parsed_sp is not None else "")
    eff_sp_base = parsed_sp["base"] if parsed_sp is not None else ""
    if not raw:
        if not eff_sp_base:
            return ""
        out_prov = explicit_sp_prov or "antigravity"
        return f"{out_prov}/{eff_sp_base}:{eff_sp_effort}" if eff_sp_effort else f"{out_prov}/{eff_sp_base}"
    parsed_raw = normalize_pre_mr_model_spec(raw)
    if parsed_raw is None:
        return raw
    if eff_sp_base and parsed_raw["base"] != eff_sp_base:
        return "__conflicting_role_model_base__"
    if "/" in raw and explicit_sp_prov and parsed_raw["provider"] != explicit_sp_prov:
        return "__conflicting_role_model_provider__"
    if parsed_raw["effort"] and eff_sp_effort and parsed_raw["effort"] != eff_sp_effort:
        return "__conflicting_role_model_effort__"
    merged_prov = (parsed_raw["provider"] if "/" in raw else "") or explicit_sp_prov or parsed_raw["provider"]
    merged_base = parsed_raw["base"]
    merged_effort = parsed_raw["effort"] or eff_sp_effort
    return f"{merged_prov}/{merged_base}:{merged_effort}" if merged_effort else f"{merged_prov}/{merged_base}"


def _extract_role_model_records(
    pre_mr: dict[str, Any],
    attempt_dir: Path,
    *,
    allow_argv_fallback: bool = False,
) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    rm = pre_mr.get("role_models")
    if isinstance(rm, dict):
        for role, info in rm.items():
            if isinstance(info, dict):
                eff = _coalesce_role_model_with_spec(str(info.get("effective") or ""), info.get("effective_spec"))
                cfg_m = _coalesce_role_model_with_spec(str(info.get("configured") or ""), info.get("configured_spec"))
                fb = bool(info.get("fallback_used"))
                if eff or cfg_m:
                    records[role] = {"effective": eff, "configured": cfg_m, "fallback_used": fb}
            elif isinstance(info, str) and info.strip():
                records[role] = {"effective": info.strip(), "configured": info.strip(), "fallback_used": False}
    if not records and allow_argv_fallback:
        pm_dir = attempt_dir / "pre-mr"
        for role in ("reviewer_a", "reviewer_b", "arbiter", "single"):
            m = _extract_model_from_argv_file(pm_dir / f"{role}.argv.json")
            if m:
                records[role] = {"effective": m, "configured": m, "fallback_used": False}
    return records


def _extract_effective_role_models(pre_mr: dict[str, Any], attempt_dir: Path) -> dict[str, str]:
    return {
        role: rec["effective"]
        for role, rec in _extract_role_model_records(pre_mr, attempt_dir).items()
        if rec.get("effective")
    }


def _role_exit_status(attempt_dir: Path, role: str) -> str:
    """Classify `<attempt_dir>/pre-mr/<role>.exit` as 'ok', 'missing', or 'nonzero'."""
    exit_path = attempt_dir / "pre-mr" / f"{role}.exit"
    if not exit_path.exists() and not exit_path.is_symlink():
        return "missing"
    if not exit_path.is_file():
        return "nonzero"
    try:
        return "ok" if exit_path.read_text(encoding="utf-8").strip() == "0" else "nonzero"
    except OSError:
        return "nonzero"


def _role_exit_ok(attempt_dir: Path, role: str) -> bool:
    return _role_exit_status(attempt_dir, role) == "ok"


def _resolve_repo_identity(repo_cwd: str) -> str:
    real_cwd = os.path.realpath(repo_cwd) if repo_cwd else ""
    if real_cwd and real_cwd in _REPO_ID_CACHE:
        return _REPO_ID_CACHE[real_cwd]
    rc, common = _run_git_short(repo_cwd, ["rev-parse", "--git-common-dir"])
    if rc != 0 or not common:
        return ""
    p = Path(common)
    if not p.is_absolute():
        p = Path(repo_cwd) / p
    resolved = os.path.realpath(str(p))
    if real_cwd:
        _REPO_ID_CACHE[real_cwd] = resolved
    return resolved


def _extract_receipt_repo_identity(attempt_dir: Path, git_meta: dict[str, Any]) -> str:
    direct = str(git_meta.get("repo_identity") or "").strip()
    if direct:
        return os.path.realpath(direct)
    for rel in (
        "pre-mr/reviewer_a.argv.json",
        "pre-mr/reviewer_b.argv.json",
        "pre-mr/arbiter.argv.json",
        "pre-mr/single.argv.json",
        "cli.argv.json",
    ):
        ap = attempt_dir / rel
        if not ap.is_file():
            continue
        try:
            txt = ap.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = _ARGV_PROJECT_ROOT_RE.search(txt)
        if m:
            proj = m.group(1).strip()
            if proj:
                p = Path(proj)
                if p.is_dir():
                    resolved = _resolve_repo_identity(str(p))
                    if resolved:
                        return resolved
                return os.path.realpath(proj)
    return ""


def _extract_receipt_source_branch(attempt_dir: Path, git_meta: dict[str, Any]) -> str:
    raw = str(git_meta.get("source_branch") or "").strip()
    if raw:
        return _normalize_branch_ref(raw)
    st_path = attempt_dir / "git.status.txt"
    if not st_path.is_file():
        return ""
    try:
        first_line = st_path.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
    except (OSError, IndexError):
        return ""
    if not first_line.startswith("## "):
        return ""
    body = first_line[3:].strip()
    if body.startswith(("HEAD ", "No commits yet")):
        return ""
    branch = body.split("...", 1)[0].split(" ", 1)[0].strip()
    return _normalize_branch_ref(branch)


def _override_script_path(home: Path) -> Path:
    sibling = Path(__file__).resolve().parent.parent / "scripts" / "pre_mr_override.py"
    if sibling.is_file():
        return sibling
    return home / ".gemini" / "harness" / "scripts" / "pre_mr_override.py"


def _load_override_module(home: Path):
    script_path = _override_script_path(home)
    cache_key = str(script_path.resolve()) if script_path.exists() else str(script_path)
    if cache_key in _OVERRIDE_MOD_CACHE:
        return _OVERRIDE_MOD_CACHE[cache_key]
    if not script_path.is_file():
        raise DeliveryGateInternalError(f"Missing override verifier script: {script_path}")
    spec = importlib.util.spec_from_file_location("agy_pre_mr_override_mod", str(script_path))
    if spec is None or spec.loader is None:
        raise DeliveryGateInternalError(f"Cannot load override verifier script: {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _OVERRIDE_MOD_CACHE[cache_key] = mod
    return mod


def _atomic_write_json_0600(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _append_audit_0600(audit_path: Path, entry: dict[str, Any]) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(audit_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()


def _parse_run_num(name: str) -> int:
    m = re.match(r"^run-(\d+)$", name)
    return int(m.group(1)) if m else -1


def _validate_pre_mr_receipt_candidate(
    run_dir: Path,
    receipt: dict[str, Any],
    git_meta: dict[str, Any],
    *,
    source_sha: str,
    target_branch: str,
    expected_merge_base: str,
    has_high_risk: bool,
    cfg: dict[str, Any],
    home: Path | None = None,
    repo_identity: str = "",
    source_branch: str = "",
) -> tuple[bool, str]:
    eff_home = home if home is not None else _resolve_home()
    run_id = str(receipt.get("run") or run_dir.name)
    if str(git_meta.get("head_sha") or "").strip() != source_sha:
        return False, ""
    attempt = receipt.get("attempt") or 1
    attempt_dir = run_dir / f"attempt-{attempt}"

    if cfg.get("require_six_tuple", True):
        if repo_identity:
            rec_repo_id = _extract_receipt_repo_identity(attempt_dir, git_meta)
            if not rec_repo_id:
                return False, f"run-{run_id} lacks repo_identity proof (required for 6-tuple verification)"
            if rec_repo_id != os.path.realpath(repo_identity):
                return False, f"run-{run_id} belongs to a different repository (cross-repo reuse denied)"
        if source_branch:
            norm_src = _normalize_branch_ref(source_branch)
            rec_src = _extract_receipt_source_branch(attempt_dir, git_meta)
            if norm_src and norm_src != "<detached>":
                if not rec_src:
                    return False, f"run-{run_id} lacks source_branch proof (git.status.txt / source_branch)"
                if rec_src != norm_src:
                    return False, f"run-{run_id} source branch {rec_src!r} does not match {norm_src!r}"

    if git_meta.get("base_status") != "resolved":
        return False, f"run-{run_id} lacks a resolved base_ref (base_status={git_meta.get('base_status')!r})"
    if git_meta.get("working_dirty") is not False:
        return False, f"run-{run_id} audited a dirty workspace (working_dirty=true)"
    if git_meta.get("truncated") is not False:
        return False, f"run-{run_id} had a truncated diff (truncated=true)"
    req_base = _normalize_branch_ref(str(git_meta.get("requested_base_ref") or ""))
    if target_branch:
        norm_tgt = _normalize_branch_ref(target_branch)
        if not req_base or req_base != norm_tgt:
            return False, f"run-{run_id} targeted {req_base!r}, which does not match {norm_tgt!r}"
        rec_mb = str(git_meta.get("merge_base_sha") or "").strip()
        if expected_merge_base and (not rec_mb or rec_mb != expected_merge_base):
            return False, (
                f"run-{run_id} merge-base ({rec_mb[:9] if rec_mb else 'empty'}) != "
                f"current target merge-base ({expected_merge_base[:9]})"
            )

    verdict = str(receipt.get("verdict") or "").strip().upper()
    if verdict != "PASS":
        fk = receipt.get("failure_kind") or verdict or "FAIL"
        return False, f"latest receipt run-{run_id} for HEAD is {verdict or 'UNKNOWN'} ({fk}); re-run to PASS after fixing"
    if receipt.get("verify_exit_code") != 0:
        return False, f"run-{run_id} verify failed (exit={receipt.get('verify_exit_code')})"
    if receipt.get("reviewer_readonly_verified") is not True:
        return False, f"run-{run_id} failed readonly reviewer verification"
    if receipt.get("veto_errors"):
        return False, f"run-{run_id} has unresolved veto_errors"

    pre_mr = receipt.get("pre_mr_execution")
    if not isinstance(pre_mr, dict):
        return False, f"run-{run_id} was an iterative single-pass run (not official pre-mr)"

    role_records = _extract_role_model_records(pre_mr, attempt_dir, allow_argv_fallback=False)

    eff_mode = str(pre_mr.get("effective_mode") or "").strip()
    reason = str(pre_mr.get("reason") or "").strip()
    if eff_mode == "dual-arbiter":
        cov = pre_mr.get("coverage_summary") or {}
        if not (
            isinstance(cov, dict)
            and (cov.get("reviewer_a") or {}).get("ok") is True
            and (cov.get("reviewer_b") or {}).get("ok") is True
            and (cov.get("arbiter") or {}).get("ok") is True
            and (cov.get("arbiter") or {}).get("blocking_count", 1) == 0
            and (cov.get("arbiter") or {}).get("unresolved_high_severity_count", 1) == 0
        ):
            return False, f"run-{run_id} dual-arbiter coverage or blocking count did not clear"
        if cfg.get("require_six_tuple", True):
            bad_exits = [r for r in ("reviewer_a", "reviewer_b", "arbiter") if not _role_exit_ok(attempt_dir, r)]
            if bad_exits:
                return False, f"run-{run_id} missing or non-zero role exit code ({', '.join(bad_exits)})"
        missing_roles = [r for r in ("reviewer_a", "reviewer_b", "arbiter") if not (role_records.get(r) or {}).get("effective")]
        if missing_roles:
            return False, f"run-{run_id} missing effective role_models ({', '.join(missing_roles)}; argv substitution prohibited)"
        for role in ("reviewer_a", "reviewer_b", "arbiter"):
            model_name = role_records[role]["effective"]
            if _is_low_tier_pre_mr_model(model_name, cfg):
                return False, f"run-{run_id} role {role} downgraded to low-tier model {model_name!r}"
        eff_a = role_records["reviewer_a"]["effective"]
        eff_b = role_records["reviewer_b"]["effective"]
        cfg_a = role_records["reviewer_a"].get("configured") or ""
        cfg_b = role_records["reviewer_b"].get("configured") or ""
        if cfg_a and cfg_b and _model_family(cfg_a) != _model_family(cfg_b) and _model_family(eff_a) == _model_family(eff_b):
            return False, (
                f"run-{run_id} silently degraded heterogeneous dual review to same-family models "
                f"(configured {cfg_a} + {cfg_b}, effective {eff_a} + {eff_b})"
            )
        if cfg.get("require_heterogeneous_models", True) and _live_models_expect_heterogeneous(eff_home):
            if _model_family(eff_a) == _model_family(eff_b):
                return False, (
                    f"run-{run_id} violated active cross-family heterogeneous review policy "
                    f"(effective {eff_a} + {eff_b} share the same model family)"
                )
    elif eff_mode == "single":
        if has_high_risk or not reason.startswith("low_risk"):
            return False, f"run-{run_id} ran single mode (reason={reason!r}); code/high-risk changes require dual-arbiter"
        cov = pre_mr.get("coverage_summary") or {}
        single_cov = cov.get("single") if isinstance(cov.get("single"), dict) else cov
        if not isinstance(single_cov, dict) or single_cov.get("ok") is not True or single_cov.get("blocking_count", 0) != 0:
            return False, f"run-{run_id} single-mode coverage or blocking count failed"
        if not any(rec.get("effective") for rec in role_records.values()):
            return False, f"run-{run_id} single mode missing effective role_models evidence"
    else:
        return False, f"run-{run_id} has invalid pre-mr effective_mode={eff_mode!r}"

    for role, rec in role_records.items():
        model_name = rec.get("effective") or ""
        if model_name and _is_low_tier_pre_mr_model(model_name, cfg):
            return False, f"run-{run_id} role {role} downgraded to low-tier model {model_name!r}"
    return True, f"run-{run_id}"


def _load_recent_evidence_runs(
    ev_root: Path,
    *,
    after_run_num: int = -1,
    max_runs: int | None = None,
) -> list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]]:
    if not ev_root.is_dir():
        return []

    def _run_sort_key(p: Path) -> tuple[int, float]:
        num = _parse_run_num(p.name)
        try:
            mt = p.stat().st_mtime
        except OSError:
            mt = 0.0
        return (num, mt)

    run_dirs = sorted(
        (d for d in ev_root.iterdir() if d.is_dir() and d.name.startswith("run-")),
        key=_run_sort_key,
        reverse=True,
    )
    if max_runs is not None:
        run_dirs = run_dirs[:max_runs]

    loaded: list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]] = []
    for run_dir in run_dirs:
        run_num = _parse_run_num(run_dir.name)
        if after_run_num >= 0 and run_num >= 0 and run_num <= after_run_num:
            continue
        rp = run_dir / "receipt.json"
        if not rp.is_file():
            continue
        try:
            receipt = json.loads(rp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(receipt, dict):
            continue
        attempt = receipt.get("attempt") or 1
        att_dir = run_dir / f"attempt-{attempt}"
        gm_path = att_dir / "git.meta.json"
        if not gm_path.is_file():
            continue
        try:
            git_meta = json.loads(gm_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(git_meta, dict):
            continue
        if run_num < 0:
            try:
                run_num = int(str(receipt.get("run") or -1))
            except ValueError:
                run_num = -1
        if after_run_num >= 0 and run_num <= after_run_num:
            continue
        loaded.append((run_num, run_dir, receipt, git_meta, att_dir))
    return loaded


def _resolve_target_merge_base(repo_cwd: str, target_branch: str, commit_sha: str) -> str:
    norm_tgt = _normalize_branch_ref(target_branch)
    if not norm_tgt or not commit_sha:
        return ""
    for cand in (f"origin/{norm_tgt}", norm_tgt):
        rc_mb, mb = _run_git_short(repo_cwd, ["merge-base", cand, commit_sha], timeout=5.0)
        if rc_mb == 0 and mb:
            return mb
    return ""


def _evaluate_historical_pre_mr_run(
    run_dir: Path,
    receipt: dict[str, Any],
    git_meta: dict[str, Any],
    attempt_dir: Path,
    *,
    cfg: dict[str, Any],
    repo_identity: str = "",
    known_rec_repo: str | None = None,
) -> tuple[str, str]:
    """Classify a historical official pre-mr run strictly from immutable runtime facts.

    Returns `(status, diag)` where `status` is:
      - `"PASS_DUAL"`: valid official dual-arbiter PASS (never invalidated by post-merge main drift or later models.json edits)
      - `"PASS_SINGLE"`: valid low-risk single-mode PASS (never recorded as UNCLOSED_FAIL; live high-risk delivery still enforced in step 4)
      - `"LEGACY_INELIGIBLE"`: core review/verify PASS that only lacks extended 6-tuple metadata (repo_identity/.exit/role_models);
        skipped neutrally so legacy PASSes never poison `unclosed_fails` nor close prior FAILs
      - `"FAIL"`: genuine execution/review/coverage/downgrade failure to track in `unclosed_fails`
    """
    run_id = str(receipt.get("run") or run_dir.name)
    rec_repo_id = known_rec_repo if known_rec_repo is not None else _extract_receipt_repo_identity(attempt_dir, git_meta)
    if repo_identity and rec_repo_id and rec_repo_id != os.path.realpath(repo_identity):
        return "LEGACY_INELIGIBLE", f"run-{run_id} belongs to another repository"

    if git_meta.get("base_status") != "resolved":
        return "FAIL", f"run-{run_id} lacks a resolved base_ref (base_status={git_meta.get('base_status')!r})"
    if git_meta.get("working_dirty") is not False:
        return "FAIL", f"run-{run_id} audited a dirty workspace (working_dirty=true)"
    if git_meta.get("truncated") is not False:
        return "FAIL", f"run-{run_id} had a truncated diff (truncated=true)"

    verdict = str(receipt.get("verdict") or "").strip().upper()
    if verdict != "PASS":
        fk = receipt.get("failure_kind") or verdict or "FAIL"
        return "FAIL", f"run-{run_id} verdict is {verdict or 'UNKNOWN'} ({fk})"
    if receipt.get("verify_exit_code") != 0:
        return "FAIL", f"run-{run_id} verify failed (exit={receipt.get('verify_exit_code')})"
    if receipt.get("reviewer_readonly_verified") is not True:
        return "FAIL", f"run-{run_id} failed readonly reviewer verification"
    if receipt.get("veto_errors"):
        return "FAIL", f"run-{run_id} has unresolved veto_errors"

    pre_mr = receipt.get("pre_mr_execution")
    if not isinstance(pre_mr, dict):
        return "FAIL", f"run-{run_id} was not an official pre-mr run"

    role_records = _extract_role_model_records(pre_mr, attempt_dir, allow_argv_fallback=False)
    legacy_missing_effort_roles: list[str] = []
    for role, rec in role_records.items():
        model_name = rec.get("effective") or ""
        if not model_name:
            continue
        if cfg.get("custom_low_tier_pattern") and cfg["low_tier_re"].search(model_name):
            return "FAIL", f"run-{run_id} role {role} downgraded to custom-blocked model {model_name!r}"
        t_ok, t_code, _ = classify_pre_mr_model_tier_detail(model_name)
        if not t_ok:
            if t_code == "missing_effort":
                legacy_missing_effort_roles.append(f"{role}={model_name}")
            else:
                return "FAIL", f"run-{run_id} role {role} downgraded to low-tier model {model_name!r}"

    eff_mode = str(pre_mr.get("effective_mode") or "").strip()
    reason = str(pre_mr.get("reason") or "").strip()
    if eff_mode == "dual-arbiter":
        cov = pre_mr.get("coverage_summary") or {}
        if not (
            isinstance(cov, dict)
            and (cov.get("reviewer_a") or {}).get("ok") is True
            and (cov.get("reviewer_b") or {}).get("ok") is True
            and (cov.get("arbiter") or {}).get("ok") is True
            and (cov.get("arbiter") or {}).get("blocking_count", 1) == 0
            and (cov.get("arbiter") or {}).get("unresolved_high_severity_count", 1) == 0
        ):
            return "FAIL", f"run-{run_id} dual-arbiter coverage or blocking count did not clear"
        missing_roles = [r for r in ("reviewer_a", "reviewer_b", "arbiter") if not (role_records.get(r) or {}).get("effective")]
        eff_a = (role_records.get("reviewer_a") or {}).get("effective") or ""
        eff_b = (role_records.get("reviewer_b") or {}).get("effective") or ""
        if eff_a and eff_b:
            cfg_a = (role_records.get("reviewer_a") or {}).get("configured") or ""
            cfg_b = (role_records.get("reviewer_b") or {}).get("configured") or ""
            if cfg_a and cfg_b and _model_family(cfg_a) != _model_family(cfg_b) and _model_family(eff_a) == _model_family(eff_b):
                return "FAIL", f"run-{run_id} silently degraded heterogeneous dual review ({cfg_a} + {cfg_b} -> {eff_a} + {eff_b})"
        exit_states = {r: _role_exit_status(attempt_dir, r) for r in ("reviewer_a", "reviewer_b", "arbiter")}
        nonzero_exits = [r for r, st in exit_states.items() if st == "nonzero"]
        if nonzero_exits:
            return "FAIL", f"run-{run_id} role exit non-zero/unreadable: {', '.join(nonzero_exits)}"
        missing_exits = [r for r, st in exit_states.items() if st == "missing"]
        if cfg.get("require_six_tuple", True):
            if repo_identity and not rec_repo_id:
                return "LEGACY_INELIGIBLE", f"run-{run_id} legacy PASS lacks repo_identity metadata"
            if missing_exits or missing_roles:
                return "LEGACY_INELIGIBLE", f"run-{run_id} legacy PASS lacks extended 6-tuple metadata"
        elif missing_roles:
            return "LEGACY_INELIGIBLE", f"run-{run_id} legacy PASS lacks role_models metadata"
        if legacy_missing_effort_roles:
            return "LEGACY_INELIGIBLE", f"run-{run_id} legacy PASS lacks explicit effort tier ({', '.join(legacy_missing_effort_roles)})"
        return "PASS_DUAL", f"run-{run_id}"

    if eff_mode == "single":
        if not reason.startswith("low_risk"):
            return "FAIL", f"run-{run_id} ran single mode without low_risk reason ({reason!r})"
        cov = pre_mr.get("coverage_summary") or {}
        single_cov = cov.get("single") if isinstance(cov.get("single"), dict) else cov
        if not isinstance(single_cov, dict) or single_cov.get("ok") is not True or single_cov.get("blocking_count", 0) != 0:
            return "FAIL", f"run-{run_id} single-mode coverage or blocking count failed"
        if _role_exit_status(attempt_dir, "single") == "nonzero":
            return "FAIL", f"run-{run_id} single role exit non-zero/unreadable"
        if cfg.get("require_six_tuple", True) and repo_identity and not rec_repo_id:
            return "LEGACY_INELIGIBLE", f"run-{run_id} legacy single PASS lacks repo_identity metadata"
        if not any(rec.get("effective") for rec in role_records.values()):
            return "LEGACY_INELIGIBLE", f"run-{run_id} legacy single PASS lacks role_models metadata"
        if legacy_missing_effort_roles:
            return "LEGACY_INELIGIBLE", f"run-{run_id} legacy single PASS lacks explicit effort tier ({', '.join(legacy_missing_effort_roles)})"
        return "PASS_SINGLE", f"run-{run_id}"

    return "FAIL", f"run-{run_id} has invalid pre-mr effective_mode={eff_mode!r}"


def _read_delivery_state_locked(state_path: Path) -> tuple[dict[str, Any], bool]:
    if not state_path.is_file():
        return {
            "schema": "agy-pre-mr-delivery-state/v6",
            "scanned_runs_by_repo": {},
            "scanned_floor_by_repo": {},
            "unclosed_fails": {},
            "closed_fails": {},
        }, True
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DeliveryGateInternalError(
            f"Delivery state ledger {state_path} is corrupt ({exc}); fail-closed without silent reset."
        ) from exc
    if not isinstance(raw, dict):
        raise DeliveryGateInternalError(f"Delivery state ledger {state_path} has invalid root type.")
    schema = str(raw.get("schema") or "")
    if (
        schema == "agy-pre-mr-delivery-state/v6"
        and isinstance(raw.get("unclosed_fails"), dict)
        and isinstance(raw.get("closed_fails"), dict)
    ):
        upgraded = False
        if not isinstance(raw.get("scanned_runs_by_repo"), dict):
            raw["scanned_runs_by_repo"] = {}
            upgraded = True
        if not isinstance(raw.get("scanned_floor_by_repo"), dict):
            raw["scanned_floor_by_repo"] = {}
            upgraded = True
        if "last_scanned_by_repo" in raw:
            raw.pop("last_scanned_by_repo", None)
            upgraded = True
        return raw, upgraded
    if (
        schema in (
            "agy-pre-mr-delivery-state/v2",
            "agy-pre-mr-delivery-state/v3",
            "agy-pre-mr-delivery-state/v4",
            "agy-pre-mr-delivery-state/v5",
        )
        and isinstance(raw.get("unclosed_fails"), dict)
    ):
        existing_closed = raw.get("closed_fails") if isinstance(raw.get("closed_fails"), dict) else {}
        return {
            "schema": "agy-pre-mr-delivery-state/v6",
            "scanned_runs_by_repo": {},
            "scanned_floor_by_repo": {},
            "unclosed_fails": {},
            "closed_fails": dict(existing_closed),
        }, True
    raise DeliveryGateInternalError(f"Unsupported delivery state schema in {state_path}: {schema!r}")


def _reconcile_delivery_state_v3(
    repo_cwd: str,
    repo_identity: str,
    runs_desc: list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]],
    runtime_real: Path,
    cfg: dict[str, Any],
    home: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    app_dir = runtime_real / "approvals"
    app_dir.mkdir(parents=True, exist_ok=True)
    lock_path = app_dir / ".pre_mr_gate.lock"
    state_path = app_dir / "pre_mr_delivery_state.json"
    real_repo_id = os.path.realpath(repo_identity)

    commit_exists_cache: dict[str, bool] = {}

    def _resolve_run_repo(att_dir: Path, git_meta: dict[str, Any]) -> tuple[bool, str]:
        rec_repo = _extract_receipt_repo_identity(att_dir, git_meta)
        if rec_repo:
            return rec_repo == real_repo_id, rec_repo
        sha = str(git_meta.get("head_sha") or "").strip()
        if not sha:
            return False, ""
        if sha not in commit_exists_cache:
            rc, _ = _run_git_short(repo_cwd, ["cat-file", "-e", f"{sha}^{{commit}}"])
            commit_exists_cache[sha] = rc == 0
        return commit_exists_cache[sha], ""

    def _fail_entry_material(entry: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(entry, dict):
            return None
        return {k: v for k, v in entry.items() if k != "updated_at"}

    def _parse_attempt(receipt: dict[str, Any]) -> int:
        try:
            return max(1, int(receipt.get("attempt") or 1))
        except (TypeError, ValueError):
            return 1

    def _apply_pass_dual_closure(
        unclosed: dict[str, dict[str, Any]],
        closed: dict[str, dict[str, Any]],
        *,
        run_num: int,
        rec_attempt: int,
        rec_sha: str,
        rec_target: str,
        rec_branch: str,
    ) -> bool:
        to_close: list[str] = []
        for fkey, fentry in unclosed.items():
            if not isinstance(fentry, dict):
                continue
            if fentry.get("repo_identity") != real_repo_id:
                continue
            if _normalize_branch_ref(str(fentry.get("target_branch") or "")) != rec_target:
                continue
            f_run = int(fentry.get("run_num", -1))
            f_att = int(fentry.get("attempt", 1))
            if (f_run, f_att) >= (run_num, rec_attempt):
                continue
            fsha = str(fentry.get("head_sha") or "").strip()
            fbr = _normalize_branch_ref(str(fentry.get("source_branch") or ""))
            if not fsha:
                continue
            if rec_sha == fsha:
                to_close.append(fkey)
            elif rec_branch != "<detached>" and fbr and fbr != "<detached>" and rec_branch == fbr:
                if _git_is_ancestor_strict(repo_cwd, fsha, rec_sha, timeout=5.0):
                    to_close.append(fkey)
        for fkey in to_close:
            fentry = unclosed.pop(fkey)
            closed[fkey] = {
                "repo_identity": fentry.get("repo_identity") or real_repo_id,
                "source_branch": fentry.get("source_branch") or rec_branch,
                "target_branch": _normalize_branch_ref(str(fentry.get("target_branch") or rec_target)),
                "run_num": int(fentry.get("run_num", -1)),
                "run": str(fentry.get("run") or fentry.get("run_num", "")),
                "attempt": int(fentry.get("attempt", 1)),
                "head_sha": str(fentry.get("head_sha") or ""),
                "merge_base_sha": str(fentry.get("merge_base_sha") or ""),
                "reason": str(fentry.get("reason") or ""),
                "closed_by_run": run_num,
                "closed_by_attempt": rec_attempt,
                "closed_by_sha": rec_sha,
                "closed_by_branch": rec_branch,
                "closed_at": int(time.time()),
            }
        return bool(to_close)

    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        persisted, changed = _read_delivery_state_locked(state_path)
        unclosed: dict[str, dict[str, Any]] = persisted["unclosed_fails"]
        closed: dict[str, dict[str, Any]] = persisted["closed_fails"]
        scanned_runs_all: dict[str, dict[str, int]] = persisted.setdefault("scanned_runs_by_repo", {})
        scanned_floor_all: dict[str, int] = persisted.setdefault("scanned_floor_by_repo", {})
        repo_scanned = scanned_runs_all.get(real_repo_id)
        if not isinstance(repo_scanned, dict):
            repo_scanned = {}
            scanned_runs_all[real_repo_id] = repo_scanned
        repo_floor = int(scanned_floor_all.get(real_repo_id) or 0)
        prior_max_scanned = max((int(k) for k in repo_scanned if str(k).isdigit()), default=repo_floor)
        min_out_of_order_fail: int | None = None

        for run_num, run_dir, receipt, git_meta, att_dir in reversed(runs_desc):
            rec_attempt = _parse_attempt(receipt)
            if run_num >= 0:
                if run_num <= repo_floor:
                    continue
                if int(repo_scanned.get(str(run_num)) or 0) >= rec_attempt:
                    continue
            if not isinstance(receipt.get("pre_mr_execution"), dict):
                if run_num >= 0:
                    repo_scanned[str(run_num)] = rec_attempt
                    changed = True
                continue
            belongs, rec_repo_id = _resolve_run_repo(att_dir, git_meta)
            if not belongs:
                if run_num >= 0:
                    repo_scanned[str(run_num)] = rec_attempt
                    changed = True
                continue
            rec_sha = str(git_meta.get("head_sha") or "").strip()
            rec_target = _normalize_branch_ref(str(git_meta.get("requested_base_ref") or ""))
            rec_branch = _extract_receipt_source_branch(att_dir, git_meta) or "<detached>"
            rec_mb = str(git_meta.get("merge_base_sha") or "").strip()
            hist_status, diag = _evaluate_historical_pre_mr_run(
                run_dir,
                receipt,
                git_meta,
                att_dir,
                cfg=cfg,
                repo_identity=real_repo_id,
                known_rec_repo=rec_repo_id,
            )
            if hist_status in ("PASS_SINGLE", "LEGACY_INELIGIBLE"):
                if run_num >= 0:
                    repo_scanned[str(run_num)] = rec_attempt
                    changed = True
                continue
            if hist_status == "PASS_DUAL":
                if _apply_pass_dual_closure(
                    unclosed,
                    closed,
                    run_num=run_num,
                    rec_attempt=rec_attempt,
                    rec_sha=rec_sha,
                    rec_target=rec_target,
                    rec_branch=rec_branch,
                ):
                    changed = True
            else:
                fkey = f"{real_repo_id}::{rec_branch}::{rec_target}::{run_num}"
                if fkey in closed:
                    c_entry = closed[fkey]
                    if isinstance(c_entry, dict) and not c_entry.get("head_sha"):
                        c_entry.setdefault("repo_identity", real_repo_id)
                        c_entry.setdefault("source_branch", rec_branch)
                        c_entry.setdefault("target_branch", rec_target)
                        c_entry.setdefault("run_num", run_num)
                        c_entry.setdefault("run", str(receipt.get("run") or run_dir.name))
                        c_entry["head_sha"] = rec_sha
                        c_entry.setdefault("merge_base_sha", rec_mb)
                        c_entry.setdefault("reason", diag)
                        changed = True
                else:
                    new_entry = {
                        "repo_identity": real_repo_id,
                        "source_branch": rec_branch,
                        "target_branch": rec_target,
                        "status": "UNCLOSED_FAIL",
                        "run_num": run_num,
                        "run": str(receipt.get("run") or run_dir.name),
                        "attempt": rec_attempt,
                        "head_sha": rec_sha,
                        "merge_base_sha": rec_mb,
                        "reason": diag,
                        "updated_at": int(time.time()),
                    }
                    if _fail_entry_material(unclosed.get(fkey)) != _fail_entry_material(new_entry):
                        unclosed[fkey] = new_entry
                        changed = True
                        if run_num >= 0 and run_num < prior_max_scanned:
                            if min_out_of_order_fail is None or run_num < min_out_of_order_fail:
                                min_out_of_order_fail = run_num
            if run_num >= 0:
                repo_scanned[str(run_num)] = rec_attempt
                changed = True

        # If an out-of-order FAIL finished after a newer PASS_DUAL had already been scanned,
        # replay only newer PASS_DUAL runs for this repo to preserve exact chronological closure.
        if min_out_of_order_fail is not None and unclosed:
            for run_num, run_dir, receipt, git_meta, att_dir in reversed(runs_desc):
                if run_num < min_out_of_order_fail:
                    continue
                if not isinstance(receipt.get("pre_mr_execution"), dict):
                    continue
                belongs, rec_repo_id = _resolve_run_repo(att_dir, git_meta)
                if not belongs:
                    continue
                hist_status, _diag = _evaluate_historical_pre_mr_run(
                    run_dir,
                    receipt,
                    git_meta,
                    att_dir,
                    cfg=cfg,
                    repo_identity=real_repo_id,
                    known_rec_repo=rec_repo_id,
                )
                if hist_status != "PASS_DUAL":
                    continue
                if _apply_pass_dual_closure(
                    unclosed,
                    closed,
                    run_num=run_num,
                    rec_attempt=_parse_attempt(receipt),
                    rec_sha=str(git_meta.get("head_sha") or "").strip(),
                    rec_target=_normalize_branch_ref(str(git_meta.get("requested_base_ref") or "")),
                    rec_branch=_extract_receipt_source_branch(att_dir, git_meta) or "<detached>",
                ):
                    changed = True

        # Bound per-repo scanned_runs map to the newest 512 individual runs so abandoned/in-flight dirs
        # never stall scanning while ledger size remains O(1).
        if len(repo_scanned) > 512:
            parsed_keys = sorted(int(k) for k in repo_scanned if str(k).isdigit())
            if len(parsed_keys) > 512:
                cutoff = parsed_keys[-512]
                for old_k in parsed_keys:
                    if old_k < cutoff:
                        repo_scanned.pop(str(old_k), None)
                        if old_k > repo_floor:
                            repo_floor = old_k
                scanned_floor_all[real_repo_id] = repo_floor
                changed = True

        if changed or not state_path.is_file():
            persisted["scanned_runs_by_repo"] = scanned_runs_all
            persisted["scanned_floor_by_repo"] = scanned_floor_all
            persisted["unclosed_fails"] = unclosed
            persisted["closed_fails"] = closed
            _atomic_write_json_0600(state_path, persisted)
        return dict(unclosed), dict(closed)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _close_unclosed_fail_entry(
    runtime_real: Path,
    fail_entry: dict[str, Any],
    *,
    closed_by_run: int,
    closed_by_attempt: int = 1,
    closed_by_sha: str,
    closed_by_branch: str,
) -> None:
    app_dir = runtime_real / "approvals"
    lock_path = app_dir / ".pre_mr_gate.lock"
    state_path = app_dir / "pre_mr_delivery_state.json"
    if not state_path.is_file():
        return
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        persisted, _ = _read_delivery_state_locked(state_path)
        unclosed: dict[str, dict[str, Any]] = persisted["unclosed_fails"]
        closed: dict[str, dict[str, Any]] = persisted["closed_fails"]
        target_key = (
            f"{fail_entry.get('repo_identity')}::{fail_entry.get('source_branch')}::"
            f"{_normalize_branch_ref(str(fail_entry.get('target_branch') or ''))}::{int(fail_entry.get('run_num', -1))}"
        )
        unclosed.pop(target_key, None)
        closed[target_key] = {
            "repo_identity": str(fail_entry.get("repo_identity") or ""),
            "source_branch": str(fail_entry.get("source_branch") or "<detached>"),
            "target_branch": _normalize_branch_ref(str(fail_entry.get("target_branch") or "")),
            "run_num": int(fail_entry.get("run_num", -1)),
            "run": str(fail_entry.get("run") or fail_entry.get("run_num", "")),
            "attempt": int(fail_entry.get("attempt", 1)),
            "head_sha": str(fail_entry.get("head_sha") or ""),
            "merge_base_sha": str(fail_entry.get("merge_base_sha") or ""),
            "reason": str(fail_entry.get("reason") or ""),
            "closed_by_run": int(closed_by_run),
            "closed_by_attempt": int(closed_by_attempt),
            "closed_by_sha": closed_by_sha,
            "closed_by_branch": closed_by_branch or "<detached>",
            "closed_at": int(time.time()),
        }
        persisted["unclosed_fails"] = unclosed
        persisted["closed_fails"] = closed
        _atomic_write_json_0600(state_path, persisted)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _find_pre_mr_receipt_verdict_with_attempt(
    *,
    source_sha: str,
    target_branch: str,
    expected_merge_base: str,
    has_high_risk: bool,
    cfg: dict[str, Any],
    home: Path | None = None,
    repo_identity: str = "",
    source_branch: str = "",
    runs_desc: list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]] | None = None,
) -> tuple[bool, str, int, int]:
    _, runtime_real, _ = _autoloop_protected_roots()
    ev_root = runtime_real / "evidence"
    if not ev_root.is_dir():
        return False, "no autoloop evidence directory found (official pre-mr has not been executed)", -1, 0

    loaded = runs_desc if runs_desc is not None else _load_recent_evidence_runs(ev_root)
    first_head_issue = ""
    norm_tgt = _normalize_branch_ref(target_branch)
    for run_num, run_dir, receipt, git_meta, _att_dir in loaded:
        try:
            rec_attempt = max(1, int(receipt.get("attempt") or 1))
        except (TypeError, ValueError):
            rec_attempt = 1
        ok, diag = _validate_pre_mr_receipt_candidate(
            run_dir,
            receipt,
            git_meta,
            source_sha=source_sha,
            target_branch=norm_tgt,
            expected_merge_base=expected_merge_base,
            has_high_risk=has_high_risk,
            cfg=cfg,
            home=home,
            repo_identity=repo_identity,
            source_branch=source_branch,
        )
        if ok:
            return True, diag, run_num, rec_attempt
        if diag:
            if not first_head_issue:
                first_head_issue = diag
            if isinstance(receipt.get("pre_mr_execution"), dict) and (
                not norm_tgt or _normalize_branch_ref(str(git_meta.get("requested_base_ref") or "")) == norm_tgt
            ):
                return False, first_head_issue, run_num, rec_attempt

    if first_head_issue:
        return False, first_head_issue, -1, 0
    return False, f"no verified official pre-mr PASS receipt matches HEAD ({source_sha[:9]})", -1, 0


def _find_pre_mr_receipt_verdict(
    *,
    source_sha: str,
    target_branch: str,
    expected_merge_base: str,
    has_high_risk: bool,
    cfg: dict[str, Any],
    home: Path | None = None,
    repo_identity: str = "",
    source_branch: str = "",
    runs_desc: list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]] | None = None,
) -> tuple[bool, str, int]:
    ok, diag, run_num, _attempt = _find_pre_mr_receipt_verdict_with_attempt(
        source_sha=source_sha,
        target_branch=target_branch,
        expected_merge_base=expected_merge_base,
        has_high_risk=has_high_risk,
        cfg=cfg,
        home=home,
        repo_identity=repo_identity,
        source_branch=source_branch,
        runs_desc=runs_desc,
    )
    return ok, diag, run_num


def _is_commit_merged_into_target(
    repo_cwd: str,
    commit_sha: str,
    target_branch: str,
    remote_sha_cache: dict[str, str] | None = None,
) -> bool:
    """Return True if `commit_sha` is already an ancestor of `refs/remotes/origin/<target_branch>`."""
    norm_tgt = _normalize_branch_ref(target_branch)
    if not commit_sha or not norm_tgt:
        return False
    remote_ref = f"refs/remotes/origin/{norm_tgt}"
    if remote_sha_cache is not None and remote_ref in remote_sha_cache:
        remote_sha = remote_sha_cache[remote_ref]
    else:
        rc_ref, resolved = _run_git_short(repo_cwd, ["rev-parse", "--verify", f"{remote_ref}^{{commit}}"])
        remote_sha = resolved if (rc_ref == 0 and resolved) else ""
        if remote_sha_cache is not None:
            remote_sha_cache[remote_ref] = remote_sha
    if not remote_sha:
        return False
    return _git_is_ancestor_strict(repo_cwd, commit_sha, remote_sha, timeout=5.0)


def _find_unclosed_fail_entries(
    *,
    repo_cwd: str,
    repo_identity: str,
    source_branch: str,
    source_sha: str,
    target_branch: str,
    delivery_entries: dict[str, dict[str, Any]],
    closed_entries: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    norm_tgt = _normalize_branch_ref(target_branch)
    norm_src_br = _normalize_branch_ref(source_branch)
    remote_sha_cache: dict[str, str] = {}
    matches: list[dict[str, Any]] = []
    for entry in delivery_entries.values():
        if not isinstance(entry, dict):
            continue
        if entry.get("repo_identity") != repo_identity or entry.get("status") != "UNCLOSED_FAIL":
            continue
        e_tgt = _normalize_branch_ref(str(entry.get("target_branch") or ""))
        if norm_tgt and e_tgt and e_tgt != norm_tgt:
            continue
        e_br = _normalize_branch_ref(str(entry.get("source_branch") or ""))
        e_sha = str(entry.get("head_sha") or "").strip()
        matched = False
        if norm_src_br and e_br and e_br != "<detached>" and e_br == norm_src_br:
            matched = True
        elif e_sha and e_sha == source_sha:
            matched = True
        elif e_sha and _git_is_ancestor_strict(repo_cwd, e_sha, source_sha, timeout=5.0):
            matched = True
        if matched:
            if e_sha and e_tgt and _is_commit_merged_into_target(repo_cwd, e_sha, e_tgt, remote_sha_cache):
                continue
            matches.append(entry)

    for c_entry in (closed_entries or {}).values():
        if not isinstance(c_entry, dict):
            continue
        if c_entry.get("repo_identity") != repo_identity:
            continue
        c_tgt = _normalize_branch_ref(str(c_entry.get("target_branch") or ""))
        if norm_tgt and c_tgt and c_tgt != norm_tgt:
            continue
        fail_sha = str(c_entry.get("head_sha") or "").strip()
        if not fail_sha:
            continue
        if not _git_is_ancestor_strict(repo_cwd, fail_sha, source_sha, timeout=5.0):
            continue
        fix_sha = str(c_entry.get("closed_by_sha") or "").strip()
        contains_fix = _git_is_ancestor_strict(repo_cwd, fix_sha, source_sha, timeout=5.0) if fix_sha else False
        if not contains_fix:
            if c_tgt and _is_commit_merged_into_target(repo_cwd, fail_sha, c_tgt, remote_sha_cache):
                continue
            fix_hint = fix_sha[:9] if fix_sha else "unknown"
            base_reason = str(c_entry.get("reason") or "").strip()
            detail = f"historical FAIL (closed by {fix_hint}) re-exposed without fix commit {fix_hint}"
            if base_reason:
                detail = f"{detail}; original: {base_reason}"
            matches.append({
                "repo_identity": repo_identity,
                "source_branch": str(c_entry.get("source_branch") or "<detached>"),
                "target_branch": c_tgt,
                "status": "UNCLOSED_FAIL",
                "run_num": int(c_entry.get("run_num", -1)),
                "run": str(c_entry.get("run") or c_entry.get("run_num", "")),
                "head_sha": fail_sha,
                "merge_base_sha": str(c_entry.get("merge_base_sha") or ""),
                "reason": detail,
                "reexposed_from_closed": True,
            })

    matches.sort(key=lambda e: int(e.get("run_num", -1)), reverse=True)
    return matches


def _try_consume_pre_mr_overrides_atomic(
    *,
    runtime_real: Path,
    repo_identity: str,
    source_sha: str,
    target_branches: list[str],
    accepted_actions: tuple[str, ...] | frozenset[str],
    home: Path,
    consume: bool = True,
    allowed_signers: Path | None = None,
    delivery_action: str = "",
) -> tuple[bool, list[str]]:
    """Atomically verify (and when consume=True, record usage for) Ed25519 receipts across ALL required targets under one lock.

    Returns `(True, matched_receipt_ids)` if every required target matched a valid unexpired signed receipt,
    or `(False, missing_targets)` with ZERO writes and ZERO audit lines if any target failed.
    """
    dedup_targets = list(dict.fromkeys(_normalize_branch_ref(t) for t in target_branches if _normalize_branch_ref(t)))
    if not dedup_targets:
        return True, []
    app_dir = runtime_real / "approvals"
    store_path = app_dir / "pre_mr_overrides.json"
    if not store_path.is_file():
        return False, dedup_targets
    lock_path = app_dir / ".pre_mr_gate.lock"
    audit_path = app_dir / "pre_mr_override_audit.jsonl"
    signers_path = (
        allowed_signers
        if allowed_signers is not None
        else (
            PRE_MR_OVERRIDE_ALLOWED_SIGNERS
            if PRE_MR_OVERRIDE_ALLOWED_SIGNERS is not None
            else (home / ".gemini" / "harness" / "keys" / "pre_mr_override_allowed_signers")
        )
    )
    ovr_mod = _load_override_module(home)

    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        now = int(time.time())
        try:
            data = json.loads(store_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeliveryGateInternalError(f"Override receipt store {store_path} is corrupt: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("receipts"), list):
            raise DeliveryGateInternalError(f"Override receipt store {store_path} has invalid schema.")

        matched_by_tgt: dict[str, dict[str, Any]] = {}
        missing_tgts: list[str] = []
        for norm_tgt in dedup_targets:
            matched_rec: dict[str, Any] | None = None
            for rec in data["receipts"]:
                if not isinstance(rec, dict):
                    continue
                if rec.get("consumed_at") is not None:
                    continue
                issued_at = rec.get("issued_at")
                expires_at = rec.get("expires_at")
                if (
                    not isinstance(issued_at, int)
                    or isinstance(issued_at, bool)
                    or not isinstance(expires_at, int)
                    or isinstance(expires_at, bool)
                ):
                    continue
                if not (1 <= (expires_at - issued_at) <= 900):
                    continue
                if issued_at > now + 5 or expires_at < now:
                    continue
                if str(rec.get("repo_identity") or "") != repo_identity:
                    continue
                if str(rec.get("source_commit_sha") or "") != source_sha:
                    continue
                if _normalize_branch_ref(str(rec.get("target_branch") or "")) != norm_tgt:
                    continue
                if str(rec.get("action") or "") not in accepted_actions:
                    continue
                sig_ok, _sig_detail = ovr_mod.verify_receipt_signature(rec, allowed_signers=signers_path)
                if not sig_ok:
                    continue
                matched_rec = rec
                break
            if matched_rec is None:
                missing_tgts.append(norm_tgt)
            else:
                matched_by_tgt[norm_tgt] = matched_rec

        if missing_tgts:
            return False, missing_tgts

        if consume:
            audit_rows: list[dict[str, Any]] = []
            for norm_tgt in dedup_targets:
                rec = matched_by_tgt[norm_tgt]
                stage = delivery_action or str(rec.get("action") or "delivery")
                used_actions = rec.get("used_actions")
                if not isinstance(used_actions, list):
                    used_actions = []
                if stage not in used_actions:
                    used_actions.append(stage)
                rec["used_actions"] = used_actions
                rec["use_count"] = int(rec.get("use_count") or 0) + 1
                rec["last_used_at"] = now
                audit_rows.append(
                    {
                        "event": "used",
                        "ts": now,
                        "id": rec.get("id"),
                        "repo_identity": repo_identity,
                        "source_commit_sha": source_sha,
                        "target_branch": norm_tgt,
                        "action": rec.get("action"),
                        "delivery_action": stage,
                        "use_count": rec["use_count"],
                        "reason": rec.get("reason"),
                        "sig_verified": True,
                    }
                )
            _atomic_write_json_0600(store_path, data)
            for row in audit_rows:
                _append_audit_0600(audit_path, row)

        return True, [str(matched_by_tgt[t].get("id") or "override") for t in dedup_targets]
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _try_consume_pre_mr_override(
    *,
    runtime_real: Path,
    repo_identity: str,
    source_sha: str,
    target_branch: str,
    accepted_actions: tuple[str, ...] | frozenset[str],
    home: Path,
    consume: bool = True,
    allowed_signers: Path | None = None,
    delivery_action: str = "",
) -> tuple[bool, str]:
    """Verify and (when consume=True) log usage of a single-target Ed25519 delivery-chain receipt."""
    norm_tgt = _normalize_branch_ref(target_branch)
    if not norm_tgt:
        return False, ""
    ok, ids = _try_consume_pre_mr_overrides_atomic(
        runtime_real=runtime_real,
        repo_identity=repo_identity,
        source_sha=source_sha,
        target_branches=[norm_tgt],
        accepted_actions=accepted_actions,
        home=home,
        consume=consume,
        allowed_signers=allowed_signers,
        delivery_action=delivery_action,
    )
    return (True, ids[0]) if (ok and ids) else (False, "")


def _list_repo_integration_refs(repo_cwd: str, cfg: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for cand in cfg.get("integration_refs") or DEFAULT_PRE_MR_INTEGRATION_REFS:
        rc, _ = _run_git_short(repo_cwd, ["rev-parse", "--verify", cand])
        if rc == 0 and cand not in found:
            found.append(cand)
    return found


def _collect_diff_stats(
    repo_cwd: str,
    base_ref: str,
    source_sha: str,
    cfg: dict[str, Any],
) -> tuple[bool, list[str], int, int, str]:
    """Return (ok, changed_files, net_churn, business_files_count, err) using rename-aware `git diff -M`."""
    changed_files: list[str] = []
    total_churn = 0
    if not base_ref:
        return True, changed_files, total_churn, 0, ""
    rc_ns, numstat = _run_git_short(
        repo_cwd,
        ["-c", "core.quotepath=false", "diff", "-M", "--numstat", f"{base_ref}...{source_sha}"],
        timeout=10.0,
    )
    if rc_ns != 0:
        return False, [], 0, 0, f"git diff -M --numstat {base_ref}...{source_sha[:9]} failed (rc={rc_ns})"
    seen_files: set[str] = set()
    if numstat:
        for ln in numstat.splitlines():
            parts = ln.split("\t")
            if len(parts) >= 3:
                a_s, d_s, fpath = parts[0], parts[1], parts[-1].strip()
                paths_to_add: list[str] = []
                if " => " in fpath:
                    unpacked_new = re.sub(r"\{[^{}]*? => ([^{}]*?)\}", r"\1", fpath)
                    unpacked_old = re.sub(r"\{([^{}]*?) => [^{}]*?\}", r"\1", fpath)
                    if " => " in unpacked_new:
                        old_p, new_p = unpacked_new.split(" => ", 1)
                        paths_to_add.extend([old_p.strip(), new_p.strip()])
                    else:
                        paths_to_add.extend([unpacked_old.strip(), unpacked_new.strip()])
                elif fpath:
                    paths_to_add.append(fpath)
                for cand_p in paths_to_add:
                    norm_p = cand_p.replace("//", "/").strip("/")
                    if norm_p and norm_p not in seen_files:
                        seen_files.add(norm_p)
                        changed_files.append(norm_p)
                if a_s.isdigit():
                    total_churn += int(a_s)
                if d_s.isdigit():
                    total_churn += int(d_s)
    biz_count = sum(1 for p in changed_files if _is_business_file(p, cfg))
    return True, changed_files, total_churn, biz_count, ""


def _repo_has_native_pre_push_guard(repo_cwd: str) -> bool:
    rc_hp, custom_hp = _run_git_short(repo_cwd, ["config", "--get", "core.hooksPath"])
    if rc_hp == 0 and custom_hp.strip():
        hp = Path(os.path.expanduser(custom_hp.strip()))
        if not hp.is_absolute():
            rc_top, repo_top = _run_git_short(repo_cwd, ["rev-parse", "--show-toplevel"])
            if rc_top != 0 or not repo_top:
                return False
            hp = Path(repo_top) / hp
        hook = Path(os.path.realpath(str(hp))) / "pre-push"
    else:
        repo_id = _resolve_repo_identity(repo_cwd)
        if not repo_id:
            return False
        hook = Path(repo_id) / "hooks" / "pre-push"
    if not hook.is_file() or not os.access(str(hook), os.X_OK):
        return False
    try:
        return PRE_MR_PRE_PUSH_GUARD_MARKER in hook.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def _format_override_hint(repo_top: str, source_sha: str, target_branch: str, home: Path, action: str = "delivery") -> str:
    tgt = _normalize_branch_ref(target_branch) or "<target_branch>"
    script_ref = _override_script_path(home)
    return (
        "(Env bypass disabled by default; for emergency human approval, mint a 15-min Ed25519 delivery-chain receipt "
        "in your human terminal — covers git push + glab mr create/ready for this exact commit SHA and invalidates on any new commit:\n"
        f"  python3 {script_ref} issue --repo {repo_top} --commit {source_sha[:12]} "
        f"--target {tgt} --action {action} --reason \"<approval reason>\" )"
    )


def _evaluate_delivery_gate(
    *,
    repo_cwd: str,
    repo_top: str,
    source_branch: str,
    source_sha: str,
    target_branch: str,
    resolved_base_ref: str,
    expected_merge_base: str,
    delivery_kind: str,
    override_action: str,
    cfg: dict[str, Any],
    home: Path,
    pushing_integration_branch: bool = False,
    consume_override: bool = True,
    preloaded_runs: list[tuple[int, Path, dict[str, Any], dict[str, Any], Path]] | None = None,
    preloaded_state: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
) -> dict[str, str] | None:
    """Unified L0 delivery gate for git push, native pre-push, and formal glab MR create/ready."""
    repo_identity = _resolve_repo_identity(repo_cwd)
    if not repo_identity:
        raise DeliveryGateInternalError(f"Cannot resolve repository identity (git-common-dir): {repo_cwd}")
    _, runtime_real, _ = _autoloop_protected_roots()
    ev_root = runtime_real / "evidence"
    runs_desc = (
        preloaded_runs
        if preloaded_runs is not None
        else (_load_recent_evidence_runs(ev_root) if ev_root.is_dir() else [])
    )
    if preloaded_state is not None:
        delivery_entries, closed_entries = preloaded_state
    else:
        delivery_entries, closed_entries = _reconcile_delivery_state_v3(
            repo_cwd, repo_identity, runs_desc, runtime_real, cfg, home
        )

    norm_tgt = _normalize_branch_ref(target_branch)
    base_hint = f"origin/{norm_tgt}" if norm_tgt else (resolved_base_ref or cfg["default_base_ref"])
    accepted_ovr_actions = frozenset({"delivery", override_action})

    def _commit_pending_overrides(targets_to_consume: list[str]) -> dict[str, str] | None:
        if not consume_override:
            return None
        dedup = list(dict.fromkeys(_normalize_branch_ref(t) for t in targets_to_consume if _normalize_branch_ref(t)))
        if not dedup:
            return None
        ok_commit, detail_list = _try_consume_pre_mr_overrides_atomic(
            runtime_real=runtime_real,
            repo_identity=repo_identity,
            source_sha=source_sha,
            target_branches=dedup,
            accepted_actions=accepted_ovr_actions,
            home=home,
            consume=True,
            delivery_action=override_action,
        )
        if not ok_commit:
            missing_tgts = detail_list or dedup
            hints = "\n".join(
                _format_override_hint(repo_top, source_sha, mt, home, "delivery")
                for mt in missing_tgts
            )
            return _deny(
                f"Blocked by harness-guard: Ed25519 override receipt expired or became invalid during atomic commit "
                f"for target(s) [{', '.join(missing_tgts)}] before {delivery_kind} (fail-closed).\n"
                + hints
            )
        return None

    # 1. Unconditional unclosed official FAIL check across ALL matching unclosed & re-exposed closed FAILs
    fail_target_filter = norm_tgt if (override_action != "git_push" or pushing_integration_branch) else ""
    matching_fails = _find_unclosed_fail_entries(
        repo_cwd=repo_cwd,
        repo_identity=repo_identity,
        source_branch=source_branch,
        source_sha=source_sha,
        target_branch=fail_target_filter,
        delivery_entries=delivery_entries,
        closed_entries=closed_entries,
    )
    unresolved_fails: list[tuple[dict[str, Any], str]] = []
    norm_src_br = _normalize_branch_ref(source_branch)
    for unclosed in matching_fails:
        fail_run_num = int(unclosed.get("run_num", -1))
        fail_attempt = int(unclosed.get("attempt", 1))
        eff_tgt = _normalize_branch_ref(str(unclosed.get("target_branch") or "")) or norm_tgt
        eff_mb = _resolve_target_merge_base(repo_cwd, eff_tgt, source_sha) if eff_tgt else expected_merge_base
        ok_newer, _diag_newer, pass_run_num, pass_attempt = _find_pre_mr_receipt_verdict_with_attempt(
            source_sha=source_sha,
            target_branch=eff_tgt,
            expected_merge_base=eff_mb,
            has_high_risk=True,
            cfg=cfg,
            home=home,
            repo_identity=repo_identity,
            source_branch=norm_src_br,
            runs_desc=runs_desc,
        )
        if ok_newer and (pass_run_num, pass_attempt) > (fail_run_num, fail_attempt):
            fail_br = _normalize_branch_ref(str(unclosed.get("source_branch") or ""))
            fail_sha = str(unclosed.get("head_sha") or "").strip()
            if source_sha == fail_sha or (norm_src_br and fail_br and fail_br != "<detached>" and norm_src_br == fail_br):
                _close_unclosed_fail_entry(
                    runtime_real,
                    unclosed,
                    closed_by_run=pass_run_num,
                    closed_by_attempt=pass_attempt,
                    closed_by_sha=source_sha,
                    closed_by_branch=norm_src_br,
                )
        else:
            unresolved_fails.append((unclosed, eff_tgt))

    # Two-phase atomic override verification for Step 1 (multi-target & cross-target safe):
    # Pre-check ALL unresolved FAIL targets with consume=False first. Only consume once the entire
    # delivery decision (including Step 2-4 for `norm_tgt` when different from FAIL targets) succeeds.
    pending_override_tgts: list[str] = []
    if unresolved_fails:
        distinct_tgts = list(dict.fromkeys(t for _, t in unresolved_fails))
        approved_fail_tgts: list[str] = []
        missing_fail_tgts: list[str] = []
        for fail_tgt in distinct_tgts:
            if not fail_tgt:
                missing_fail_tgts.append("<target_branch>")
                continue
            has_ovr, _ = _try_consume_pre_mr_override(
                runtime_real=runtime_real,
                repo_identity=repo_identity,
                source_sha=source_sha,
                target_branch=fail_tgt,
                accepted_actions=accepted_ovr_actions,
                home=home,
                consume=False,
                delivery_action=override_action,
            )
            if has_ovr:
                approved_fail_tgts.append(fail_tgt)
            else:
                missing_fail_tgts.append(fail_tgt)

        if missing_fail_tgts:
            first_fail, first_tgt = unresolved_fails[0]
            fail_sha = str(first_fail.get("head_sha") or "")[:9]
            fail_run = first_fail.get("run") or str(first_fail.get("run_num", -1))
            fail_br = first_fail.get("source_branch") or source_branch or "<unknown>"
            fail_reason = str(first_fail.get("reason") or "").strip()
            reason_suffix = f"; reason: {fail_reason}" if fail_reason else ""
            multi_note = f" ({len(unresolved_fails)} open FAILs across {', '.join(distinct_tgts)})" if len(unresolved_fails) > 1 else ""
            hints = "\n".join(
                _format_override_hint(repo_top, source_sha, mt, home, "delivery")
                for mt in missing_fail_tgts
            )
            return _deny(
                f"Blocked by harness-guard: unclosed official pre-mr FAIL{multi_note} "
                f"(run-{fail_run} @ {fail_sha}, branch {fail_br} -> {first_tgt or '?'}{reason_suffix}); "
                f"commit {source_sha[:9]} has not re-passed official dual pre-mr for the same target before {delivery_kind}.\n"
                f"Re-run official dual pre-mr to PASS:\n"
                f"  python3 ~/.gemini/harness/autoloop/autoloop_ctl.py run --cwd {repo_top} --review-profile pre-mr --base-ref origin/{first_tgt or 'main'}\n"
                + hints
            )

        if not norm_tgt or norm_tgt in approved_fail_tgts:
            return _commit_pending_overrides(approved_fail_tgts)
        pending_override_tgts.extend(approved_fail_tgts)

    # 1.5 Non-integration feature/orphan branch push with no resolved baseline ref:
    # unified here so PreToolUse and native git-pre-push-guard.py stay 100% symmetric.
    if not resolved_base_ref and not pushing_integration_branch and override_action == "git_push":
        return _commit_pending_overrides(pending_override_tgts)

    diff_ok, changed_files, total_churn, biz_count, diff_err = _collect_diff_stats(repo_cwd, resolved_base_ref, source_sha, cfg)
    if resolved_base_ref and not diff_ok:
        return _deny(
            f"Blocked by harness-guard: diff calculation failed before {delivery_kind} (fail-closed): {diff_err}."
        )

    # 2. Pure non-exec doc / non-high-risk tiny churn (<business_file_limit) / empty push exemption
    if not pushing_integration_branch and override_action == "git_push" and resolved_base_ref and diff_ok and not changed_files and total_churn == 0:
        return _commit_pending_overrides(pending_override_tgts)
    if not pushing_integration_branch and _is_pre_mr_exempt_diff(changed_files, total_churn, cfg, biz_count):
        return _commit_pending_overrides(pending_override_tgts)

    has_high_risk = (not changed_files) or any(_is_pre_mr_high_risk_path(p, cfg) for p in changed_files)
    over_churn = total_churn > cfg["churn_review_limit"]
    over_biz = biz_count >= cfg["business_file_limit"]

    # 3. Ordinary non-high-risk feature branch backup push (<=churn_review_limit, <business_file_limit)
    if (
        override_action == "git_push"
        and not pushing_integration_branch
        and not has_high_risk
        and not over_churn
        and not over_biz
    ):
        return _commit_pending_overrides(pending_override_tgts)

    # 4. Verify formal 6-tuple official pre-mr PASS receipt
    ok, diag, _ = _find_pre_mr_receipt_verdict(
        source_sha=source_sha,
        target_branch=norm_tgt,
        expected_merge_base=expected_merge_base,
        has_high_risk=(has_high_risk or over_biz or over_churn or pushing_integration_branch),
        cfg=cfg,
        home=home,
        repo_identity=repo_identity,
        source_branch=norm_src_br,
        runs_desc=runs_desc,
    )
    if not ok:
        has_tgt_ovr, _ = _try_consume_pre_mr_override(
            runtime_real=runtime_real,
            repo_identity=repo_identity,
            source_sha=source_sha,
            target_branch=norm_tgt,
            accepted_actions=accepted_ovr_actions,
            home=home,
            consume=False,
            delivery_action=override_action,
        )
        if has_tgt_ovr:
            return _commit_pending_overrides([*pending_override_tgts, norm_tgt])
        scale_notes: list[str] = []
        if over_churn:
            scale_notes.append(
                f"net churn={total_churn} > {cfg['churn_review_limit']} (requires official dual pre-mr PASS; consider vertical split)"
            )
        if over_biz:
            scale_notes.append(
                f"business files {biz_count} >= {cfg['business_file_limit']} (requires official dual pre-mr PASS)"
            )
        scale_prefix = ("; ".join(scale_notes) + "; ") if scale_notes else ""
        return _deny(
            f"Blocked by harness-guard: pre-mr receipt check failed before {delivery_kind} ({scale_prefix}{diag}).\n"
            f"Run official dual pre-mr to PASS for current HEAD:\n"
            f"  python3 ~/.gemini/harness/autoloop/autoloop_ctl.py run --cwd {repo_top} --review-profile pre-mr --base-ref {base_hint}\n"
            + _format_override_hint(repo_top, source_sha, norm_tgt, home, "delivery")
        )

    # 5. Formal 6-tuple heterogeneous pre-mr PASS reached: allow delivery directly without post-PASS churn block
    return _commit_pending_overrides(pending_override_tgts)


def _parse_glab_mr_submission(rest: list[str]) -> tuple[bool, str, str, str, str, str]:
    """Return (requires_gate, action_kind, source_branch, target_branch, mr_iid, repo_arg)."""
    if not rest:
        return False, "", "", "", "", ""
    pos: list[str] = []
    repo_arg = ""
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("-R", "--repo"):
            if i + 1 < len(rest):
                repo_arg = rest[i + 1].strip("\"'")
            i += 2
            continue
        if tok.startswith("--repo="):
            repo_arg = tok.split("=", 1)[1].strip("\"'")
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
        if len(pos) >= 4:
            break
    if not pos:
        return False, "", "", "", "", ""
    sub1 = pos[0].lower()
    sub2 = pos[1].lower() if len(pos) >= 2 else ""

    if sub1 == "mr" and sub2 == "create":
        is_draft = False
        title = ""
        source_branch = ""
        target_branch = ""
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok == "--draft":
                is_draft = True
            elif tok in ("-t", "--title") and j + 1 < len(rest):
                title = rest[j + 1]
                j += 2
                continue
            elif tok.startswith(("--title=", "-t=")):
                title = tok.split("=", 1)[1]
            elif tok in ("-b", "--target-branch") and j + 1 < len(rest):
                target_branch = rest[j + 1]
                j += 2
                continue
            elif tok.startswith(("--target-branch=", "-b=")):
                target_branch = tok.split("=", 1)[1]
            elif tok in ("-s", "--source-branch") and j + 1 < len(rest):
                source_branch = rest[j + 1]
                j += 2
                continue
            elif tok.startswith(("--source-branch=", "-s=")):
                source_branch = tok.split("=", 1)[1]
            j += 1
        if is_draft or re.match(r"^\s*(?:draft|wip)\s*:", title.strip("\"'"), re.IGNORECASE):
            return False, "", "", "", "", ""
        return True, "mr_create", source_branch.strip("\"'"), target_branch.strip("\"'"), "", repo_arg

    if sub1 == "mr" and sub2 == "update":
        marks_ready = False
        adds_agent_reviewer = False
        source_branch = ""
        target_branch = ""
        mr_iid = pos[2].lstrip("!") if len(pos) >= 3 and pos[2].lstrip("!").isdigit() else ""
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok == "--ready":
                marks_ready = True
            elif tok == "--reviewer" and j + 1 < len(rest):
                vals = [v.strip().lower() for v in rest[j + 1].split(",")]
                if any(v in ("reviewer", "+reviewer") for v in vals):
                    adds_agent_reviewer = True
                j += 2
                continue
            elif tok.startswith("--reviewer="):
                vals = [v.strip().lower() for v in tok.split("=", 1)[1].split(",")]
                if any(v in ("reviewer", "+reviewer") for v in vals):
                    adds_agent_reviewer = True
            elif tok in ("-b", "--target-branch") and j + 1 < len(rest):
                target_branch = rest[j + 1]
                j += 2
                continue
            elif tok.startswith(("--target-branch=", "-b=")):
                target_branch = tok.split("=", 1)[1]
            elif tok in ("-s", "--source-branch") and j + 1 < len(rest):
                source_branch = rest[j + 1]
                j += 2
                continue
            elif tok.startswith(("--source-branch=", "-s=")):
                source_branch = tok.split("=", 1)[1]
            j += 1
        if marks_ready or adds_agent_reviewer:
            return True, "mr_update_review", source_branch.strip("\"'"), target_branch.strip("\"'"), mr_iid, repo_arg
        return False, "", "", "", "", ""

    if sub1 == "api":
        api_idx = next((idx for idx, t in enumerate(rest) if t.lower() == "api"), 0)
        api_args = rest[api_idx + 1 :]
        method = ""
        endpoint = ""
        has_write_body = False
        is_draft = False
        title = ""
        source_branch = ""
        target_branch = ""
        j = 0
        flags_with_arg = {"-H", "--header", "-R", "--repo", "--hostname", "--paginate-field"}
        while j < len(api_args):
            tok = api_args[j]
            if tok in ("-X", "--method") and j + 1 < len(api_args):
                method = api_args[j + 1].strip().upper()
                j += 2
                continue
            elif tok.startswith("--method="):
                method = tok.split("=", 1)[1].strip().upper()
            elif tok in ("-f", "-F", "--field", "--raw-field") and j + 1 < len(api_args):
                has_write_body = True
                kv = api_args[j + 1]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    kl = k.strip().lower()
                    vs = v.strip().strip("\"'")
                    if kl == "draft" and vs.lower() == "true":
                        is_draft = True
                    elif kl == "title":
                        title = vs
                    elif kl == "source_branch":
                        source_branch = vs
                    elif kl == "target_branch":
                        target_branch = vs
                j += 2
                continue
            elif tok.startswith(("--field=", "--raw-field=")):
                has_write_body = True
                kv = tok.split("=", 1)[1]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    kl = k.strip().lower()
                    vs = v.strip().strip("\"'")
                    if kl == "draft" and vs.lower() == "true":
                        is_draft = True
                    elif kl == "title":
                        title = vs
                    elif kl == "source_branch":
                        source_branch = vs
                    elif kl == "target_branch":
                        target_branch = vs
            elif tok == "--input" and j + 1 < len(api_args):
                has_write_body = True
                j += 2
                continue
            elif tok.startswith("--input="):
                has_write_body = True
            elif tok in flags_with_arg:
                j += 2
                continue
            elif not tok.startswith("-") and not endpoint:
                endpoint = tok
            j += 1
        effective_method = method or ("POST" if has_write_body else "GET")
        if (
            effective_method == "POST"
            and endpoint
            and GLAB_API_MR_CREATE_PATH_RE.search(endpoint)
            and not is_draft
            and not re.match(r"^\s*(?:draft|wip)\s*:", title, re.IGNORECASE)
        ):
            return True, "api_mr_create", source_branch, target_branch, "", repo_arg

    return False, "", "", "", "", ""


def _resolve_glab_mr_metadata_ro(mr_iid: str, repo_arg: str, repo_cwd: str) -> tuple[str, str, str]:
    if not mr_iid:
        return "", "", ""
    cmd = ["glab", "mr", "view", mr_iid, "--output", "json"]
    if repo_arg:
        cmd.extend(["--repo", repo_arg])
    try:
        proc = subprocess.run(cmd, cwd=repo_cwd or None, capture_output=True, text=True, timeout=5)
        if proc.returncode != 0 or not proc.stdout:
            return "", "", ""
        obj = json.loads(proc.stdout)
        if not isinstance(obj, dict):
            return "", "", ""
        sb = _normalize_branch_ref(str(obj.get("source_branch") or ""))
        tb = _normalize_branch_ref(str(obj.get("target_branch") or ""))
        diff_refs = obj.get("diff_refs") if isinstance(obj.get("diff_refs"), dict) else {}
        sha = str(diff_refs.get("head_sha") or obj.get("sha") or "").strip()
        return sb, tb, sha
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return "", "", ""


def _update_tracked_shell_env(exe_low: str | None, rest: list[str], env_vars: dict[str, str], shell_env: dict[str, str]) -> bool:
    """Update cross-segment shell_env for bare assignments, `export`/`declare -x`/`typeset -x`, and `unset`.
    Returns True if the segment was purely an env-mutation command (caller may `continue`)."""
    if not exe_low:
        if env_vars:
            shell_env.update(env_vars)
        return True
    if exe_low == "export":
        if env_vars:
            shell_env.update(env_vars)
        for tok in rest:
            if tok.startswith("-"):
                continue
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k:
                    shell_env[k] = v
            elif tok and tok not in shell_env:
                shell_env[tok] = ""
        return True
    if exe_low in ("declare", "typeset"):
        if any(a == "-x" or (a.startswith("-") and not a.startswith("--") and "x" in a[1:]) for a in rest):
            if env_vars:
                shell_env.update(env_vars)
            for tok in rest:
                if tok.startswith("-"):
                    continue
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k:
                        shell_env[k] = v
                elif tok and tok not in shell_env:
                    shell_env[tok] = ""
            return True
    if exe_low == "unset":
        if env_vars:
            shell_env.update(env_vars)
        # `-f` deletes functions (not variables). Even without `-f`, static flat-segment scanning cannot
        # prove `unset` executes unconditionally in the parent shell (e.g. `(unset ...)`, `false && unset ...`,
        # `true | unset ...`), so forbidden Git security env vars remain monotonically sticky (fail-closed).
        has_func_flag = False
        var_names: list[str] = []
        end_opts = False
        for tok in rest:
            if not end_opts and tok == "--":
                end_opts = True
                continue
            if not end_opts and tok.startswith("-"):
                if not tok.startswith("--") and "f" in tok[1:]:
                    has_func_flag = True
                continue
            var_names.append(tok)
        if not has_func_flag:
            for name in var_names:
                if _has_forbidden_git_inline_env({name: ""}):
                    continue
                shell_env.pop(name, None)
        return True
    return False


def _check_glab_segment_pre_mr_receipt(
    rest: list[str],
    repo_cwd: str,
    cfg: dict[str, Any],
    home: Path,
    *,
    env_vars: dict[str, str] | None = None,
) -> dict[str, str] | None:
    bypass_env = cfg["bypass_env"]
    allow_env_bypass = bool(cfg.get("allow_env_bypass", False))
    env_bypass_global = os.environ.get(bypass_env, "0") == "1"
    eff_glab_env = dict(env_vars or {})
    env_bypass_local = eff_glab_env.get(bypass_env) == "1"
    if allow_env_bypass and (env_bypass_global or env_bypass_local):
        return None
    requires_gate, action_kind, source_branch, target_branch, mr_iid, repo_arg = _parse_glab_mr_submission(rest)
    if not requires_gate:
        return None
    bad_git_env = _has_forbidden_git_inline_env(eff_glab_env)
    if bad_git_env:
        return _deny(
            f"Blocked by harness-guard: Git repo/config env override ({', '.join(bad_git_env)}) on formal glab MR delivery is prohibited (fail-closed); "
            "run glab from the target repository directory instead."
        )
    if not repo_cwd or not Path(repo_cwd).is_dir():
        return _deny("Blocked by harness-guard: formal MR delivery cannot locate a valid git repository (fail-closed).")
    rc_top, repo_top = _run_git_short(repo_cwd, ["rev-parse", "--show-toplevel"])
    if rc_top != 0 or not repo_top:
        return _deny("Blocked by harness-guard: formal MR delivery cannot resolve git repository root (fail-closed).")

    rc_br, cur_branch = _run_git_short(repo_cwd, ["branch", "--show-current"])
    cur_branch = _normalize_branch_ref(cur_branch) if rc_br == 0 else ""

    override_action = "mr_ready" if action_kind == "mr_update_review" else "mr_create"
    delivery_kind = "MR ready/review submission" if action_kind == "mr_update_review" else "formal MR creation"

    meta_sha = ""
    if action_kind == "mr_update_review":
        need_meta = (
            not source_branch
            or not target_branch
            or not cur_branch
            or bool(cfg["integration_branch_re"].match(cur_branch))
        )
        if mr_iid and need_meta:
            m_sb, m_tb, m_sha = _resolve_glab_mr_metadata_ro(mr_iid, repo_arg, repo_cwd)
            if not source_branch and m_sb:
                source_branch = m_sb
            if not target_branch and m_tb:
                target_branch = m_tb
            if m_sha:
                meta_sha = m_sha
        if not source_branch and (not cur_branch or cfg["integration_branch_re"].match(cur_branch)):
            return _deny(
                f"Blocked by harness-guard: checkout is on integration/detached ref ({cur_branch or 'detached'}) "
                f"and MR (!{mr_iid or '?'}) source branch could not be resolved (fail-closed). "
                "Switch to the feature branch or pass explicit `-s <source_branch> -b <target_branch>`."
            )

    source_sha = ""
    if meta_sha:
        rc_msha, verified_msha = _run_git_short(repo_cwd, ["rev-parse", "--verify", f"{meta_sha}^{{commit}}"])
        if rc_msha == 0 and verified_msha:
            source_sha = verified_msha
        else:
            return _deny(
                f"Blocked by harness-guard: authoritative remote MR commit {meta_sha[:12]} for !{mr_iid or '?'} "
                "is missing locally (fail-closed); run `git fetch` rather than falling back to a stale local branch."
            )
    if not source_sha:
        if source_branch:
            for cand_ref in (source_branch, f"origin/{source_branch}"):
                rc_sha, resolved_sha = _run_git_short(repo_cwd, ["rev-parse", "--verify", f"{cand_ref}^{{commit}}"])
                if rc_sha == 0 and resolved_sha:
                    source_sha = resolved_sha
                    break
            if not source_sha:
                return _deny(
                    f"Blocked by harness-guard: source branch {source_branch!r} could not be resolved locally (fail-closed); "
                    "run `git fetch` or verify `-s <source_branch>`."
                )
        else:
            rc_sha, resolved_sha = _run_git_short(repo_cwd, ["rev-parse", "--verify", "HEAD^{commit}"])
            if rc_sha != 0 or not resolved_sha:
                return _deny(f"Blocked by harness-guard: cannot resolve HEAD commit before {delivery_kind} (fail-closed).")
            source_sha = resolved_sha

    eff_source_branch = _normalize_branch_ref(source_branch) if source_branch else cur_branch

    resolved_base_ref = ""
    expected_merge_base = ""
    norm_tgt = _normalize_branch_ref(target_branch)
    if not norm_tgt:
        return _deny(
            f"Blocked by harness-guard: {delivery_kind} omitted target branch (fail-closed); "
            "refusing to guess default branch. Pass explicit `-b <target_branch>`."
        )
    for cand in (f"origin/{norm_tgt}", norm_tgt):
        rc_c, _ = _run_git_short(repo_cwd, ["rev-parse", "--verify", cand])
        if rc_c == 0:
            resolved_base_ref = cand
            rc_mb, mb = _run_git_short(repo_cwd, ["merge-base", cand, source_sha])
            if rc_mb == 0 and mb:
                expected_merge_base = mb
            break
    if not resolved_base_ref:
        return _deny(
            f"Blocked by harness-guard: target branch {norm_tgt!r} cannot be resolved locally (fail-closed); "
            "run `git fetch` and verify `-b <target_branch>`."
        )

    denied = _evaluate_delivery_gate(
        repo_cwd=repo_cwd,
        repo_top=repo_top,
        source_branch=eff_source_branch,
        source_sha=source_sha,
        target_branch=norm_tgt,
        resolved_base_ref=resolved_base_ref,
        expected_merge_base=expected_merge_base,
        delivery_kind=delivery_kind,
        override_action=override_action,
        cfg=cfg,
        home=home,
        pushing_integration_branch=False,
        consume_override=True,
    )
    if denied is not None:
        if not allow_env_bypass and (env_bypass_global or env_bypass_local):
            denied["reason"] = (
                denied["reason"]
                + f"\n(Note: `{bypass_env}=1` env bypass is disabled by policy; use an Ed25519 signed human override receipt.)"
            )
        return denied
    return None


def _check_glab_pre_mr_receipt(
    cmd_text: str,
    eff_cwd: str,
    cfg: dict[str, Any],
    home: Path,
    *,
    inherited_env: dict[str, str] | None = None,
) -> dict[str, str] | None:
    glab_dir: Path | None = (
        Path(os.path.realpath(str(_expand_path(eff_cwd, home))))
        if eff_cwd.strip()
        else None
    )
    glab_env: dict[str, str] = dict(inherited_env or {})
    for gseg in _split_shell_segments_whitespace(cmd_text):
        env_vars, exe, rest, chdir_targets = _unwrap_command(gseg)
        exe_name = Path(exe).name.lower() if exe else None
        if _update_tracked_shell_env(exe_name, rest, env_vars, glab_env):
            continue
        if exe_name in ("cd", "pushd"):
            target_dir = next((a for a in rest if not a.startswith("-")), "")
            if target_dir:
                resolved_cd = _resolve_shell_path(target_dir, glab_dir, home)
                if resolved_cd is not None:
                    glab_dir = resolved_cd
            else:
                glab_dir = home
            continue
        if exe_name != "glab":
            continue
        seg_dir = glab_dir
        for d in chdir_targets:
            resolved_d = _resolve_shell_path(d, seg_dir, home)
            if resolved_d is not None:
                seg_dir = resolved_d
        repo_cwd = str(seg_dir) if seg_dir is not None else eff_cwd
        denied = _check_glab_segment_pre_mr_receipt(
            rest, repo_cwd, cfg, home, env_vars={**glab_env, **env_vars}
        )
        if denied is not None:
            return denied
    return None


def _is_mutating_git_hooks_path_config(rest: list[str]) -> bool:
    """Return True if `git ... config ...` attempts to set, add, replace, or unset `core.hooksPath`."""
    i = 0
    git_global_with_arg = {
        "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
    }
    subcmd = ""
    sub_idx = -1
    while i < len(rest):
        tok = rest[i]
        if tok in git_global_with_arg and i + 1 < len(rest):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcmd = tok.lower()
        sub_idx = i
        break
    if subcmd != "config" or sub_idx < 0:
        return False

    cfg_args = rest[sub_idx + 1 :]
    if not cfg_args:
        return False
    cfg_flags_with_arg = {"-f", "--file", "--blob", "--type", "--default", "--expiry-date"}
    readonly_flags = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list"}
    mutate_flags = {"--unset", "--unset-all", "--replace-all", "--add", "--rename-section", "--remove-section"}

    has_readonly = False
    has_mutate = False
    pos: list[str] = []
    j = 0
    end_of_opts = False
    while j < len(cfg_args):
        tok = cfg_args[j]
        if not end_of_opts and tok == "--":
            end_of_opts = True
            j += 1
            continue
        if not end_of_opts and tok.startswith("-"):
            low = tok.lower()
            if low in readonly_flags:
                has_readonly = True
            elif low in mutate_flags:
                has_mutate = True
            elif low in cfg_flags_with_arg and j + 1 < len(cfg_args):
                j += 2
                continue
            j += 1
            continue
        pos.append(tok)
        j += 1

    if not pos:
        return False
    # Support Git 2.46+ `git config set|unset|get ...` subcommand syntax
    first_low = pos[0].lower()
    if first_low in ("set", "unset"):
        has_mutate = True
        pos = pos[1:]
    elif first_low in ("get", "list"):
        has_readonly = True
        pos = pos[1:]
    if not pos:
        return False
    key_tok = pos[0].strip("\"'").lower()
    key_name = key_tok.split("=", 1)[0]
    if key_name != "core.hookspath":
        return False
    if has_mutate:
        return True
    if "=" in key_tok or (not has_readonly and len(pos) >= 2):
        return True
    return False


def _has_forbidden_git_config_env(env_vars: dict[str, str] | None) -> list[str]:
    if not env_vars:
        return []
    hits: list[str] = []
    for k in env_vars:
        ku = k.upper()
        if ku in _GIT_CONFIG_OVERRIDE_ENV_KEYS or ku.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            hits.append(k)
    return hits


def _has_forbidden_git_inline_env(env_vars: dict[str, str] | None) -> list[str]:
    if not env_vars:
        return []
    hits: list[str] = []
    for k in env_vars:
        ku = k.upper()
        if ku in _GIT_INLINE_OVERRIDE_ENV_KEYS or ku.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            hits.append(k)
    return hits


def _parse_git_push_invocation(rest: list[str], base_cwd: str, home: Path) -> tuple[bool, str, str, list[str], dict[str, bool]]:
    eff_dir = Path(os.path.realpath(str(_expand_path(base_cwd, home)))) if base_cwd.strip() else None
    i = 0
    git_global_with_arg = {
        "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
    }
    subcmd = ""
    sub_idx = -1
    overrides_hooks_path = False
    overrides_repo_pointer = False
    overrides_alias = False
    overrides_include = False
    overrides_push_config = False

    def _classify_git_c_expr(raw_expr: str) -> None:
        nonlocal overrides_hooks_path, overrides_alias, overrides_include, overrides_push_config
        low_c = raw_expr.strip().strip("\"'").lower()
        key = low_c.split("=", 1)[0].strip()
        if "core.hookspath" in key or "core.hookspath" in low_c:
            overrides_hooks_path = True
        if key.startswith("alias.") or "alias." in key:
            overrides_alias = True
        if key.startswith(("include.", "includeif.")):
            overrides_include = True
        if key.startswith(("remote.", "push.", "branch.")):
            overrides_push_config = True

    while i < len(rest):
        tok = rest[i]
        if tok == "-C" and i + 1 < len(rest):
            raw_d = rest[i + 1].strip("\"'")
            p = _expand_path(raw_d, home)
            if not p.is_absolute() and eff_dir is not None:
                p = eff_dir / p
            eff_dir = Path(os.path.realpath(str(p)))
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            raw_d = tok[2:].strip("\"'")
            p = _expand_path(raw_d, home)
            if not p.is_absolute() and eff_dir is not None:
                p = eff_dir / p
            eff_dir = Path(os.path.realpath(str(p)))
            i += 1
            continue
        if tok in ("--git-dir", "--work-tree") and i + 1 < len(rest):
            overrides_repo_pointer = True
            i += 2
            continue
        if tok.startswith(("--git-dir=", "--work-tree=")):
            overrides_repo_pointer = True
            i += 1
            continue
        if tok in ("-c", "--config-env") and i + 1 < len(rest):
            _classify_git_c_expr(rest[i + 1])
            i += 2
            continue
        if tok.startswith("-c") and len(tok) > 2:
            _classify_git_c_expr(tok[2:])
            i += 1
            continue
        if tok.startswith("--config-env="):
            _classify_git_c_expr(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in git_global_with_arg and i + 1 < len(rest):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcmd = tok.lower()
        sub_idx = i
        break

    empty_flags = {
        "is_all": False,
        "is_mirror": False,
        "is_tags": False,
        "is_follow_tags": False,
        "is_dry_run": False,
        "is_delete": False,
        "is_help": False,
        "is_no_verify": False,
        "overrides_hooks_path": overrides_hooks_path,
        "overrides_repo_pointer": overrides_repo_pointer,
        "overrides_alias": overrides_alias,
        "overrides_include": overrides_include,
        "overrides_push_config": overrides_push_config,
    }
    if overrides_hooks_path or overrides_alias or overrides_include:
        return True, str(eff_dir) if eff_dir else base_cwd, "", [], empty_flags
    if subcmd != "push" or sub_idx < 0:
        return False, str(eff_dir) if eff_dir else base_cwd, "", [], empty_flags

    push_args = rest[sub_idx + 1 :]
    push_flags_with_arg = {"--repo", "-o", "--push-option", "--receive-pack", "--exec"}
    flags = dict(empty_flags)
    remote_override = ""
    pos: list[str] = []
    j = 0
    end_of_opts = False
    while j < len(push_args):
        tok = push_args[j]
        if not end_of_opts and tok == "--":
            end_of_opts = True
            j += 1
            continue
        if not end_of_opts and tok.startswith("-"):
            if tok in ("-h", "--help"):
                flags["is_help"] = True
            elif tok in ("-n", "--dry-run"):
                flags["is_dry_run"] = True
            elif tok == "--no-dry-run":
                flags["is_dry_run"] = False
            elif tok in ("-d", "--delete"):
                flags["is_delete"] = True
            elif tok == "--no-delete":
                flags["is_delete"] = False
            elif tok == "--no-verify":
                flags["is_no_verify"] = True
            elif tok == "--verify":
                flags["is_no_verify"] = False
            elif tok == "--all":
                flags["is_all"] = True
            elif tok == "--mirror":
                flags["is_mirror"] = True
            elif tok == "--tags":
                flags["is_tags"] = True
            elif tok == "--follow-tags":
                flags["is_follow_tags"] = True
            elif tok == "--repo" and j + 1 < len(push_args):
                remote_override = push_args[j + 1].strip("\"'")
                j += 2
                continue
            elif tok.startswith("--repo="):
                remote_override = tok.split("=", 1)[1].strip("\"'")
            elif tok in push_flags_with_arg and j + 1 < len(push_args):
                j += 2
                continue
            j += 1
            continue
        pos.append(tok)
        j += 1

    has_forbidden_override = (
        flags["overrides_hooks_path"]
        or flags["overrides_alias"]
        or flags["overrides_include"]
        or flags["overrides_push_config"]
        or flags["overrides_repo_pointer"]
        or flags["is_no_verify"]
    )
    if (flags["is_help"] or flags["is_dry_run"] or flags["is_delete"]) and not has_forbidden_override:
        return False, str(eff_dir) if eff_dir else base_cwd, "", [], flags

    remote_name = pos[0].strip("\"'") if pos else (remote_override or "origin")
    refspecs = pos[1:] if len(pos) >= 2 else []
    return True, str(eff_dir) if eff_dir else base_cwd, remote_name, refspecs, flags


def _select_push_base_ref(repo_cwd: str, source_sha: str, int_refs: list[str]) -> tuple[str, str]:
    best_ref = ""
    best_mb = ""
    best_dist: int | None = None
    for cand in int_refs:
        rc_mb, mb = _run_git_short(repo_cwd, ["merge-base", cand, source_sha], timeout=5.0)
        if rc_mb != 0 or not mb:
            continue
        rc_cnt, cnt_s = _run_git_short(repo_cwd, ["rev-list", "--count", f"{mb}..{source_sha}"], timeout=5.0)
        dist = int(cnt_s) if rc_cnt == 0 and cnt_s.isdigit() else 10**9
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best_ref = cand
            best_mb = mb
    return best_ref, best_mb


def _check_git_push_pre_mr(
    rest: list[str],
    cwd: str,
    cfg: dict[str, Any],
    home: Path,
    *,
    env_vars: dict[str, str] | None = None,
) -> dict[str, str] | None:
    # Block GIT_CONFIG_* env overrides BEFORE `if not is_push` so alias smuggling (`GIT_CONFIG_PARAMETERS="'alias.p=push'" git p ...`) cannot escape.
    bad_cfg_env = _has_forbidden_git_config_env(env_vars)
    if bad_cfg_env:
        return _deny(
            f"Blocked by harness-guard: Git config env override ({', '.join(bad_cfg_env)}) is prohibited while delivery gate is active (fail-closed)."
        )

    is_push, repo_cwd, remote_name, refspecs, flags = _parse_git_push_invocation(rest, cwd, home)
    if not is_push:
        return None
    if flags["overrides_hooks_path"]:
        return _deny("Blocked by harness-guard: overriding `core.hooksPath` via `git -c` is prohibited (fail-closed).")
    if flags["overrides_alias"]:
        return _deny("Blocked by harness-guard: inline `git -c alias.*` configuration override is prohibited (fail-closed).")
    if flags["overrides_include"]:
        return _deny("Blocked by harness-guard: inline `git -c include.*/includeIf.*` configuration override is prohibited (fail-closed).")
    if flags["overrides_push_config"]:
        return _deny("Blocked by harness-guard: inline `git -c remote.*/push.*/branch.*` override on `git push` is prohibited (fail-closed).")
    if flags["overrides_repo_pointer"]:
        return _deny(
            "Blocked by harness-guard: `--git-dir` / `--work-tree` repository pointer override on `git push` is prohibited (fail-closed); "
            "use `git -C <repo> push` instead."
        )
    bad_env_keys = _has_forbidden_git_inline_env(env_vars)
    if bad_env_keys:
        return _deny(
            f"Blocked by harness-guard: inline Git repo/config env override ({', '.join(bad_env_keys)}) on `git push` is prohibited (fail-closed); "
            "use `git -C <repo> push` instead."
        )
    if flags["is_no_verify"]:
        return _deny("Blocked by harness-guard: `git push --no-verify` is prohibited (fail-closed).")
    if not repo_cwd or not Path(repo_cwd).is_dir():
        return _deny("Blocked by harness-guard: git push cannot locate a valid git repository (fail-closed).")
    rc_top, repo_top = _run_git_short(repo_cwd, ["rev-parse", "--show-toplevel"])
    if rc_top != 0 or not repo_top:
        return _deny("Blocked by harness-guard: git push cannot resolve git repository root (fail-closed).")

    if flags["is_mirror"]:
        return _deny("Blocked by harness-guard: `git push --mirror` implicit push is prohibited (fail-closed); use explicit refspecs.")

    if flags["is_tags"] and not refspecs and not flags["is_all"] and not flags["is_follow_tags"]:
        return None

    rc_cur, cur_branch = _run_git_short(repo_cwd, ["branch", "--show-current"])
    cur_branch = _normalize_branch_ref(cur_branch) if rc_cur == 0 else ""

    eff_refspecs = list(refspecs)
    if not eff_refspecs and not flags["is_all"]:
        rc_rpush, rpush_out = _run_git_short(repo_cwd, ["config", "--get-all", f"remote.{remote_name}.push"])
        if rc_rpush == 0 and rpush_out:
            eff_refspecs = [ln.strip() for ln in rpush_out.splitlines() if ln.strip()]

    targets: list[tuple[str, str, str]] = []
    if flags["is_all"]:
        rc_brs, out_brs = _run_git_short(repo_cwd, ["for-each-ref", "--format=%(refname:short)", "refs/heads"])
        if rc_brs != 0:
            return _deny("Blocked by harness-guard: `git push --all` failed to list local branches (fail-closed).")
        for b in out_brs.splitlines():
            nb = _normalize_branch_ref(b)
            if nb:
                targets.append((b.strip(), nb, nb))
    elif not eff_refspecs:
        rc_pd, push_default = _run_git_short(repo_cwd, ["config", "--get", "push.default"])
        if rc_pd == 0 and push_default.strip().lower() == "matching":
            return _deny("Blocked by harness-guard: implicit `push.default=matching` push is prohibited (fail-closed); pass explicit refspecs.")
        if not cur_branch:
            return _deny("Blocked by harness-guard: implicit bare `git push` from detached HEAD is prohibited (fail-closed).")
        dst_br = cur_branch
        rc_up, up_ref = _run_git_short(repo_cwd, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
        if rc_up == 0 and up_ref and "/" in up_ref:
            up_remote, up_branch = up_ref.split("/", 1)
            if up_remote == remote_name and up_branch:
                dst_br = _normalize_branch_ref(up_branch)
        targets.append(("HEAD", dst_br, cur_branch))
    else:
        for raw_spec in eff_refspecs:
            spec = raw_spec.strip("\"'")
            if spec.startswith("+"):
                spec = spec[1:]
            if spec == ":":
                return _deny("Blocked by harness-guard: matching refspec `:` is prohibited (fail-closed); use explicit branch refspecs.")
            if "*" in spec or "?" in spec or "[" in spec:
                return _deny(f"Blocked by harness-guard: wildcard refspec `{raw_spec}` is prohibited (fail-closed).")
            if ":" in spec:
                src_ref, dst_ref = spec.split(":", 1)
                src_ref = src_ref.strip()
                dst_ref = dst_ref.strip()
                if not src_ref:
                    if not dst_ref:
                        return _deny("Blocked by harness-guard: matching refspec `:` is prohibited (fail-closed).")
                    continue  # Remote deletion
                if dst_ref.startswith("refs/tags/"):
                    continue  # Explicit tag destination push
                if not dst_ref:
                    if src_ref.startswith("refs/tags/"):
                        return _deny(
                            f"Blocked by harness-guard: empty destination for tag source `{raw_spec}` (fail-closed); "
                            "specify explicit destination ref."
                        )
                    if src_ref in ("HEAD", "@"):
                        if not cur_branch:
                            return _deny(
                                f"Blocked by harness-guard: refspec `{raw_spec}` from detached HEAD has no target branch (fail-closed)."
                            )
                        dst_br = cur_branch
                    else:
                        dst_br = _normalize_branch_ref(src_ref)
                else:
                    dst_br = _normalize_branch_ref(dst_ref)
            else:
                src_ref = spec
                if src_ref.startswith("refs/tags/"):
                    continue
                if src_ref in ("HEAD", "@"):
                    if not cur_branch:
                        return _deny(
                            f"Blocked by harness-guard: refspec `{raw_spec}` from detached HEAD has no target branch (fail-closed)."
                        )
                    dst_br = cur_branch
                else:
                    rc_tag, _ = _run_git_short(repo_cwd, ["show-ref", "--verify", f"refs/tags/{src_ref}"])
                    rc_br_chk, _ = _run_git_short(repo_cwd, ["show-ref", "--verify", f"refs/heads/{src_ref}"])
                    if rc_tag == 0 and rc_br_chk != 0:
                        continue
                    dst_br = _normalize_branch_ref(src_ref)
            if not src_ref:
                return _deny(f"Blocked by harness-guard: unparseable refspec `{raw_spec}` (fail-closed).")
            if src_ref in ("HEAD", "@"):
                src_br = cur_branch
            else:
                norm_src = _normalize_branch_ref(src_ref)
                rc_lb, _ = _run_git_short(repo_cwd, ["show-ref", "--verify", f"refs/heads/{norm_src}"])
                src_br = norm_src if rc_lb == 0 else dst_br
            targets.append((src_ref, dst_br, src_br))

    if not targets:
        return None

    has_native_pre_push = _repo_has_native_pre_push_guard(repo_cwd)
    consume_here = not has_native_pre_push
    int_refs = _list_repo_integration_refs(repo_cwd, cfg)

    # Pre-load evidence runs and reconcile v5 delivery ledger ONCE outside target loop
    repo_identity = _resolve_repo_identity(repo_cwd)
    if not repo_identity:
        raise DeliveryGateInternalError(f"Cannot resolve repository identity (git-common-dir): {repo_cwd}")
    _, runtime_real, _ = _autoloop_protected_roots()
    ev_root = runtime_real / "evidence"
    preloaded_runs = _load_recent_evidence_runs(ev_root) if ev_root.is_dir() else []
    preloaded_state = _reconcile_delivery_state_v3(
        repo_cwd, repo_identity, preloaded_runs, runtime_real, cfg, home
    )

    for src_ref, dst_branch, src_branch in targets:
        rc_sha, source_sha = _run_git_short(repo_cwd, ["rev-parse", "--verify", f"{src_ref}^{{commit}}"])
        if rc_sha != 0 or not source_sha:
            return _deny(
                f"Blocked by harness-guard: cannot resolve pushed source ref `{src_ref}` to a commit (fail-closed)."
            )

        pushing_integration = bool(dst_branch and cfg["integration_branch_re"].match(dst_branch))
        resolved_base_ref = ""
        expected_merge_base = ""
        target_branch = ""
        if pushing_integration:
            target_branch = dst_branch
            for cand in (f"{remote_name}/{dst_branch}", f"origin/{dst_branch}", dst_branch):
                rc_c, _ = _run_git_short(repo_cwd, ["rev-parse", "--verify", cand])
                if rc_c == 0:
                    resolved_base_ref = cand
                    rc_mb, mb = _run_git_short(repo_cwd, ["merge-base", cand, source_sha])
                    if rc_mb == 0 and mb:
                        expected_merge_base = mb
                    break
        elif int_refs:
            resolved_base_ref, expected_merge_base = _select_push_base_ref(repo_cwd, source_sha, int_refs)
            target_branch = _normalize_branch_ref(resolved_base_ref)
        else:
            for cand in (f"{remote_name}/{dst_branch}", f"origin/{dst_branch}"):
                rc_c, _ = _run_git_short(repo_cwd, ["rev-parse", "--verify", cand])
                if rc_c == 0:
                    resolved_base_ref = cand
                    rc_mb, mb = _run_git_short(repo_cwd, ["merge-base", cand, source_sha])
                    if rc_mb == 0 and mb:
                        expected_merge_base = mb
                    target_branch = dst_branch
                    break

        denied = _evaluate_delivery_gate(
            repo_cwd=repo_cwd,
            repo_top=repo_top,
            source_branch=src_branch,
            source_sha=source_sha,
            target_branch=target_branch,
            resolved_base_ref=resolved_base_ref,
            expected_merge_base=expected_merge_base,
            delivery_kind=f"git push ({src_ref} -> {dst_branch or src_branch or 'remote'})",
            override_action="git_push",
            cfg=cfg,
            home=home,
            pushing_integration_branch=pushing_integration,
            consume_override=consume_here,
            preloaded_runs=preloaded_runs,
            preloaded_state=preloaded_state,
        )
        if denied is not None:
            return denied
    return None


def _is_agent_override_issue_call(exe: str, rest: list[str]) -> bool:
    exe_name = Path(exe).name.lower()
    forbidden_subcmds = {"issue", "init-key"}
    if exe_name == "pre_mr_override.py":
        return any(tok in forbidden_subcmds for tok in rest)
    if PYTHON_EXE_RE.match(exe_name):
        for i, tok in enumerate(rest):
            if "pre_mr_override.py" in tok:
                return any(t in forbidden_subcmds for t in rest[i + 1 :])
    return False


def _text_looks_like_delivery(text: str) -> bool:
    return bool(text and DELIVERY_TEXT_HINT_RE.search(text))


def _raw_payload_looks_like_delivery(raw: str) -> bool:
    return _text_looks_like_delivery(raw)


def _extract_shell_c_payload(rest: list[str]) -> str | None:
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            break
        if tok in ("-c", "-lc", "-ic", "-ec", "-xc") or (
            tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]
        ):
            if i + 1 < len(rest):
                return rest[i + 1]
            return ""
        i += 1
    return None


def check_shell_command(
    args: dict[str, Any],
    cwd: str,
    policy: dict[str, Any],
    *,
    _depth: int = 0,
    _inherited_env: dict[str, str] | None = None,
    _out_env: dict[str, str] | None = None,
) -> dict[str, str]:
    cmd_text = None
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            cmd_text = val.strip()
            break
    if not cmd_text:
        if _out_env is not None and _inherited_env:
            _out_env.clear()
            _out_env.update(_inherited_env)
        return _allow()

    eff_cwd = str(args.get("Cwd") or args.get("cwd") or cwd or "")
    lock_verdict = _check_scope_locks_shell(cmd_text, eff_cwd)
    if lock_verdict is not None:
        return lock_verdict

    home = _resolve_home()
    wb_cfg = _parse_workbench_cfg(policy, home)
    pm_cfg = _parse_pre_mr_gate_cfg(policy)
    build_rules = [
        r for r in (policy.get("required_build_tools") or []) if isinstance(r, dict) and r.get("enabled", True) is not False
    ]
    blocked_rules = [
        r for r in (policy.get("blocked_commands") or []) if isinstance(r, dict) and r.get("enabled", True) is not False
    ]

    seg_entries = _split_shell_segments_with_redirs(cmd_text)
    if not seg_entries and pm_cfg and _text_looks_like_delivery(cmd_text):
        return _deny(
            "Blocked by harness-guard: unparseable shell quoting around delivery command (fail-closed); "
            "invoke `git push` or `glab mr` directly without nested quoting."
        )

    shell_dir: Path | None = (
        Path(os.path.realpath(str(_expand_path(eff_cwd, home))))
        if eff_cwd.strip()
        else None
    )
    shell_env: dict[str, str] = dict(_inherited_env or {})

    for seg, seg_redirs in seg_entries:
        for _rop, rtgt in seg_redirs:
            if (
                rtgt
                and ("`" in rtgt or "$(" in rtgt)
                and _text_looks_like_delivery(rtgt)
                and (pm_cfg or "pre_mr_override" in rtgt)
            ):
                return _deny(
                    "Blocked by harness-guard: command substitution inside redirection target around delivery/override command is prohibited (fail-closed)."
                )
        if not seg:
            continue
        here_strings = [rtgt for rop, rtgt in seg_redirs if rop.endswith("<<<") and rtgt]
        non_devnull_inputs = [
            rtgt
            for rop, rtgt in seg_redirs
            if rop.endswith(("<", "<<", "<<-")) and not rop.endswith("<<<") and rtgt and rtgt != "/dev/null"
        ]
        env_vars, exe, rest, chdir_targets = _unwrap_command(seg)
        exe_low_init = Path(exe).name.lower() if exe else None
        if _update_tracked_shell_env(exe_low_init, rest, env_vars, shell_env):
            continue
        assert exe is not None
        eff_env = {**shell_env, **env_vars}

        seg_dir = shell_dir
        for d in chdir_targets:
            resolved_d = _resolve_shell_path(d, seg_dir, home)
            if resolved_d is not None:
                seg_dir = resolved_d
        cur_cwd_str = str(seg_dir) if seg_dir is not None else eff_cwd

        exe_name = Path(exe).name
        exe_low = exe_name.lower()
        exe_expanded = str(_expand_path(exe, home))

        if exe_low in ("cd", "pushd"):
            target_dir = next((a for a in rest if not a.startswith("-")), "")
            if target_dir:
                resolved_cd = _resolve_shell_path(target_dir, shell_dir, home)
                if resolved_cd is not None:
                    shell_dir = resolved_cd
            else:
                shell_dir = home
            continue

        if _is_agent_override_issue_call(exe, rest):
            return _deny(
                "Blocked by harness-guard: Ed25519 approval keys and override receipts may only be issued in an "
                "interactive human terminal; Agent invocation of `pre_mr_override.py issue / init-key` is prohibited."
            )

        if exe_low in SHELL_EXEC_WRAPPERS:
            inner = _extract_shell_c_payload(rest)
            if inner is not None:
                if _depth >= 4:
                    if _text_looks_like_delivery(inner) or any(
                        k in inner.upper() for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG")
                    ):
                        return _deny("Blocked by harness-guard: nested shell wrapper around delivery/git-env command is prohibited (fail-closed).")
                else:
                    sub_verdict = check_shell_command(
                        {"CommandLine": inner},
                        cur_cwd_str,
                        policy,
                        _depth=_depth + 1,
                        _inherited_env=eff_env,
                    )
                    if sub_verdict.get("decision") == "deny":
                        return sub_verdict
            for hs_payload in here_strings:
                if _depth >= 4:
                    if _text_looks_like_delivery(hs_payload) or any(
                        k in hs_payload.upper() for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG")
                    ):
                        return _deny("Blocked by harness-guard: nested shell here-string wrapper around delivery/git-env command is prohibited (fail-closed).")
                else:
                    sub_verdict = check_shell_command(
                        {"CommandLine": hs_payload},
                        cur_cwd_str,
                        policy,
                        _depth=_depth + 1,
                        _inherited_env=eff_env,
                    )
                    if sub_verdict.get("decision") == "deny":
                        return sub_verdict
            script_inputs = " ".join([*(rest if inner is None else []), *non_devnull_inputs]).strip()
            if script_inputs and _text_looks_like_delivery(script_inputs) and (pm_cfg or "pre_mr_override" in script_inputs):
                return _deny("Blocked by harness-guard: shell script wrapper around delivery command is prohibited (fail-closed).")

        if exe_low == "eval":
            eval_args = rest[1:] if rest and rest[0] == "--" else rest
            inner_eval = " ".join(eval_args).strip()
            if inner_eval:
                if _depth >= 4 and (
                    _text_looks_like_delivery(inner_eval)
                    or any(k in inner_eval.upper() for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG"))
                ):
                    return _deny("Blocked by harness-guard: nested eval wrapper around delivery/git-env command is prohibited (fail-closed).")
                if _depth < 4:
                    # `eval` executes in the current shell: propagate mutated shell_env back to caller.
                    # (`sh -c`/`bash -c` above intentionally omits `_out_env` to preserve subshell isolation.)
                    eval_out_env: dict[str, str] = {}
                    sub_verdict = check_shell_command(
                        {"CommandLine": inner_eval},
                        cur_cwd_str,
                        policy,
                        _depth=_depth + 1,
                        _inherited_env=eff_env,
                        _out_env=eval_out_env,
                    )
                    if sub_verdict.get("decision") == "deny":
                        return sub_verdict
                    shell_env.clear()
                    shell_env.update(eval_out_env)

        if exe_low == "xargs":
            xargs_payload = " ".join([*rest, *here_strings, *non_devnull_inputs])
            if _text_looks_like_delivery(xargs_payload) and (pm_cfg or "pre_mr_override" in xargs_payload):
                return _deny("Blocked by harness-guard: indirect delivery or override call via `xargs` is prohibited (fail-closed).")

        if PYTHON_EXE_RE.match(exe_low) or exe_low in ("perl", "ruby", "node"):
            has_inline_code = any(f in rest for f in ("-c", "-e", "-")) or any(
                t.startswith(("-c", "-e")) and len(t) > 2 for t in rest
            )
            stdin_payload = " ".join([*here_strings, *non_devnull_inputs])
            if has_inline_code:
                joined_all = " ".join([*rest, *here_strings, *non_devnull_inputs])
                if _text_looks_like_delivery(joined_all) and (pm_cfg or "pre_mr_override" in joined_all):
                    return _deny("Blocked by harness-guard: inline interpreter delivery or override call (`-c`/`-e`) is prohibited (fail-closed).")
            elif stdin_payload and _text_looks_like_delivery(stdin_payload) and (pm_cfg or "pre_mr_override" in stdin_payload):
                return _deny("Blocked by harness-guard: interpreter stdin delivery or override call (`<<<`/`<`) is prohibited (fail-closed).")

        if exe_low == "glab" and pm_cfg:
            try:
                pm_verdict = _check_glab_segment_pre_mr_receipt(rest, cur_cwd_str, pm_cfg, home, env_vars=eff_env)
            except DeliveryGateInternalError:
                raise
            except Exception as exc:
                raise DeliveryGateInternalError(f"glab MR delivery gate failed: {type(exc).__name__}: {exc}") from exc
            if pm_verdict is not None:
                return pm_verdict

        if exe_low == "git":
            if _is_mutating_git_hooks_path_config(rest):
                return _deny(
                    "Blocked by harness-guard: mutating or unsetting `core.hooksPath` via `git config` is prohibited (fail-closed); "
                    "maintain Git hooks configuration from a human terminal."
                )
            if pm_cfg:
                try:
                    denied_push = _check_git_push_pre_mr(rest, cur_cwd_str, pm_cfg, home, env_vars=eff_env)
                except DeliveryGateInternalError:
                    raise
                except Exception as exc:
                    raise DeliveryGateInternalError(f"git push delivery gate failed: {type(exc).__name__}: {exc}") from exc
                if denied_push is not None:
                    return denied_push

        for rule in build_rules:
            bare_exe = str(rule.get("bare_exe") or "").strip()
            req_bin_raw = str(rule.get("required_bin") or "").strip()
            req_bin = str(_expand_path(req_bin_raw, home)) if req_bin_raw else ""
            req_flags = [str(f) for f in (rule.get("required_flags") or []) if str(f).strip()]
            bypass_env = str(rule.get("bypass_env") or "").strip()
            hint = str(rule.get("hint") or req_bin_raw or bare_exe)
            bypassed = bool(bypass_env and (eff_env.get(bypass_env) == "1" or os.environ.get(bypass_env) == "1"))
            if bypassed:
                continue

            is_required_bin = bool(req_bin and exe_expanded == req_bin)
            if bare_exe and exe_name == bare_exe and not is_required_bin:
                return _deny(
                    f"Blocked by harness-guard: `{exe}` is not the pinned `{bare_exe}` binary. Use `{hint}`."
                )
            if is_required_bin and req_flags:
                if not any(flag in ("-v", "--version", "-h", "--help") for flag in rest):
                    has_flag = any(
                        _arg_matches_required_flag(a, f) for a in rest for f in req_flags
                    )
                    if not has_flag:
                        return _deny(
                            f"Blocked by harness-guard: `{req_bin_raw}` is missing required flag ({' / '.join(req_flags)}). "
                            f"Use `{hint}`."
                        )

        for rule in blocked_rules:
            target_exe = str(rule.get("exe") or "").strip()
            with_any = [str(a) for a in (rule.get("with_any_args") or [])]
            if target_exe and exe_name == target_exe:
                if not with_any or any(a in with_any for a in rest):
                    reason = str(rule.get("reason") or f"Blocked command `{target_exe}` by harness-policy.json.")
                    return _deny(f"Blocked by harness-guard: {reason}")

        if wb_cfg and exe_low in OBSIDIAN_CLI_BINS:
            denied = _check_obsidian_cli_cross_write(rest, cur_cwd_str, wb_cfg, env_vars, home)
            if denied is not None:
                return denied

    if _out_env is not None:
        _out_env.clear()
        _out_env.update(shell_env)
    return _allow()


def evaluate(raw: str, policy: dict[str, Any] | None = None) -> dict[str, str]:
    if os.environ.get("AGY_READONLY_REVIEW", "0") == "1":
        return _allow()
    if not raw or not raw.strip():
        return _allow()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return _allow()
    if not isinstance(data, dict):
        return _allow()

    tool = data.get("toolCall")
    if not isinstance(tool, dict):
        return _allow()
    name = (tool.get("name") or "").strip().lower() if isinstance(tool.get("name"), str) else ""
    args = tool.get("args") if isinstance(tool.get("args"), dict) else {}
    cwd = data.get("cwd") if isinstance(data.get("cwd"), str) else ""
    eff_policy = policy if policy is not None else load_policy()

    if name in WRITE_TOOLS:
        return check_write_target(args, cwd, eff_policy)
    if name in SHELL_TOOLS:
        return check_shell_command(args, cwd, eff_policy)
    return _allow()


STOP_TAIL_BYTES = 131_072
STOP_FULL_TAIL_BYTES = 262_144
EMOJI_SHORTCODE_RE = re.compile(r":[A-Za-z0-9_+-]{1,32}:$")
TRAILING_URI_OR_TIME_RE = re.compile(r"(?:https?|file|ssh|git):$|\b\d{1,2}:\d{2}:$", re.IGNORECASE)
DANGLING_LEADIN_RE = re.compile(
    r"(?:请|以下|如下|待你|需要你|先|确认|拍板|选择|决定).*"
    r"(?:拍板|确认|选择|决定|回答|问题|选项|边界|事项|方案|步骤|清单|参数|范围|配置)\s*[:：]$"
)
DANGLING_LABEL_RE = re.compile(r"^(?:[-*+]|\d+[.)])\s+\S.{0,48}[:：]$")


def _read_tail_jsonl(path: Path, max_bytes: int) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    size = path.stat().st_size
    if size <= 0:
        return []
    with path.open("rb") as fh:
        offset = max(0, size - max_bytes)
        if offset > 0:
            fh.seek(offset)
        chunk = fh.read()
    if offset > 0:
        nl = chunk.find(b"\n")
        if nl == -1:
            return []
        chunk = chunk[nl + 1 :]
    records: list[dict[str, Any]] = []
    for raw_ln in chunk.splitlines():
        ln = raw_ln.strip()
        if not ln or not ln.startswith(b"{"):
            continue
        try:
            obj = json.loads(ln.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _has_dangling_colon(content: str) -> bool:
    if not isinstance(content, str) or not content.strip():
        return False
    in_fence = False
    fence_marker = ""
    last_nonempty_raw = ""
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
                fence_marker = ""
        if stripped:
            last_nonempty_raw = line
    if in_fence or not last_nonempty_raw:
        return False
    if last_nonempty_raw.startswith(("    ", "\t")):
        return False
    tail = last_nonempty_raw.strip()
    if tail.startswith(("```", "~~~")) or not tail.endswith((":", "：")):
        return False
    if tail.endswith(":") and (EMOJI_SHORTCODE_RE.search(tail) or TRAILING_URI_OR_TIME_RE.search(tail)):
        return False
    return bool(DANGLING_LEADIN_RE.search(tail) or DANGLING_LABEL_RE.match(tail))


def _extract_suggested_title(content: str) -> str:
    in_fence = False
    fence_marker = ""
    pat = re.compile(r"^\s*📌\s*建议标题[：:]\s*(.+?)\s*$")
    last_hit = ""
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
                fence_marker = ""
            continue
        if in_fence:
            continue
        m = pat.match(line)
        if m:
            candidate = m.group(1).strip()
            if candidate and not ("<" in candidate and ">" in candidate):
                last_hit = candidate
    return last_hit


def _maybe_sync_session_title(data: dict[str, Any], content: str) -> None:
    try:
        raw_title = _extract_suggested_title(content)
        if not raw_title:
            return
        cid = data.get("conversationId")
        if not isinstance(cid, str) or not cid.strip():
            return
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "set_session_title.py"
        if not script_path.is_file():
            return
        import importlib.util
        spec = importlib.util.spec_from_file_location("harness_set_session_title", str(script_path))
        if spec is None or spec.loader is None:
            return
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        art_dir = data.get("artifactDirectoryPath")
        state_file = (
            _expand_path(art_dir.strip(), _resolve_home()) / "scratch" / ".session_title_state.json"
            if isinstance(art_dir, str) and art_dir.strip()
            else None
        )
        mod.sync_session_title(
            raw_title,
            conversation_id=cid.strip(),
            if_unmanaged=True,
            state_file=state_file,
            timeout=1.2,
            source="stop_hook",
        )
    except Exception:
        return


def evaluate_stop(raw: str) -> dict[str, str]:
    if os.environ.get("AGY_READONLY_REVIEW", "0") == "1":
        return {}
    if os.environ.get("HARNESS_GUARD_BYPASS", "0") == "1":
        return {}
    if not raw or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    ev_name = data.get("hookEventName")
    if ev_name not in (None, "", "Stop"):
        return {}
    if data.get("terminationReason") != "NO_TOOL_CALL":
        return {}
    if bool(data.get("continuationActive")):
        return {}
    tp_raw = data.get("transcriptPath")
    if not isinstance(tp_raw, str) or not tp_raw.strip():
        return {}
    tp = _expand_path(tp_raw, _resolve_home())
    records = _read_tail_jsonl(tp, STOP_TAIL_BYTES)
    if not records:
        return {}

    turn_records: list[dict[str, Any]] = []
    for rec in reversed(records):
        if rec.get("type") == "USER_INPUT":
            break
        turn_records.append(rec)
    turn_records.reverse()

    last_pr: dict[str, Any] | None = None
    for rec in reversed(turn_records):
        if rec.get("type") == "PLANNER_RESPONSE":
            last_pr = rec
            break
    if last_pr is None or last_pr.get("tool_calls"):
        return {}

    content = last_pr.get("content")
    trunc_fields = last_pr.get("truncated_fields")
    if isinstance(trunc_fields, list) and "content" in trunc_fields:
        target_idx = last_pr.get("step_index")
        if target_idx is None:
            return {}
        full_tp = tp.with_name("transcript_full.jsonl")
        resolved_full = None
        for frec in reversed(_read_tail_jsonl(full_tp, STOP_FULL_TAIL_BYTES)):
            if frec.get("step_index") == target_idx and frec.get("type") == "PLANNER_RESPONSE":
                resolved_full = frec.get("content")
                break
        if not isinstance(resolved_full, str):
            return {}
        content = resolved_full

    if not isinstance(content, str):
        return {}
    _maybe_sync_session_title(data, content)
    if not _has_dangling_colon(content):
        return {}
    return {
        "decision": "continue",
        "reason": (
            "检测到上一条回复在末尾悬空冒号处提前结束（NO_TOOL_CALL），既未发出 ask_question 工具调用，"
            "也未在正文输出具体选项或列表内容。请立即在正文补全编号选项（标注推荐项）或发出对应工具调用，禁止留空结束。"
        ),
    }


def _parse_event_arg(argv: list[str]) -> str:
    for idx, tok in enumerate(argv):
        if tok == "--event" and idx + 1 < len(argv):
            return argv[idx + 1].strip().lower()
        if tok.startswith("--event="):
            return tok.split("=", 1)[1].strip().lower()
    return ""


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    event_mode = _parse_event_arg(args_list)
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if event_mode == "stop":
        try:
            res = evaluate_stop(raw)
        except Exception:
            res = {}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        return 0
    try:
        res = evaluate(raw)
    except DeliveryGateInternalError as exc:
        res = _deny(f"Blocked by harness-guard (fail-closed): {exc}")
    except Exception as exc:
        if _raw_payload_looks_like_delivery(raw):
            res = _deny(f"Blocked by harness-guard (fail-closed delivery error): {type(exc).__name__}: {exc}")
        else:
            res = _allow()
    sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
