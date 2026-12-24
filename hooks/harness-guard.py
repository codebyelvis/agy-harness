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
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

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
    (".gemini", "config", "skills", "openspec-superpower-change", "scripts", "autoloop_ctl.py"),
    (".gemini", "antigravity-cli", "skills", "openspec-superpower-change", "scripts", "autoloop_ctl.py"),
    (".codex", "skills", "openspec-superpower-change", "scripts", "autoloop_ctl.py"),
    (".pi", "agent", "skills", "openspec-superpower-change", "scripts", "autoloop_ctl.py"),
    (".agents", "skills", "openspec-superpower-change", "scripts", "autoloop_ctl.py"),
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
                return False
            return False
        if git_marker.is_dir():
            return _path_has_marker(cur, markers)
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


def _check_single_write_path(resolved: Path, cwd: str, policy: dict[str, Any], home: Path) -> dict[str, str] | None:
    _, _, protected_dirs = _autoloop_protected_roots()
    for pdir in protected_dirs:
        if resolved == pdir or pdir in resolved.parents:
            return _deny(
                f"Blocked by harness-guard: direct modification of protected autoloop state ({resolved}) is prohibited; "
                "use the governed `autoloop_ctl.py` workflow (`update-scope` / `record-approval`)."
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
        if redirect_raw:
            redirect_real = Path(os.path.realpath(str(_expand_path(redirect_raw, home))))
            if resolved == redirect_real or redirect_real in resolved.parents:
                continue
        basenames = frozenset(
            str(x).lower() for x in (repo_rule.get("forbidden_basenames") or DEFAULT_FORBIDDEN_BASENAMES)
        )
        subdirs = frozenset(
            str(x).lower() for x in (repo_rule.get("forbidden_docs_subdirs") or DEFAULT_FORBIDDEN_DOCS_SUBDIRS)
        )
        raw_fdirs = repo_rule.get("forbidden_dirs")
        fdirs = DEFAULT_FORBIDDEN_DIRS if raw_fdirs is None else frozenset(str(x).lower() for x in raw_fdirs)
        if not _is_forbidden_process_doc(resolved, basenames, subdirs, fdirs):
            continue
        if _path_has_marker(resolved, markers) or _git_common_dir_has_marker(resolved, markers):
            redirect = redirect_raw or "an external workbench directory"
            repo_name = str(repo_rule.get("name") or markers[0])
            return _deny(
                f"Blocked by harness-guard: writing AI rule/process docs into protected repo `{repo_name}` ({resolved}) is prohibited. "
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
    for raw_target in raw_targets:
        p = _expand_path(raw_target, home)
        if not p.is_absolute() and cwd:
            p = _expand_path(cwd, home) / p
        resolved = Path(os.path.realpath(str(p)))
        denied = _check_single_write_path(resolved, cwd, policy, home)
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


def _is_safe_python_scope_cmd(rest: list[str], home: Path | None = None, base_dir: Path | None = None) -> bool:
    """Default-deny allowlist: only known safe flags + trusted `autoloop_ctl.py` or read-only `-m json.tool <infile>`."""
    idx = 0
    while idx < len(rest) and rest[idx] in SAFE_PYTHON_FLAGS:
        idx += 1
    rem = rest[idx:]
    if not rem:
        return False
    if _is_safe_python_json_tool(rem):
        return True
    first = rem[0]
    if first.startswith("-"):
        return False
    return _is_trusted_autoloop_ctl(first, home or _resolve_home(), base_dir)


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


def _check_scope_locks_shell(cmd_text: str, cwd: str = "") -> dict[str, str] | None:
    home = _resolve_home()
    state_real, runtime_real, protected_dirs = _autoloop_protected_roots()
    cur_dir: Path | None = None
    old_dir: Path | None = None
    dir_stack: list[Path] = []
    cwd_in_protected = False
    if cwd and cwd.strip():
        cur_dir = Path(os.path.realpath(str(_expand_path(cwd, home))))
        cwd_in_protected = _path_hits_protected_autoloop(cur_dir, state_real, runtime_real, protected_dirs)
    markers = (
        "scope-locks",
        "approvals",
        "_derived_registry",
        "AUTOLOOP_STATE_ROOT",
        "governed-cli-autoloop",
        str(state_real),
        str(runtime_real),
        *(str(d) for d in protected_dirs),
    )
    may_mutate_ancestor = bool(re.search(r"\b(?:rm|mv|rmdir|cp)\b", cmd_text))
    if not cwd_in_protected and not may_mutate_ancestor and not any(m and m in cmd_text for m in markers):
        return None

    deny_msg = (
        "Blocked by harness-guard: direct shell tampering, relocation, or deletion of protected autoloop state "
        "(`scope-locks/` or `approvals/`) is prohibited; use the governed `autoloop_ctl.py` workflow."
    )

    lexer = shlex.shlex(cmd_text, posix=True, punctuation_chars=";|&()\n<>")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        tokens = list(lexer)
    except ValueError:
        if cwd_in_protected or any(m and m in cmd_text for m in markers):
            return _deny(deny_msg)
        return None

    segments: list[tuple[str, list[str]]] = []
    cur: list[str] = []
    prev_sep = ""
    for tok in tokens:
        if tok in SHELL_SEPARATORS or (tok and set(tok) <= set(";|&()\n")):
            if cur:
                segments.append((prev_sep, cur))
                cur = []
            prev_sep = tok
        else:
            cur.append(tok)
    if cur:
        segments.append((prev_sep, cur))

    pipe_tainted = False
    cd_tainted = cwd_in_protected
    for sep, seg in segments:
        if sep != "|":
            pipe_tainted = False

        cmd_tokens: list[str] = []
        i = 0
        while i < len(seg):
            tok = seg[i]
            if "`" in tok and (
                cd_tainted or _token_targets_protected_autoloop(tok, state_real, runtime_real, protected_dirs, cur_dir)
            ):
                return _deny(deny_msg)
            if tok in REDIRECT_OPS:
                if i + 1 < len(seg):
                    nxt = seg[i + 1]
                    if (
                        cd_tainted and not _expand_path(nxt, home).is_absolute()
                    ) or _token_targets_protected_autoloop(nxt, state_real, runtime_real, protected_dirs, cur_dir):
                        return _deny(deny_msg)
                    i += 2
                    continue
                i += 1
                continue
            if tok.endswith((">", ">>")) and tok[:-1].isdigit():
                if i + 1 < len(seg):
                    nxt = seg[i + 1]
                    if (
                        cd_tainted and not _expand_path(nxt, home).is_absolute()
                    ) or _token_targets_protected_autoloop(nxt, state_real, runtime_real, protected_dirs, cur_dir):
                        return _deny(deny_msg)
                    i += 2
                    continue
                i += 1
                continue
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
            or (seg_dir is not None and _path_hits_protected_autoloop(seg_dir, state_real, runtime_real, protected_dirs))
            or any(_token_targets_protected_autoloop(d, state_real, runtime_real, protected_dirs, cur_dir) for d in chdir_targets)
        )
        all_seg_tokens = [*seg, *([raw_exe] if raw_exe else []), *rest]
        seg_touches = seg_cd_tainted or any(
            _token_targets_protected_autoloop(t, state_real, runtime_real, protected_dirs, seg_dir) for t in all_seg_tokens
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
                    _path_hits_protected_autoloop(resolved_cd, state_real, runtime_real, protected_dirs)
                    or (target_dir and _token_targets_protected_autoloop(target_dir, state_real, runtime_real, protected_dirs, prev_dir))
                )
            else:
                cd_tainted = bool(
                    cd_tainted
                    or (target_dir and _token_targets_protected_autoloop(target_dir, state_real, runtime_real, protected_dirs, prev_dir))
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
                        _path_hits_protected_autoloop(resolved_cd, state_real, runtime_real, protected_dirs)
                        or _token_targets_protected_autoloop(target_dir, state_real, runtime_real, protected_dirs, prev_dir)
                    )
                else:
                    if resolved_cd is not None and suppress_cd:
                        dir_stack.append(resolved_cd)
                    cd_tainted = bool(
                        cd_tainted
                        or _token_targets_protected_autoloop(target_dir, state_real, runtime_real, protected_dirs, prev_dir)
                    )
            elif rot_arg:
                if not suppress_cd:
                    cd_tainted = bool(
                        cd_tainted
                        or any(_path_hits_protected_autoloop(p, state_real, runtime_real, protected_dirs) for p in dir_stack)
                    )
            elif not suppress_cd and dir_stack:
                top = dir_stack.pop()
                if prev_dir is not None:
                    dir_stack.append(prev_dir)
                    old_dir = prev_dir
                cur_dir = top
                cd_tainted = _path_hits_protected_autoloop(top, state_real, runtime_real, protected_dirs)
            continue

        if exe_name == "popd":
            suppress_cd = "-n" in rest
            idx_arg = next((a for a in rest if re.fullmatch(r"[+-]\d+", a)), "")
            if idx_arg and idx_arg != "+0":
                if not suppress_cd:
                    cd_tainted = bool(
                        cd_tainted
                        or any(_path_hits_protected_autoloop(p, state_real, runtime_real, protected_dirs) for p in dir_stack)
                    )
            elif dir_stack:
                popped = dir_stack.pop()
                if not suppress_cd:
                    if cur_dir is not None:
                        old_dir = cur_dir
                    cur_dir = popped
                    cd_tainted = _path_hits_protected_autoloop(popped, state_real, runtime_real, protected_dirs)
            continue

        if exe_name in AUTOLOOP_ANCESTOR_MUTATE_EXES:
            for operand in _extract_destructive_operands(exe_name, rest):
                resolved_op = _resolve_shell_path(operand, seg_dir, home, runtime_real)
                if resolved_op is not None and (
                    _path_is_autoloop_ancestor(resolved_op, state_real, runtime_real)
                    or _path_hits_protected_autoloop(resolved_op, state_real, runtime_real, protected_dirs)
                ):
                    return _deny(deny_msg)
            if exe_name == "mv":
                for dest_op in _extract_mv_destinations(rest):
                    resolved_dest = _resolve_shell_path(dest_op, seg_dir, home, runtime_real)
                    if resolved_dest is not None and _path_hits_protected_autoloop(
                        resolved_dest, state_real, runtime_real, protected_dirs
                    ):
                        return _deny(deny_msg)

        if exe_name == "cp":
            def _cp_dest_is_locked(dest: str) -> bool:
                if _token_targets_protected_autoloop(dest, state_real, runtime_real, protected_dirs, seg_dir):
                    return True
                resolved_dest = _resolve_shell_path(dest, seg_dir, home, runtime_real)
                if resolved_dest is not None and _path_hits_protected_autoloop(
                    resolved_dest, state_real, runtime_real, protected_dirs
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
                and _path_hits_protected_autoloop(rp, state_real, runtime_real, protected_dirs)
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


def check_shell_command(args: dict[str, Any], cwd: str, policy: dict[str, Any]) -> dict[str, str]:
    cmd_text = None
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            cmd_text = val.strip()
            break
    if not cmd_text:
        return _allow()

    eff_cwd = str(args.get("Cwd") or args.get("cwd") or cwd or "")
    lock_verdict = _check_scope_locks_shell(cmd_text, eff_cwd)
    if lock_verdict is not None:
        return lock_verdict

    home = _resolve_home()
    wb_cfg = _parse_workbench_cfg(policy, home)
    build_rules = [
        r for r in (policy.get("required_build_tools") or []) if isinstance(r, dict) and r.get("enabled", True) is not False
    ]
    blocked_rules = [
        r for r in (policy.get("blocked_commands") or []) if isinstance(r, dict) and r.get("enabled", True) is not False
    ]

    for seg in _split_shell_segments(cmd_text):
        env_vars, exe, rest, _ = _unwrap_command(seg)
        if not exe:
            continue

        exe_name = Path(exe).name
        exe_expanded = str(_expand_path(exe, home))

        for rule in build_rules:
            bare_exe = str(rule.get("bare_exe") or "").strip()
            req_bin_raw = str(rule.get("required_bin") or "").strip()
            req_bin = str(_expand_path(req_bin_raw, home)) if req_bin_raw else ""
            req_flags = [str(f) for f in (rule.get("required_flags") or []) if str(f).strip()]
            bypass_env = str(rule.get("bypass_env") or "").strip()
            hint = str(rule.get("hint") or req_bin_raw or bare_exe)
            bypassed = bool(bypass_env and (env_vars.get(bypass_env) == "1" or os.environ.get(bypass_env) == "1"))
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

        if wb_cfg and exe_name.lower() in OBSIDIAN_CLI_BINS:
            denied = _check_obsidian_cli_cross_write(rest, eff_cwd, wb_cfg, env_vars, home)
            if denied is not None:
                return denied

    return _allow()


def evaluate(raw: str, policy: dict[str, Any] | None = None) -> dict[str, str]:
    if os.environ.get("AGY_READONLY_REVIEW", "0") == "1":
        return _allow()
    if os.environ.get("HARNESS_GUARD_BYPASS", "0") == "1":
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
    except Exception:
        res = _allow()
    sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
