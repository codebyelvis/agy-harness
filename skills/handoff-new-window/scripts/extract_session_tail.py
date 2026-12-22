#!/usr/bin/env python3
"""Stream-parse and denoise raw CLI/App session JSONL transcripts for fast handoff takeover.

Author: elvis
"""
from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any

USER_REQUEST_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
STRIP_XML_BLOCKS_RE = re.compile(
    r"<(?:SYSTEM_MESSAGE|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?"
    r"</(?:SYSTEM_MESSAGE|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>",
    re.DOTALL,
)
AGENTS_INJECT_RE = re.compile(
    r"^\s*#\s*AGENTS\.md\s+instructions\s+for\b|<INSTRUCTIONS>",
    re.IGNORECASE,
)
QUOTA_ERROR_RE = re.compile(
    r"resource has been exhausted|resource_exhausted|quota|rate limit|\b429\b",
    re.IGNORECASE,
)
IMAGE_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp|gif|bmp)$", re.IGNORECASE)
FULL_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
CODEX_UUID_SUFFIX_RE = re.compile(
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)
AGY_ERR_RESULT_RE = re.compile(
    r"(?:^|\n)\s*(?:encountered error\b|error:|traceback\b|permissionerror:|filenotfounderror:|blocked\b|"
    r"denied\b|failed\b|no match found|target content not found|could not find)|"
    r"command exited with code\s+(?!0\b)\d+",
    re.IGNORECASE,
)
APPLY_PATCH_PATH_RE = re.compile(
    r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$|^\*\*\*\s+Move\s+to:\s*(.+?)\s*$",
    re.MULTILINE,
)
GLOBAL_AGENT_DIR_MARKERS = ("/.gemini/", "/.codex/", "/.agents/", "/.pi/", "/.claude/")
SECRET_REDACT_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
)

READ_TOOLS = frozenset({"read", "read_file", "view_file"})
WRITE_TOOLS = frozenset(
    {
        "edit",
        "write",
        "edit_file",
        "write_file",
        "multi_edit",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
PATH_ARG_KEYS = ("path", "Path", "AbsolutePath", "TargetFile", "file_path", "target_file")
RAW_TURN_CHAR_CAP = 24000
DEFAULT_TURN1_FLOOR = 2200
MAX_OBSERVED_COMMANDS = 8


class AmbiguousSessionError(FileNotFoundError):
    """Raised when a session reference matches multiple distinct physical files."""

    def __init__(self, ref: str, candidates: list[Path]) -> None:
        self.ref = ref
        self.candidates = candidates
        lines = "\n".join(f"  - {p}" for p in candidates)
        super().__init__(
            f"Ambiguous session ref '{ref}' matched {len(candidates)} distinct files:\n{lines}"
        )


def encode_pi_claude_cwd(cwd: Path) -> str:
    """Encode an absolute working directory into Pi/Claude session bucket format."""
    cleaned = str(cwd.resolve()).strip("/")
    return f"--{cleaned.replace('/', '-')}--"


def _is_temp_clipboard_path(raw_path: str) -> bool:
    if not raw_path:
        return False
    lower = raw_path.lower()
    if "/var/folders/" in lower or "/tmp/clipboard" in lower or "pi-clipboard-" in lower:
        return True
    if lower.startswith("/tmp/") and IMAGE_EXT_RE.search(lower):
        return True
    return False


def _clean_user_text(raw_text: str) -> str:
    stripped = STRIP_XML_BLOCKS_RE.sub("", raw_text)
    req_match = USER_REQUEST_RE.search(stripped)
    if req_match:
        stripped = req_match.group(1)
    cleaned = re.sub(r"\n{3,}", "\n\n", stripped).strip()
    if not cleaned:
        return ""
    if AGENTS_INJECT_RE.search(cleaned[:240]):
        return ""
    return cleaned


def _redact_secrets(text: str) -> str:
    out = text
    for pat in SECRET_REDACT_PATTERNS:
        if pat.groups:
            out = pat.sub(lambda m: f"{m.group(1)}[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def _clip_text(text: str, limit: int, *, show_count: bool = False) -> str:
    text = text.strip()
    if limit <= 0 or len(text) <= limit:
        return text
    if limit < 80:
        return text[:limit]
    omitted_guess = len(text) - limit
    marker = f"\n...[truncated {omitted_guess} chars]...\n" if show_count else "\n...[truncated]...\n"
    if len(marker) >= limit - 20:
        marker = "\n...[truncated]...\n"
    avail = limit - len(marker)
    head_len = int(avail * 0.55)
    tail_len = avail - head_len
    if show_count:
        exact_omitted = max(0, len(text) - head_len - tail_len)
        marker = f"\n...[truncated {exact_omitted} chars]...\n"
        if len(marker) < limit - 20:
            avail = limit - len(marker)
            head_len = int(avail * 0.55)
            tail_len = avail - head_len
    return f"{text[:head_len]}{marker}{text[-tail_len:]}"


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _unwrap_json_str(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            decoded = json.loads(s)
            if isinstance(decoded, str) and decoded.strip():
                return decoded.strip()
        except Exception:
            pass
    return s


def _extract_path_arg(arguments: Any) -> str | None:
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except Exception:
            return None
    if not isinstance(arguments, dict):
        return None
    for key in PATH_ARG_KEYS:
        unwrapped = _unwrap_json_str(arguments.get(key))
        if unwrapped:
            return unwrapped
    return None


def _summarize_command(raw_input: Any) -> str:
    text = ""
    if isinstance(raw_input, str):
        text = raw_input
    elif isinstance(raw_input, dict):
        for key in ("cmd", "command", "input"):
            val = _unwrap_json_str(raw_input.get(key))
            if val:
                text = val
                break
        if not text:
            text = json.dumps(raw_input, ensure_ascii=False)
    if not text:
        return ""
    # Extract inner cmd string from Codex exec wrapper JS when present.
    cmd_match = re.search(r'cmd\s*:\s*("([^"\\]|\\.)*")', text)
    if cmd_match:
        try:
            text = json.loads(cmd_match.group(1))
        except Exception:
            pass
    one_line = _redact_secrets(re.sub(r"\s+", " ", text).strip())
    return _clip_text(one_line, 160)


def _dedup_by_inode(paths: list[Path]) -> list[Path]:
    seen: set[tuple[int, int]] = set()
    unique: list[Path] = []
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            continue
        key = (st.st_dev, st.st_ino)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _agy_brain_roots(home: Path) -> list[Path]:
    candidates = [
        home / ".gemini" / "antigravity" / "brain",
        home / ".gemini" / "antigravity-cli" / "brain",
        home / ".gemini" / "antigravity-ide" / "brain",
    ]
    return _dedup_by_inode([p for p in candidates if p.is_dir()])


def _codex_session_roots(home: Path) -> list[Path]:
    candidates: list[Path] = []
    codex_home = os.environ.get("CODEX_HOME", "").strip()
    if codex_home:
        candidates.append(Path(codex_home).expanduser() / "sessions")
    candidates.append(home / ".codex" / "sessions")
    candidates.append(home / ".codex-shared-history" / "sessions")
    candidates.append(home / ".codex-shared" / "sessions")
    for acct in sorted(home.glob(".codex-account-*")):
        if acct.is_dir():
            candidates.append(acct / "sessions")
    return _dedup_by_inode([p for p in candidates if p.is_dir()])


def _pick_or_raise(ref: str, hits: list[Path], *, strict_full_uuid: bool) -> Path | None:
    deduped = _dedup_by_inode([p for p in hits if p.is_file()])
    if not deduped:
        return None
    resolved_unique: dict[tuple[int, int], Path] = {}
    for p in deduped:
        try:
            st = p.stat()
            resolved_unique.setdefault((st.st_dev, st.st_ino), p)
        except OSError:
            continue
    final_hits = list(resolved_unique.values())
    if not final_hits:
        return None
    final_hits.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    if strict_full_uuid and len(final_hits) > 1:
        raise AmbiguousSessionError(ref, final_hits)
    return final_hits[0].resolve()


def _infer_session_id_from_path(session_path: Path) -> str:
    if (
        session_path.name == "transcript.jsonl"
        and len(session_path.parts) >= 4
        and session_path.parent.name == "logs"
        and session_path.parent.parent.name == ".system_generated"
    ):
        return session_path.parent.parent.parent.name
    m = CODEX_UUID_SUFFIX_RE.search(session_path.stem)
    if m and session_path.stem.startswith("rollout-"):
        return m.group(1)
    return session_path.stem


def resolve_session_file(
    session_ref: str,
    cwd: str | Path | None = None,
    search_dirs: list[str | Path] | None = None,
    source: str = "auto",
    home_dir: Path | None = None,
) -> Path:
    """Lazily resolve a session ID or path to a concrete JSONL file with inode deduplication."""
    ref = session_ref.strip()
    direct = Path(ref).expanduser()
    if direct.is_file():
        return direct.resolve()

    is_full_uuid = bool(FULL_UUID_RE.fullmatch(ref))
    resolved_cwd = Path(cwd).expanduser().resolve() if cwd else Path(os.getcwd()).resolve()
    encoded = encode_pi_claude_cwd(resolved_cwd)
    home = (home_dir or Path.home()).resolve()

    # 1. Explicit search dirs
    if search_dirs:
        custom_hits: list[Path] = []
        for raw_dir in search_dirs:
            base = Path(raw_dir).expanduser()
            if not base.is_dir():
                continue
            for pattern in (f"*{ref}*.jsonl", f"*/*{ref}*.jsonl"):
                custom_hits.extend(p for p in base.glob(pattern) if p.is_file())
        picked = _pick_or_raise(ref, custom_hits, strict_full_uuid=is_full_uuid)
        if picked is not None:
            return picked

    # 2. Pi
    if source in ("auto", "pi"):
        pi_root = home / ".pi" / "agent" / "sessions"
        if pi_root.is_dir():
            pi_exact_dir = pi_root / encoded
            if pi_exact_dir.is_dir():
                picked = _pick_or_raise(
                    ref,
                    [p for p in pi_exact_dir.glob(f"*{ref}*.jsonl") if p.is_file()],
                    strict_full_uuid=is_full_uuid,
                )
                if picked is not None:
                    return picked
            picked = _pick_or_raise(
                ref,
                [p for p in pi_root.glob(f"*/*{ref}*.jsonl") if p.is_file()],
                strict_full_uuid=is_full_uuid,
            )
            if picked is not None:
                return picked

    # 3. Claude
    if source in ("auto", "claude"):
        claude_root = home / ".claude" / "projects"
        if claude_root.is_dir():
            claude_exact_dir = claude_root / encoded
            if claude_exact_dir.is_dir():
                picked = _pick_or_raise(
                    ref,
                    [p for p in claude_exact_dir.glob(f"*{ref}*.jsonl") if p.is_file()],
                    strict_full_uuid=is_full_uuid,
                )
                if picked is not None:
                    return picked
            picked = _pick_or_raise(
                ref,
                [p for p in claude_root.glob(f"*/*{ref}*.jsonl") if p.is_file()],
                strict_full_uuid=is_full_uuid,
            )
            if picked is not None:
                return picked

    # 4. AGY (App -> CLI -> IDE)
    if source in ("auto", "agy"):
        agy_roots = _agy_brain_roots(home)
        if agy_roots:
            exact_hits: list[Path] = []
            for root in agy_roots:
                exact_transcript = root / ref / ".system_generated" / "logs" / "transcript.jsonl"
                if exact_transcript.is_file():
                    exact_hits.append(exact_transcript)
            picked = _pick_or_raise(ref, exact_hits, strict_full_uuid=is_full_uuid)
            if picked is not None:
                return picked

            prefix_hits: list[Path] = []
            for root in agy_roots:
                prefix_hits.extend(
                    p
                    for p in root.glob(f"*{ref}*/.system_generated/logs/transcript.jsonl")
                    if p.is_file()
                )
            picked = _pick_or_raise(ref, prefix_hits, strict_full_uuid=is_full_uuid)
            if picked is not None:
                return picked

    # 5. Codex (explicit --source codex, or lazy full-UUID fallback under --source auto)
    if source == "codex" or (source == "auto" and is_full_uuid):
        codex_roots = _codex_session_roots(home)
        if codex_roots:
            codex_hits: list[Path] = []
            for root in codex_roots:
                for pat in (f"*/*/*/*{ref}*.jsonl", f"*{ref}*.jsonl"):
                    codex_hits.extend(p for p in root.glob(pat) if p.is_file())
            picked = _pick_or_raise(ref, codex_hits, strict_full_uuid=is_full_uuid)
            if picked is not None:
                return picked

    raise FileNotFoundError(
        f"Session file not found for ref '{ref}' (source={source}, cwd={resolved_cwd})"
    )


def _is_agy_error_result(status: str, content: Any) -> bool:
    if status and status.upper() not in ("DONE", "OK", "SUCCESS"):
        return True
    if not isinstance(content, str):
        return False
    head = content[:1500]
    return bool(AGY_ERR_RESULT_RE.search(head))


def _extract_apply_patch_paths(raw_input: Any) -> list[str]:
    text = ""
    if isinstance(raw_input, str):
        text = raw_input
        if text.lstrip().startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    for key in ("patch", "input", "content", "cmd", "command"):
                        val = parsed.get(key)
                        if isinstance(val, str) and "*** " in val:
                            text = val
                            break
            except Exception:
                pass
    elif isinstance(raw_input, dict):
        for key in ("patch", "input", "content", "cmd", "command"):
            val = raw_input.get(key)
            if isinstance(val, str) and "*** " in val:
                text = val
                break
    paths: list[str] = []
    for m in APPLY_PATCH_PATH_RE.finditer(text):
        p = (m.group(1) or m.group(2) or "").strip()
        if p and p != "/dev/null":
            _append_unique(paths, p)
    return paths


def _record_path_observation(
    tname: str,
    arg_path: str | None,
    *,
    inspected_paths: list[str],
    clipboard_counter: list[int],
) -> None:
    if not arg_path:
        return
    if tname.lower() in READ_TOOLS:
        if _is_temp_clipboard_path(arg_path):
            clipboard_counter[0] += 1
        else:
            _append_unique(inspected_paths, arg_path)


def _extract_text_and_tools_from_blocks(
    content: Any,
    inspected_paths: list[str],
    clipboard_counter: list[int],
    pending_writes: dict[str, str],
    attempted_writes: list[str],
    observed_writes: list[str] | None = None,
) -> tuple[str, bool]:
    """Return (visible_text, has_tool_call) while dropping images, thinking, and signatures."""
    if isinstance(content, str):
        return content, False
    if not isinstance(content, list):
        return "", False

    text_parts: list[str] = []
    has_tool_call = False
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype in ("text", "output_text", "input_text"):
            text_val = block.get("text")
            if isinstance(text_val, str) and text_val:
                text_parts.append(text_val)
        elif btype == "tool_result":
            # Claude Code embeds tool_result blocks inside role="user" messages.
            cid = str(block.get("tool_use_id") or block.get("toolCallId") or "")
            if cid and cid in pending_writes:
                wpath = pending_writes.pop(cid)
                is_err = bool(block.get("is_error") or block.get("isError"))
                if not is_err and block.get("content") is not None:
                    if _output_indicates_error(block.get("content")):
                        is_err = True
                if is_err or observed_writes is None:
                    _append_unique(attempted_writes, wpath)
                else:
                    _append_unique(observed_writes, wpath)
        elif btype in ("toolCall", "tool_use", "function_call"):
            has_tool_call = True
            tname = str(block.get("name") or "").lower()
            arg_path = _extract_path_arg(block.get("arguments") or block.get("input"))
            if arg_path:
                if tname in WRITE_TOOLS:
                    call_id = str(block.get("id") or block.get("call_id") or "")
                    if call_id:
                        pending_writes[call_id] = arg_path
                    else:
                        _append_unique(attempted_writes, arg_path)
                else:
                    _record_path_observation(
                        tname, arg_path, inspected_paths=inspected_paths, clipboard_counter=clipboard_counter
                    )
        # Drop thinking, thoughtSignature, textSignature, image, toolResult payloads.
    return "\n".join(text_parts), has_tool_call


def _process_pi_nested_calls(
    msg: dict[str, Any],
    *,
    observed_writes: list[str],
    attempted_writes: list[str],
    inspected_paths: list[str],
    clipboard_counter: list[int],
) -> None:
    nested = msg.get("nestedCalls")
    calls = nested.get("calls") if isinstance(nested, dict) else None
    if not isinstance(calls, list):
        details = msg.get("details")
        calls = details.get("calls") if isinstance(details, dict) else None
    if not isinstance(calls, list):
        return
    for call in calls:
        if not isinstance(call, dict):
            continue
        tname = str(call.get("name") or "")
        arg_path = _extract_path_arg(call.get("arguments") or call.get("args"))
        if not arg_path:
            continue
        if tname in WRITE_TOOLS:
            if str(call.get("status") or "").lower() == "ok":
                _append_unique(observed_writes, arg_path)
            else:
                _append_unique(attempted_writes, arg_path)
        else:
            _record_path_observation(
                tname, arg_path, inspected_paths=inspected_paths, clipboard_counter=clipboard_counter
            )


def _output_indicates_error(output: Any) -> bool:
    if isinstance(output, dict):
        if output.get("is_error") or output.get("error"):
            return True
    text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
    return bool(AGY_ERR_RESULT_RE.search(text[:1500]))


def extract_session_summary(
    session_path: Path,
    *,
    tail_turns: int = 3,
) -> dict[str, Any]:
    """Stream-parse a session JSONL file with deferred clipping and evidence grading."""
    session_id = _infer_session_id_from_path(session_path)
    session_cwd = ""
    last_timestamp = ""
    last_model = ""
    terminal_status = "unknown"
    quota_exhausted = False
    error_summary = ""
    latest_checkpoint = ""

    user_prompts: list[str] = []
    assistant_turns: list[str] = []
    inspected_paths: list[str] = []
    observed_modified_paths: list[str] = []
    attempted_modified_paths: list[str] = []
    observed_commands: list[str] = []
    clipboard_counter = [0]

    # Pending tool-call trackers for write confirmation
    pending_writes_by_id: dict[str, str] = {}
    pending_patch_writes_by_id: dict[str, list[str]] = {}
    agy_pending_calls: deque[tuple[str, str | None]] = deque()

    last_user_prompt: str | None = None
    last_user_resolved = False
    last_recorded_user_norm = ""
    skipped_corrupt_lines = 0

    def record_user(raw_text: str) -> None:
        nonlocal last_user_prompt, last_user_resolved, last_recorded_user_norm
        cleaned = _clean_user_text(raw_text)
        if not cleaned:
            return
        norm = re.sub(r"\s+", " ", cleaned).strip()
        if norm == last_recorded_user_norm:
            return
        last_recorded_user_norm = norm
        user_prompts.append(_clip_text(_redact_secrets(cleaned), 800))
        last_user_prompt = _redact_secrets(cleaned)
        last_user_resolved = False

    def record_assistant(
        visible_text: str,
        stop_reason: str | None,
        err_msg: str | None,
        *,
        is_progress: bool = False,
        mark_resolved: bool = True,
    ) -> None:
        nonlocal terminal_status, quota_exhausted, error_summary, last_user_resolved
        if stop_reason == "error" or err_msg:
            raw_err = str(err_msg or stop_reason or "error")
            error_summary = _clip_text(_redact_secrets(re.sub(r"\s+", " ", raw_err)), 280)
            terminal_status = f"error: {error_summary}"
            last_user_resolved = False
            if QUOTA_ERROR_RE.search(raw_err):
                quota_exhausted = True
            return

        cleaned = visible_text.strip()
        if is_progress:
            last_user_resolved = False
        if cleaned:
            assistant_turns.append(_clip_text(cleaned, RAW_TURN_CHAR_CAP, show_count=True))
            if not is_progress and mark_resolved:
                last_user_resolved = True
                error_summary = ""
                quota_exhausted = False
                terminal_status = stop_reason or "stop"
            elif stop_reason:
                terminal_status = stop_reason
        elif stop_reason:
            terminal_status = stop_reason

    with session_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                skipped_corrupt_lines += 1
                continue
            if not isinstance(obj, dict):
                continue

            ts = obj.get("timestamp") or obj.get("created_at")
            if isinstance(ts, str) and ts:
                last_timestamp = ts

            rec_type = obj.get("type")

            # Pi session header
            if rec_type == "session":
                session_id = str(obj.get("id") or session_id)
                session_cwd = str(obj.get("cwd") or session_cwd)
                continue

            # Codex session metadata & turn context
            if rec_type == "session_meta" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                session_id = str(payload.get("session_id") or payload.get("id") or session_id)
                session_cwd = str(payload.get("cwd") or session_cwd)
                continue

            if rec_type == "turn_context" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                if payload.get("cwd"):
                    session_cwd = str(payload.get("cwd"))
                if payload.get("model"):
                    last_model = str(payload.get("model"))
                continue

            if rec_type == "model_change":
                provider = str(obj.get("provider") or "").strip()
                model_id = str(obj.get("modelId") or "").strip()
                combined = "/".join(part for part in (provider, model_id) if part)
                if combined:
                    last_model = combined
                continue

            # Pi / Claude nested message record
            if rec_type in ("message", "user", "assistant") and isinstance(obj.get("message"), dict):
                if obj.get("cwd") and not session_cwd:
                    session_cwd = str(obj.get("cwd"))
                msg = obj["message"]
                role = msg.get("role")
                if role == "system":
                    continue
                if role in ("toolResult", "tool"):
                    cid = str(msg.get("toolCallId") or msg.get("tool_call_id") or "")
                    if cid and cid in pending_writes_by_id:
                        wpath = pending_writes_by_id.pop(cid)
                        if bool(msg.get("isError") or msg.get("is_error")):
                            _append_unique(attempted_modified_paths, wpath)
                        else:
                            _append_unique(observed_modified_paths, wpath)
                    _process_pi_nested_calls(
                        msg,
                        observed_writes=observed_modified_paths,
                        attempted_writes=attempted_modified_paths,
                        inspected_paths=inspected_paths,
                        clipboard_counter=clipboard_counter,
                    )
                    continue
                if msg.get("model"):
                    last_model = str(msg.get("model"))
                if role == "user":
                    text, _ = _extract_text_and_tools_from_blocks(
                        msg.get("content"),
                        inspected_paths,
                        clipboard_counter,
                        pending_writes_by_id,
                        attempted_modified_paths,
                        observed_writes=observed_modified_paths,
                    )
                    record_user(text)
                elif role == "assistant":
                    text, has_tc = _extract_text_and_tools_from_blocks(
                        msg.get("content"),
                        inspected_paths,
                        clipboard_counter,
                        pending_writes_by_id,
                        attempted_modified_paths,
                        observed_writes=observed_modified_paths,
                    )
                    stop_r = msg.get("stopReason") if "stopReason" in msg else msg.get("stop_reason")
                    has_null_stop_reason = "stop_reason" in msg and msg.get("stop_reason") is None
                    is_prog = has_tc or stop_r in ("toolUse", "tool_use") or has_null_stop_reason
                    record_assistant(
                        text,
                        stop_r,
                        msg.get("errorMessage"),
                        is_progress=is_prog,
                        mark_resolved=not is_prog,
                    )
                continue

            # AGY transcript format
            if rec_type == "USER_INPUT":
                for tname, wpath in agy_pending_calls:
                    if tname in WRITE_TOOLS and wpath:
                        _append_unique(attempted_modified_paths, wpath)
                agy_pending_calls.clear()
                record_user(str(obj.get("content") or ""))
                continue

            if rec_type == "CHECKPOINT":
                ck = str(obj.get("content") or "").strip()
                if ck:
                    latest_checkpoint = _clip_text(ck, 2000, show_count=True)
                continue

            if rec_type == "ERROR_MESSAGE":
                raw_err = str(obj.get("error") or obj.get("content") or "ERROR_MESSAGE")
                record_assistant("", "error", raw_err)
                continue

            if rec_type == "PLANNER_RESPONSE":
                if obj.get("model"):
                    last_model = str(obj.get("model"))
                tcalls = obj.get("tool_calls") or []
                has_tc = False
                for call in tcalls:
                    if not isinstance(call, dict):
                        continue
                    has_tc = True
                    tname = str(call.get("name") or "").lower()
                    arg_obj = call.get("args") if call.get("args") is not None else call.get("arguments")
                    arg_path = _extract_path_arg(arg_obj)
                    if tname in WRITE_TOOLS:
                        agy_pending_calls.append((tname, arg_path))
                    else:
                        agy_pending_calls.append((tname, None))
                        _record_path_observation(
                            tname, arg_path, inspected_paths=inspected_paths, clipboard_counter=clipboard_counter
                        )
                status = str(obj.get("status") or "")
                if status.upper() == "ERROR":
                    record_assistant("", "error", str(obj.get("content") or "ERROR"))
                else:
                    record_assistant(
                        str(obj.get("content") or ""),
                        "toolUse" if has_tc else "stop",
                        None,
                        is_progress=has_tc,
                        mark_resolved=not has_tc,
                    )
                continue

            if rec_type == "GENERIC":
                if agy_pending_calls:
                    tname, wpath = agy_pending_calls.popleft()
                    if tname in WRITE_TOOLS and wpath:
                        g_status = str(obj.get("status") or "")
                        if _is_agy_error_result(g_status, obj.get("content")):
                            _append_unique(attempted_modified_paths, wpath)
                        else:
                            _append_unique(observed_modified_paths, wpath)
                continue

            # Codex response_item / event_msg
            if rec_type == "response_item" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                ptype = payload.get("type")
                if ptype == "message":
                    role = payload.get("role")
                    if role == "user":
                        text, _ = _extract_text_and_tools_from_blocks(
                            payload.get("content"),
                            inspected_paths,
                            clipboard_counter,
                            pending_writes_by_id,
                            attempted_modified_paths,
                        )
                        record_user(text)
                    elif role == "assistant":
                        text, has_tc = _extract_text_and_tools_from_blocks(
                            payload.get("content"),
                            inspected_paths,
                            clipboard_counter,
                            pending_writes_by_id,
                            attempted_modified_paths,
                        )
                        is_commentary = payload.get("phase") == "commentary"
                        record_assistant(
                            text,
                            "stop",
                            None,
                            is_progress=has_tc or is_commentary,
                            mark_resolved=not (has_tc or is_commentary),
                        )
                elif ptype == "function_call":
                    last_user_resolved = False
                    tname = str(payload.get("name") or "").lower()
                    cid = str(payload.get("call_id") or payload.get("id") or "")
                    if tname == "apply_patch":
                        patch_paths = _extract_apply_patch_paths(payload.get("arguments") or payload.get("input"))
                        if patch_paths:
                            if cid:
                                pending_patch_writes_by_id[cid] = patch_paths
                            else:
                                for pp in patch_paths:
                                    _append_unique(attempted_modified_paths, pp)
                    else:
                        arg_path = _extract_path_arg(payload.get("arguments"))
                        if arg_path:
                            if tname in WRITE_TOOLS:
                                if cid:
                                    pending_writes_by_id[cid] = arg_path
                                else:
                                    _append_unique(attempted_modified_paths, arg_path)
                            else:
                                _record_path_observation(
                                    tname, arg_path, inspected_paths=inspected_paths, clipboard_counter=clipboard_counter
                                )
                elif ptype in ("function_call_output", "custom_tool_call_output"):
                    cid = str(payload.get("call_id") or "")
                    is_err = _output_indicates_error(payload.get("output"))
                    if cid and cid in pending_writes_by_id:
                        wpath = pending_writes_by_id.pop(cid)
                        if is_err:
                            _append_unique(attempted_modified_paths, wpath)
                        else:
                            _append_unique(observed_modified_paths, wpath)
                    if cid and cid in pending_patch_writes_by_id:
                        for wpath in pending_patch_writes_by_id.pop(cid):
                            if is_err:
                                _append_unique(attempted_modified_paths, wpath)
                            else:
                                _append_unique(observed_modified_paths, wpath)
                elif ptype == "custom_tool_call":
                    last_user_resolved = False
                    tname = str(payload.get("name") or "").lower()
                    cid = str(payload.get("call_id") or payload.get("id") or "")
                    raw_in = payload.get("input") or payload.get("arguments")
                    if tname == "apply_patch":
                        patch_paths = _extract_apply_patch_paths(raw_in)
                        if patch_paths:
                            if cid:
                                pending_patch_writes_by_id[cid] = patch_paths
                            else:
                                for pp in patch_paths:
                                    _append_unique(attempted_modified_paths, pp)
                    else:
                        cmd_sum = _summarize_command(raw_in)
                        if cmd_sum:
                            observed_commands.append(cmd_sum)
                            if len(observed_commands) > MAX_OBSERVED_COMMANDS:
                                observed_commands = observed_commands[-MAX_OBSERVED_COMMANDS:]
                continue

            if rec_type == "event_msg" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                ev_type = payload.get("type")
                if ev_type == "user_message":
                    record_user(str(payload.get("message") or ""))
                elif ev_type == "agent_message":
                    msg_txt = str(payload.get("message") or "")
                    if msg_txt.strip():
                        record_assistant(msg_txt, "stop", None, is_progress=True, mark_resolved=False)
                elif ev_type == "task_complete":
                    final_txt = str(payload.get("last_agent_message") or "")
                    if final_txt.strip():
                        if not assistant_turns or assistant_turns[-1].strip() != final_txt.strip():
                            assistant_turns.append(_clip_text(final_txt, RAW_TURN_CHAR_CAP, show_count=True))
                    last_user_resolved = True
                    error_summary = ""
                    quota_exhausted = False
                    terminal_status = "stop"
                elif ev_type in ("turn_aborted", "error"):
                    err_txt = str(payload.get("reason") or payload.get("message") or ev_type)
                    record_assistant("", "error", err_txt)
                continue

            # Generic flat role records
            role = obj.get("role")
            if role == "user":
                text, _ = _extract_text_and_tools_from_blocks(
                    obj.get("content"),
                    inspected_paths,
                    clipboard_counter,
                    pending_writes_by_id,
                    attempted_modified_paths,
                )
                record_user(text)
            elif role == "assistant":
                text, has_tc = _extract_text_and_tools_from_blocks(
                    obj.get("content"),
                    inspected_paths,
                    clipboard_counter,
                    pending_writes_by_id,
                    attempted_modified_paths,
                )
                stop_r = obj.get("stopReason")
                is_prog = has_tc or stop_r in ("toolUse", "tool_use")
                record_assistant(
                    text,
                    stop_r,
                    obj.get("errorMessage"),
                    is_progress=is_prog,
                    mark_resolved=not is_prog,
                )

    # Flush unclosed pending write calls as unconfirmed attempts.
    for wpath in pending_writes_by_id.values():
        _append_unique(attempted_modified_paths, wpath)
    for plist in pending_patch_writes_by_id.values():
        for wpath in plist:
            _append_unique(attempted_modified_paths, wpath)
    for tname, wpath in agy_pending_calls:
        if tname in WRITE_TOOLS and wpath:
            _append_unique(attempted_modified_paths, wpath)

    # Build backward-compatible union of modified paths.
    observed_set = set(observed_modified_paths)
    attempted_only = [p for p in attempted_modified_paths if p not in observed_set]
    modified_paths: list[str] = []
    for p in observed_modified_paths + attempted_only:
        _append_unique(modified_paths, p)

    pending_instruction = (
        _clip_text(last_user_prompt, 900, show_count=True)
        if (last_user_prompt and not last_user_resolved)
        else None
    )

    keep_n = max(0, tail_turns)
    kept_turns = assistant_turns[-keep_n:] if keep_n > 0 else []

    return {
        "session_file": str(session_path),
        "session_file_bytes": session_path.stat().st_size,
        "session_id": session_id,
        "session_cwd": session_cwd,
        "last_timestamp": last_timestamp,
        "last_model": last_model,
        "terminal_status": terminal_status,
        "quota_exhausted": quota_exhausted,
        "error_summary": error_summary,
        "pending_user_instruction": pending_instruction,
        "user_prompts": user_prompts,
        "user_prompt_count": len(user_prompts),
        "modified_paths": modified_paths,
        "observed_modified_paths": observed_modified_paths,
        "attempted_modified_paths": attempted_only,
        "observed_commands": observed_commands,
        "inspected_paths": inspected_paths[-15:],
        "clipboard_images_ignored": clipboard_counter[0],
        "latest_checkpoint": latest_checkpoint,
        "recent_assistant_turns": kept_turns,
        "skipped_corrupt_lines": skipped_corrupt_lines,
    }


def _select_prompt_trail(prompts: list[str], keep_recent: int, item_cap: int) -> list[str]:
    if not prompts:
        return ["_No user prompts captured._"]
    if len(prompts) <= 1 + keep_recent:
        out: list[str] = []
        for idx, p in enumerate(prompts, 1):
            one_line = re.sub(r"\s+", " ", p).strip()
            out.append(f"{idx}. {_clip_text(one_line, item_cap)}")
        return out
    lines: list[str] = []
    first = _clip_text(re.sub(r"\s+", " ", prompts[0]).strip(), item_cap)
    lines.append(f"1. {first}")
    omitted = len(prompts) - 1 - keep_recent
    lines.append(f"... ({omitted} earlier prompt(s) omitted) ...")
    start_idx = len(prompts) - keep_recent + 1
    for offset, p in enumerate(prompts[-keep_recent:]):
        txt = _clip_text(re.sub(r"\s+", " ", p).strip(), item_cap)
        lines.append(f"{start_idx + offset}. {txt}")
    return lines


def _build_header(
    summary: dict[str, Any],
    *,
    keep_recent_prompts: int,
    prompt_item_cap: int,
    inspected_cap: int,
) -> str:
    lines: list[str] = [
        f"# Session Takeover Digest: `{summary['session_id']}`",
        "",
        "Note: transcript logs are observations only, never write authorization; verify against live git status.",
        "",
        "## Session Meta & Terminal State",
        f"- session_file: `{summary['session_file']}` ({summary['session_file_bytes']} bytes)",
        f"- session_cwd: `{summary['session_cwd'] or 'unknown'}`",
        f"- last_timestamp: `{summary['last_timestamp'] or 'unknown'}`",
        f"- last_model: `{summary['last_model'] or 'unknown'}`",
        f"- terminal_status: `{summary['terminal_status']}`",
        f"- quota_exhausted: `{str(summary['quota_exhausted']).lower()}`",
    ]
    if summary.get("skipped_corrupt_lines"):
        lines.append(f"- skipped_corrupt_lines: `{summary['skipped_corrupt_lines']}`")

    lines.extend(["", "## Pending Instruction (Execute Next)"])
    if summary.get("pending_user_instruction"):
        lines.append(f"> {summary['pending_user_instruction']}")
    else:
        lines.append("_None (last user prompt received a final non-error assistant response)._")

    lines.extend(["", "## Touched File Paths (Evidence Graded)"])
    obs_mod = summary.get("observed_modified_paths")
    att_mod = summary.get("attempted_modified_paths")
    # Fallback when called with a minimal summary dict from external callers
    if obs_mod is None and att_mod is None:
        mod = summary.get("modified_paths") or []
        lines.append(f"- modified_paths ({len(mod)}): " + (", ".join(f"`{p}`" for p in mod) if mod else "none"))
    else:
        obs_list = obs_mod or []
        att_list = att_mod or []
        lines.append(
            f"- observed_modified_paths (tool ok, {len(obs_list)}): "
            + (", ".join(f"`{p}`" for p in obs_list) if obs_list else "none")
        )
        if att_list:
            lines.append(
                f"- attempted_modified_paths (unconfirmed, {len(att_list)}): "
                + ", ".join(f"`{p}`" for p in att_list)
            )
    cmds = summary.get("observed_commands") or []
    if cmds:
        lines.append("- observed_commands (exec excerpt, not proof of edit):")
        for cmd in cmds[-5:]:
            lines.append(f"  - `{cmd}`")

    insp = (summary.get("inspected_paths") or [])[-inspected_cap:] if inspected_cap > 0 else []
    lines.append(
        f"- inspected_paths_recent ({len(insp)}): " + (", ".join(f"`{p}`" for p in insp) if insp else "none")
    )
    lines.append(f"- clipboard_images_ignored: `{summary.get('clipboard_images_ignored', 0)}`")

    prompts = summary.get("user_prompts") or []
    total_prompts = summary.get("user_prompt_count", len(prompts))
    lines.extend(["", f"## User Prompt Trail ({total_prompts} total)"])
    lines.extend(_select_prompt_trail(prompts, keep_recent_prompts, prompt_item_cap))
    return "\n".join(lines)


def format_markdown_summary(summary: dict[str, Any], max_chars: int = 6000) -> str:
    """Format extracted session tail into a bounded Markdown digest with tail-first budget."""
    hard_cap = max(200, max_chars) if max_chars > 0 else 0
    turns = list(summary.get("recent_assistant_turns") or [])
    turn1_floor = DEFAULT_TURN1_FLOOR if hard_cap >= 6000 else int(hard_cap * 0.45)

    # Choose the richest header that still preserves Turn -1 floor budget.
    header_profiles = (
        (5, 220, 15),
        (3, 160, 10),
        (2, 120, 6),
        (1, 90, 3),
    )
    header = ""
    for keep_p, cap_p, cap_insp in header_profiles:
        cand = _build_header(
            summary,
            keep_recent_prompts=keep_p,
            prompt_item_cap=cap_p,
            inspected_cap=cap_insp,
        )
        header = cand
        if hard_cap <= 0 or (hard_cap - len(cand) - 48) >= turn1_floor:
            break

    section_head = "\n\n## Recent Assistant Conclusions\n"
    if not turns:
        rendered = header + section_head + "_No non-error assistant replies captured._"
        return _clip_text(rendered, hard_cap, show_count=True) if hard_cap > 0 and len(rendered) > hard_cap else rendered

    base_len = len(header) + len(section_head)
    remaining = (hard_cap - base_len) if hard_cap > 0 else 0

    # Reserve floor for Turn -1 first, then allocate surplus to older turns and checkpoint.
    blocks: list[str] = []
    if hard_cap > 0 and remaining < 120:
        # Extreme small max_chars: shrink header proportionally so Turn -1 survives.
        target_hdr = max(80, hard_cap - max(180, int(hard_cap * 0.45)) - len(section_head))
        header = _clip_text(header, target_hdr)
        base_len = len(header) + len(section_head)
        remaining = max(80, hard_cap - base_len)

    last_raw = turns[-1]
    last_label = "### Turn -1\n"
    if hard_cap > 0:
        last_budget = max(80, remaining - len(last_label))
        clipped_last = _clip_text(last_raw, last_budget, show_count=True)
    else:
        clipped_last = last_raw

    older_turns = turns[:-1]
    if hard_cap > 0 and older_turns:
        # First guarantee Turn -1 gets min(len(last_raw), turn1_floor).
        reserved_for_last = min(len(last_raw), turn1_floor) + len(last_label)
        surplus = max(0, remaining - reserved_for_last)
        selected_older: list[tuple[int, str]] = []
        used_older = 0
        for back_idx in range(1, len(older_turns) + 1):
            label = f"### Turn -{back_idx + 1}\n"
            raw_old = older_turns[-back_idx]
            avail = surplus - used_older - len(label) - 2
            if avail < 120:
                break
            piece = _clip_text(raw_old, min(len(raw_old), avail), show_count=True)
            selected_older.append((back_idx + 1, piece))
            used_older += len(label) + len(piece) + 2
        selected_older.reverse()
        # Any budget not consumed by older turns expands Turn -1.
        last_budget = max(80, remaining - used_older - len(last_label))
        clipped_last = _clip_text(last_raw, last_budget, show_count=True)
        for num, piece in selected_older:
            blocks.append(f"### Turn -{num}\n{piece}")
    elif older_turns:
        total_old = len(older_turns)
        for idx, raw_old in enumerate(older_turns):
            blocks.append(f"### Turn -{total_old - idx + 1}\n{raw_old}")

    blocks.append(f"{last_label}{clipped_last}")
    rendered = header + section_head + "\n\n".join(blocks)

    # Optionally append latest compaction checkpoint if spare room remains.
    ck = str(summary.get("latest_checkpoint") or "").strip()
    if ck:
        ck_head = "\n\n## Latest Compaction Checkpoint\n"
        if hard_cap <= 0:
            rendered += ck_head + ck
        else:
            ck_avail = hard_cap - len(rendered) - len(ck_head)
            if ck_avail >= 160:
                rendered += ck_head + _clip_text(ck, ck_avail, show_count=True)

    if hard_cap > 0 and len(rendered) > hard_cap:
        return _clip_text(rendered, hard_cap, show_count=True)
    return rendered


def _inspect_session_quick(path: Path, src_label: str) -> dict[str, Any]:
    """Read just enough of a JSONL file to extract cwd hints and a redacted first user hint."""
    session_id = _infer_session_id_from_path(path)
    cwd = ""
    cwd_candidates: list[str] = []
    hint = ""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh):
                if idx > 80:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                rt = obj.get("type")
                if rt == "session":
                    session_id = str(obj.get("id") or session_id)
                    cwd = str(obj.get("cwd") or cwd)
                elif rt == "session_meta" and isinstance(obj.get("payload"), dict):
                    p = obj["payload"]
                    session_id = str(p.get("session_id") or p.get("id") or session_id)
                    cwd = str(p.get("cwd") or cwd)
                elif rt == "turn_context" and isinstance(obj.get("payload"), dict):
                    if obj["payload"].get("cwd") and not cwd:
                        cwd = str(obj["payload"].get("cwd"))
                elif rt == "USER_INPUT" and not hint:
                    hint = _clean_user_text(str(obj.get("content") or ""))
                elif rt in ("message", "user") and isinstance(obj.get("message"), dict):
                    if obj.get("cwd") and not cwd:
                        cwd = str(obj.get("cwd"))
                    m = obj["message"]
                    if m.get("role") == "user" and not hint:
                        c = m.get("content")
                        if isinstance(c, str):
                            hint = _clean_user_text(c)
                        elif isinstance(c, list):
                            txt = " ".join(
                                str(b.get("text") or "")
                                for b in c
                                if isinstance(b, dict) and b.get("type") in ("text", "input_text")
                            )
                            hint = _clean_user_text(txt)
                elif rt == "response_item" and isinstance(obj.get("payload"), dict):
                    p = obj["payload"]
                    if p.get("type") == "message" and p.get("role") == "user" and not hint:
                        c = p.get("content")
                        if isinstance(c, list):
                            txt = " ".join(
                                str(b.get("text") or "")
                                for b in c
                                if isinstance(b, dict) and b.get("type") in ("text", "input_text")
                            )
                            hint = _clean_user_text(txt)
                elif rt == "event_msg" and isinstance(obj.get("payload"), dict):
                    p = obj["payload"]
                    if p.get("type") == "user_message" and not hint:
                        hint = _clean_user_text(str(p.get("message") or ""))
                if rt == "PLANNER_RESPONSE":
                    for tc in obj.get("tool_calls") or []:
                        if isinstance(tc, dict):
                            ap = _extract_path_arg(tc.get("args") or tc.get("arguments"))
                            if ap and ap.startswith("/") and not any(m in ap for m in GLOBAL_AGENT_DIR_MARKERS):
                                _append_unique(cwd_candidates, ap)
                                if not cwd:
                                    cwd = ap
                if cwd and hint and not src_label.startswith("agy"):
                    break
    except OSError:
        pass
    st = path.stat()
    safe_hint = _clip_text(_redact_secrets(re.sub(r"\s+", " ", hint).strip()), 80) if hint else ""
    return {
        "source": src_label,
        "session_id": session_id,
        "session_file": str(path),
        "mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
        "mtime_epoch": st.st_mtime,
        "size_kb": round(st.st_size / 1024.0, 1),
        "cwd_hint": cwd,
        "cwd_candidates": cwd_candidates,
        "first_user_hint": safe_hint,
    }


def list_recent_sessions(
    limit: int = 5,
    *,
    cwd: str | Path | None = None,
    source: str = "auto",
    all_projects: bool = False,
    home_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """List recent sessions scoped to cwd by default (opt-in --all-projects)."""
    home = (home_dir or Path.home()).resolve()
    resolved_cwd = str((Path(cwd).expanduser() if cwd else Path(os.getcwd())).resolve())
    encoded = encode_pi_claude_cwd(Path(resolved_cwd))
    candidates: list[tuple[str, Path]] = []

    if source in ("auto", "pi"):
        pi_root = home / ".pi" / "agent" / "sessions"
        if pi_root.is_dir():
            if all_projects:
                for p in pi_root.glob("*/*.jsonl"):
                    if p.is_file():
                        candidates.append(("pi", p))
            else:
                bucket = pi_root / encoded
                if bucket.is_dir():
                    for p in bucket.glob("*.jsonl"):
                        if p.is_file():
                            candidates.append(("pi", p))

    if source in ("auto", "claude"):
        cl_root = home / ".claude" / "projects"
        if cl_root.is_dir():
            if all_projects:
                for p in cl_root.glob("*/*.jsonl"):
                    if p.is_file():
                        candidates.append(("claude", p))
            else:
                bucket = cl_root / encoded
                if bucket.is_dir():
                    for p in bucket.glob("*.jsonl"):
                        if p.is_file():
                            candidates.append(("claude", p))

    if source in ("auto", "agy"):
        for root in _agy_brain_roots(home):
            label = "agy-app" if "antigravity/brain" in str(root) else (
                "agy-ide" if "antigravity-ide" in str(root) else "agy-cli"
            )
            for p in root.glob("*/.system_generated/logs/transcript.jsonl"):
                if p.is_file():
                    candidates.append((label, p))

    if source in ("auto", "codex"):
        for root in _codex_session_roots(home):
            for pat in ("*/*/*/*.jsonl", "*.jsonl"):
                for p in root.glob(pat):
                    if p.is_file():
                        candidates.append(("codex", p))

    # Deduplicate by inode and sort newest first before reading file prefixes.
    seen: set[tuple[int, int]] = set()
    uniq: list[tuple[float, str, Path]] = []
    for label, p in candidates:
        try:
            st = p.stat()
        except OSError:
            continue
        key = (st.st_dev, st.st_ino)
        if key in seen:
            continue
        seen.add(key)
        uniq.append((st.st_mtime, label, p))
    uniq.sort(key=lambda item: item[0], reverse=True)

    results: list[dict[str, Any]] = []
    max_scan = max(limit * 15, 60) if not all_projects else limit
    for _, label, p in uniq[:max_scan]:
        info = _inspect_session_quick(p, label)
        if not all_projects:
            ch = info.get("cwd_hint") or ""
            if label in ("pi", "claude"):
                # Already bucket-filtered by encoded cwd.
                pass
            else:
                # Strict: skip sessions whose cwd cannot be verified to match resolved_cwd.
                prefix = resolved_cwd.rstrip("/") + "/"
                cands = list(info.get("cwd_candidates") or [])
                ch = info.get("cwd_hint") or ""
                if ch and ch not in cands:
                    cands.append(ch)
                matched = False
                for c in cands:
                    for norm_c in (c, os.path.realpath(c)):
                        if norm_c == resolved_cwd or norm_c.startswith(prefix):
                            matched = True
                            break
                    if matched:
                        break
                if not matched:
                    continue
        info.pop("mtime_epoch", None)
        info.pop("cwd_candidates", None)
        results.append(info)
        if len(results) >= limit:
            break
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fast bounded session-tail extractor for crash/quota cold takeover."
    )
    parser.add_argument("session_ref", nargs="?", help="Session ID, prefix, or path to .jsonl transcript")
    parser.add_argument("--cwd", default=None, help="Repository/working directory for lookup")
    parser.add_argument("--tail-turns", type=int, default=3, help="Number of recent assistant replies to keep")
    parser.add_argument("--max-chars", type=int, default=6000, help="Hard character cap for Markdown output")
    parser.add_argument("--search-dir", action="append", default=[], help="Extra root directory to search")
    parser.add_argument(
        "--source",
        choices=("auto", "pi", "claude", "agy", "codex"),
        default="auto",
        help="Session source type (default: auto; Codex fallback requires full UUID under auto)",
    )
    parser.add_argument(
        "--list-recent",
        type=int,
        default=0,
        metavar="N",
        help="List N most recent sessions (scoped to --cwd unless --all-projects is passed)",
    )
    parser.add_argument(
        "--all-projects",
        action="store_true",
        help="With --list-recent, include sessions outside --cwd",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON instead of Markdown")
    args = parser.parse_args(argv)

    if args.list_recent > 0:
        rows = list_recent_sessions(
            limit=args.list_recent,
            cwd=args.cwd,
            source=args.source,
            all_projects=args.all_projects,
        )
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            if not rows:
                print("_No matching recent sessions found._")
            else:
                print("| Source | Session ID | Modified | Size KB | First Prompt Hint |")
                print("| --- | --- | --- | ---: | --- |")
                for r in rows:
                    hint = r["first_user_hint"].replace("|", "\\|")
                    print(
                        f"| `{r['source']}` | `{r['session_id']}` | {r['mtime']} | {r['size_kb']} | {hint} |"
                    )
        return 0

    if not args.session_ref:
        parser.error("session_ref is required unless --list-recent N is provided")

    try:
        session_path = resolve_session_file(
            args.session_ref,
            cwd=args.cwd,
            search_dirs=args.search_dir,
            source=args.source,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    summary = extract_session_summary(session_path, tail_turns=max(0, args.tail_turns))
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(format_markdown_summary(summary, max_chars=max(200, args.max_chars - 1)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
