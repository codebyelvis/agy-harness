#!/usr/bin/env python3
"""Stream-parse and denoise raw CLI session JSONL transcripts for fast handoff takeover.

Author: elvis
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

USER_REQUEST_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
STRIP_XML_BLOCKS_RE = re.compile(
    r"<(?:SYSTEM_MESSAGE|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?"
    r"</(?:SYSTEM_MESSAGE|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>",
    re.DOTALL,
)
QUOTA_ERROR_RE = re.compile(r"resource has been exhausted|quota|rate limit|429", re.IGNORECASE)
IMAGE_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp|gif|bmp)$", re.IGNORECASE)

READ_TOOLS = {"read", "read_file", "view_file"}
WRITE_TOOLS = {
    "edit",
    "write",
    "edit_file",
    "write_file",
    "multi_edit",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
}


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
    return re.sub(r"\n{3,}", "\n\n", stripped).strip()


def _clip_text(text: str, limit: int) -> str:
    text = text.strip()
    if limit <= 0 or len(text) <= limit:
        return text
    if limit < 80:
        return text[:limit]
    marker = "\n...[truncated]...\n"
    head_len = int((limit - len(marker)) * 0.65)
    tail_len = limit - len(marker) - head_len
    return f"{text[:head_len]}{marker}{text[-tail_len:]}"


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _extract_path_arg(arguments: Any) -> str | None:
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except Exception:
            return None
    if not isinstance(arguments, dict):
        return None
    for key in ("path", "Path", "AbsolutePath", "TargetFile", "file_path", "target_file"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def resolve_session_file(
    session_ref: str,
    cwd: str | Path | None = None,
    search_dirs: list[str | Path] | None = None,
    source: str = "auto",
    home_dir: Path | None = None,
) -> Path:
    """Resolve a raw session ID or path to a concrete JSONL file without full-disk search."""
    direct = Path(session_ref).expanduser()
    if direct.is_file():
        return direct.resolve()

    resolved_cwd = Path(cwd).expanduser().resolve() if cwd else Path(os.getcwd()).resolve()
    encoded = encode_pi_claude_cwd(resolved_cwd)
    home = (home_dir or Path.home()).resolve()

    candidate_groups: list[list[Path]] = []

    if search_dirs:
        custom_hits: list[Path] = []
        for raw_dir in search_dirs:
            base = Path(raw_dir).expanduser()
            if not base.is_dir():
                continue
            for pattern in (f"*{session_ref}*.jsonl", f"*/*{session_ref}*.jsonl"):
                custom_hits.extend(p for p in base.glob(pattern) if p.is_file())
        candidate_groups.append(custom_hits)

    if source in ("auto", "pi"):
        pi_root = home / ".pi" / "agent" / "sessions"
        pi_exact_dir = pi_root / encoded
        if pi_exact_dir.is_dir():
            candidate_groups.append(
                [p for p in pi_exact_dir.glob(f"*{session_ref}*.jsonl") if p.is_file()]
            )
        if pi_root.is_dir():
            candidate_groups.append(
                [p for p in pi_root.glob(f"*/*{session_ref}*.jsonl") if p.is_file()]
            )

    if source in ("auto", "claude"):
        claude_root = home / ".claude" / "projects"
        claude_exact_dir = claude_root / encoded
        if claude_exact_dir.is_dir():
            candidate_groups.append(
                [p for p in claude_exact_dir.glob(f"*{session_ref}*.jsonl") if p.is_file()]
            )
        if claude_root.is_dir():
            candidate_groups.append(
                [p for p in claude_root.glob(f"*/*{session_ref}*.jsonl") if p.is_file()]
            )

    if source in ("auto", "agy"):
        agy_root = home / ".gemini" / "antigravity-cli" / "brain"
        if agy_root.is_dir():
            exact_transcript = agy_root / session_ref / ".system_generated" / "logs" / "transcript.jsonl"
            if exact_transcript.is_file():
                candidate_groups.append([exact_transcript])
            candidate_groups.append(
                [
                    p
                    for p in agy_root.glob(f"*{session_ref}*/.system_generated/logs/transcript.jsonl")
                    if p.is_file()
                ]
            )

    if source == "codex":
        codex_root = home / ".codex" / "sessions"
        if codex_root.is_dir():
            candidate_groups.append(
                [p for p in codex_root.glob(f"*/*/*/*{session_ref}*.jsonl") if p.is_file()]
            )

    for group in candidate_groups:
        if group:
            unique = list({p.resolve(): p.resolve() for p in group}.values())
            unique.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            return unique[0]

    raise FileNotFoundError(
        f"Session file not found for ref '{session_ref}' (source={source}, cwd={resolved_cwd})"
    )


def _extract_text_and_tools_from_blocks(
    content: Any,
    inspected_paths: list[str],
    modified_paths: list[str],
    clipboard_counter: list[int],
) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""

    text_parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype in ("text", "output_text", "input_text"):
            text_val = block.get("text")
            if isinstance(text_val, str) and text_val:
                text_parts.append(text_val)
        elif btype in ("toolCall", "tool_use", "function_call"):
            tname = str(block.get("name") or "")
            arg_path = _extract_path_arg(block.get("arguments") or block.get("input"))
            if arg_path:
                if tname in WRITE_TOOLS:
                    _append_unique(modified_paths, arg_path)
                elif tname in READ_TOOLS:
                    if _is_temp_clipboard_path(arg_path):
                        clipboard_counter[0] += 1
                    else:
                        _append_unique(inspected_paths, arg_path)
        # Drop thinking, thoughtSignature, textSignature, image, toolResult payloads.
    return "\n".join(text_parts)


def extract_session_summary(
    session_path: Path,
    *,
    tail_turns: int = 3,
) -> dict[str, Any]:
    """Stream-parse a session JSONL file, discarding images, system prompts, and signatures."""
    session_id = session_path.stem
    session_cwd = ""
    last_timestamp = ""
    last_model = ""
    terminal_status = "unknown"
    quota_exhausted = False
    error_summary = ""

    user_prompts: list[str] = []
    assistant_turns: list[str] = []
    inspected_paths: list[str] = []
    modified_paths: list[str] = []
    clipboard_counter = [0]

    last_user_prompt: str | None = None
    last_user_resolved = False
    skipped_corrupt_lines = 0

    def record_user(raw_text: str) -> None:
        nonlocal last_user_prompt, last_user_resolved
        cleaned = _clean_user_text(raw_text)
        if not cleaned:
            return
        user_prompts.append(_clip_text(cleaned, 500))
        last_user_prompt = cleaned
        last_user_resolved = False

    def record_assistant(visible_text: str, stop_reason: str | None, err_msg: str | None) -> None:
        nonlocal terminal_status, quota_exhausted, error_summary, last_user_resolved
        if stop_reason == "error" or err_msg:
            raw_err = str(err_msg or stop_reason or "error")
            error_summary = _clip_text(re.sub(r"\s+", " ", raw_err), 280)
            terminal_status = f"error: {error_summary}"
            if QUOTA_ERROR_RE.search(raw_err):
                quota_exhausted = True
            return

        cleaned = visible_text.strip()
        if cleaned:
            assistant_turns.append(_clip_text(cleaned, 1400))
            last_user_resolved = True
            error_summary = ""
            quota_exhausted = False
            terminal_status = stop_reason or "stop"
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

            if rec_type == "session":
                session_id = str(obj.get("id") or session_id)
                session_cwd = str(obj.get("cwd") or session_cwd)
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
                msg = obj["message"]
                role = msg.get("role")
                if role in ("system", "toolResult", "tool"):
                    continue
                if msg.get("model"):
                    last_model = str(msg.get("model"))
                if role == "user":
                    text = _extract_text_and_tools_from_blocks(
                        msg.get("content"), inspected_paths, modified_paths, clipboard_counter
                    )
                    record_user(text)
                elif role == "assistant":
                    text = _extract_text_and_tools_from_blocks(
                        msg.get("content"), inspected_paths, modified_paths, clipboard_counter
                    )
                    record_assistant(text, msg.get("stopReason"), msg.get("errorMessage"))
                continue

            # AGY transcript format
            if rec_type == "USER_INPUT":
                record_user(str(obj.get("content") or ""))
                continue

            if rec_type == "PLANNER_RESPONSE":
                for call in obj.get("tool_calls") or []:
                    if not isinstance(call, dict):
                        continue
                    tname = str(call.get("name") or "")
                    arg_path = _extract_path_arg(call.get("arguments"))
                    if arg_path:
                        if tname in WRITE_TOOLS:
                            _append_unique(modified_paths, arg_path)
                        elif tname in READ_TOOLS:
                            if _is_temp_clipboard_path(arg_path):
                                clipboard_counter[0] += 1
                            else:
                                _append_unique(inspected_paths, arg_path)
                status = str(obj.get("status") or "")
                stop_reason = "error" if status == "ERROR" else "stop"
                err_msg = str(obj.get("content") or "ERROR") if status == "ERROR" else None
                record_assistant(str(obj.get("content") or ""), stop_reason, err_msg)
                continue

            # Codex / generic flat message record
            if rec_type == "response_item" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                ptype = payload.get("type")
                if ptype == "message":
                    role = payload.get("role")
                    if role == "user":
                        text = _extract_text_and_tools_from_blocks(
                            payload.get("content"), inspected_paths, modified_paths, clipboard_counter
                        )
                        record_user(text)
                    elif role == "assistant":
                        text = _extract_text_and_tools_from_blocks(
                            payload.get("content"), inspected_paths, modified_paths, clipboard_counter
                        )
                        record_assistant(text, "stop", None)
                elif ptype == "function_call":
                    tname = str(payload.get("name") or "")
                    arg_path = _extract_path_arg(payload.get("arguments"))
                    if arg_path:
                        if tname in WRITE_TOOLS:
                            _append_unique(modified_paths, arg_path)
                        elif tname in READ_TOOLS:
                            if _is_temp_clipboard_path(arg_path):
                                clipboard_counter[0] += 1
                            else:
                                _append_unique(inspected_paths, arg_path)
                continue

            if rec_type == "event_msg" and isinstance(obj.get("payload"), dict):
                payload = obj["payload"]
                ev_type = payload.get("type")
                if ev_type == "user_message":
                    record_user(str(payload.get("message") or ""))
                elif ev_type == "agent_message":
                    record_assistant(str(payload.get("message") or ""), "stop", None)
                continue

            role = obj.get("role")
            if role == "user":
                text = _extract_text_and_tools_from_blocks(
                    obj.get("content"), inspected_paths, modified_paths, clipboard_counter
                )
                record_user(text)
            elif role == "assistant":
                text = _extract_text_and_tools_from_blocks(
                    obj.get("content"), inspected_paths, modified_paths, clipboard_counter
                )
                record_assistant(text, obj.get("stopReason"), obj.get("errorMessage"))

    pending_instruction = (
        _clip_text(last_user_prompt, 800) if (last_user_prompt and not last_user_resolved) else None
    )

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
        "modified_paths": modified_paths,
        "inspected_paths": inspected_paths[-15:],
        "clipboard_images_ignored": clipboard_counter[0],
        "recent_assistant_turns": assistant_turns[-tail_turns:] if tail_turns > 0 else [],
        "skipped_corrupt_lines": skipped_corrupt_lines,
    }


def format_markdown_summary(summary: dict[str, Any], max_chars: int = 6000) -> str:
    """Format extracted session tail into a bounded Markdown digest."""
    lines: list[str] = [
        f"# Session Takeover Digest: `{summary['session_id']}`",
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
        lines.append("_None (last user prompt already received a non-error assistant response)._")

    lines.extend(["", "## Touched File Paths"])
    mod = summary.get("modified_paths") or []
    insp = summary.get("inspected_paths") or []
    lines.append(f"- modified_paths ({len(mod)}): " + (", ".join(f"`{p}`" for p in mod) if mod else "none"))
    lines.append(
        f"- inspected_paths_recent ({len(insp)}): " + (", ".join(f"`{p}`" for p in insp) if insp else "none")
    )
    lines.append(f"- clipboard_images_ignored: `{summary.get('clipboard_images_ignored', 0)}`")

    lines.extend(["", "## User Prompt Trail"])
    prompts = summary.get("user_prompts") or []
    if prompts:
        for idx, p in enumerate(prompts, 1):
            one_line = re.sub(r"\s+", " ", p).strip()
            lines.append(f"{idx}. {one_line}")
    else:
        lines.append("_No user prompts captured._")

    lines.extend(["", "## Recent Assistant Conclusions"])
    turns = list(summary.get("recent_assistant_turns") or [])
    header_len = len("\n".join(lines))

    def render_with_turns(selected_turns: list[str]) -> str:
        body = list(lines)
        if selected_turns:
            total_kept = len(selected_turns)
            for idx, turn in enumerate(selected_turns, 1):
                body.append(f"### Turn -{total_kept - idx + 1}")
                body.append(turn)
                body.append("")
        else:
            body.append("_No non-error assistant replies captured._")
        return "\n".join(body).strip()

    # Drop older turns first if total output would exceed max_chars, preserving Turn -1.
    while len(turns) > 1 and max_chars > 0 and len(render_with_turns(turns)) > max_chars and header_len < max_chars:
        turns.pop(0)

    rendered = render_with_turns(turns)
    if max_chars > 0 and len(rendered) > max_chars:
        return _clip_text(rendered, max_chars)
    return rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fast bounded session-tail extractor for crash/quota cold takeover."
    )
    parser.add_argument("session_ref", help="Session ID, prefix, or path to .jsonl transcript")
    parser.add_argument("--cwd", default=None, help="Repository/working directory for encoded path lookup")
    parser.add_argument("--tail-turns", type=int, default=3, help="Number of recent assistant replies to keep")
    parser.add_argument("--max-chars", type=int, default=6000, help="Hard character cap for Markdown output")
    parser.add_argument("--search-dir", action="append", default=[], help="Extra root directory to search")
    parser.add_argument(
        "--source",
        choices=("auto", "pi", "claude", "agy", "codex"),
        default="auto",
        help="Session source type (default: auto, skips ~/.codex unless --source codex)",
    )
    parser.add_argument("--json", action="store_true", help="Output structured JSON instead of Markdown")
    args = parser.parse_args(argv)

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
        print(format_markdown_summary(summary, max_chars=max(200, args.max_chars)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
