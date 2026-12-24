#!/usr/bin/env python3
"""Synchronize the Antigravity sidebar conversation title via ConversationService.

Author: elvis
Uses the official local Connect HTTP+JSON API exposed via ANTIGRAVITY_LS_ADDRESS
and ANTIGRAVITY_CSRF_TOKEN. Enforces loopback-only requests and protects user-edited
titles when --if-unmanaged is enabled.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
LOW_SIGNAL_PREFIXES = (
    "gl-",
    "gl ",
    "gitlab work item",
    "bugfix",
    "review",
    "track",
    "openspec",
    "coagents",
    "step ",
    "combination",
)
TITLE_PREFIX_RE = re.compile(r"^(?:📌\s*)?(?:建议标题|标题)\s*[：:]\s*")
TRAILING_CLI_HINT_RE = re.compile(
    r"\s*(?:[（(]\s*(?:CLI|/rename)[^）)]*[）)]|`\s*/rename[^`]*`)\s*$",
    re.IGNORECASE,
)


def normalize_title(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        return ""
    s = raw.strip()
    s = TITLE_PREFIX_RE.sub("", s).strip()
    s = TRAILING_CLI_HINT_RE.sub("", s).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("`", '"', "'", "“", "‘"):
        s = s[1:-1].strip()
    if len(s) >= 2 and ((s[0] == "“" and s[-1] == "”") or (s[0] == "‘" and s[-1] == "’")):
        s = s[1:-1].strip()
    s = re.sub(r"\s+", " ", s).strip()
    if not s or len(s) > 64:
        return ""
    if "<" in s and ">" in s:
        return ""
    return s


def is_auto_replaceable_title(title: str) -> bool:
    s = (title or "").strip()
    if not s:
        return True
    if not CJK_RE.search(s):
        return True
    low = s.lower()
    return any(low.startswith(prefix) for prefix in LOW_SIGNAL_PREFIXES)


def _parse_loopback_address(addr: str) -> str | None:
    raw = (addr or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", " ")):
        return None
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
    except ValueError:
        return None
    if parsed.scheme != "http":
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    host = parsed.hostname
    if not host or host.lower() not in LOOPBACK_HOSTS:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None or port < 1 or port > 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _call_conversation_service(
    ls_addr: str,
    csrf_token: str,
    method: str,
    payload: dict[str, object],
    timeout: float = 1.5,
) -> dict[str, object]:
    url = f"http://{ls_addr}/product.v1.ConversationService/{method}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf_token,
        },
    )
    with _LOOPBACK_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(raw) if raw.strip() else {}
    return parsed if isinstance(parsed, dict) else {}


def _read_state(state_file: Path | None) -> dict[str, object]:
    if state_file is None or not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_state_atomic(state_file: Path | None, payload: dict[str, object]) -> None:
    if state_file is None:
        return
    tmp_path: Path | None = None
    try:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(state_file.parent),
            prefix=".session_title_state.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(str(tmp_path), str(state_file))
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sync_session_title(
    raw_title: str,
    *,
    conversation_id: str = "",
    ls_address: str | None = None,
    csrf_token: str | None = None,
    if_unmanaged: bool = True,
    state_file: Path | None = None,
    timeout: float = 1.5,
    source: str = "cli",
) -> dict[str, object]:
    title = normalize_title(raw_title)
    if not title:
        return {"ok": False, "status": "invalid_title", "title": ""}

    cid = (conversation_id or "").strip()
    if not cid:
        return {"ok": False, "status": "missing_conversation_id", "title": title}

    raw_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "") if ls_address is None else ls_address
    token = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "") if csrf_token is None else csrf_token
    raw_addr = (raw_addr or "").strip()
    token = (token or "").strip()

    if not raw_addr or not token:
        if state_file is not None:
            existing = _read_state(state_file)
            payload: dict[str, object] = {
                "conversation_id": cid,
                "last_applied_title": (
                    existing.get("last_applied_title", "")
                    if existing.get("conversation_id") == cid
                    else ""
                ),
                "updated_at": _utc_now_iso(),
                "last_status": "skipped_no_ls_env",
                "source": source,
            }
            _write_state_atomic(state_file, payload)
        return {
            "ok": True,
            "status": "skipped_no_ls_env",
            "conversation_id": cid,
            "title": title,
        }

    safe_addr = _parse_loopback_address(raw_addr)
    if not safe_addr:
        return {
            "ok": False,
            "status": "rejected_non_loopback",
            "conversation_id": cid,
            "title": title,
        }

    current_title = ""
    try:
        if if_unmanaged:
            conv = _call_conversation_service(
                safe_addr,
                token,
                "GetConversation",
                {"conversationId": cid},
                timeout=timeout,
            )
            annotations = conv.get("annotations")
            if isinstance(annotations, dict):
                current_title = str(annotations.get("title") or "").strip()

            if current_title == title:
                _write_state_atomic(
                    state_file,
                    {
                        "conversation_id": cid,
                        "last_applied_title": title,
                        "updated_at": _utc_now_iso(),
                        "last_status": "unchanged",
                        "source": source,
                    },
                )
                return {
                    "ok": True,
                    "status": "unchanged",
                    "conversation_id": cid,
                    "title": title,
                    "previous_title": current_title,
                }

            state = _read_state(state_file)
            last_applied = (
                str(state.get("last_applied_title") or "").strip()
                if state.get("conversation_id") == cid
                else ""
            )
            if last_applied:
                if current_title and current_title != last_applied:
                    return {
                        "ok": True,
                        "status": "skipped_manual_title",
                        "conversation_id": cid,
                        "title": title,
                        "previous_title": current_title,
                    }
            elif not is_auto_replaceable_title(current_title):
                return {
                    "ok": True,
                    "status": "skipped_existing_cjk_title",
                    "conversation_id": cid,
                    "title": title,
                    "previous_title": current_title,
                }

        _call_conversation_service(
            safe_addr,
            token,
            "UpdateConversation",
            {"conversationId": cid, "annotations": {"title": title}},
            timeout=timeout,
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        if state_file is not None:
            existing = _read_state(state_file)
            _write_state_atomic(
                state_file,
                {
                    "conversation_id": cid,
                    "last_applied_title": (
                        existing.get("last_applied_title", "")
                        if existing.get("conversation_id") == cid
                        else ""
                    ),
                    "updated_at": _utc_now_iso(),
                    "last_status": "rpc_error",
                    "source": source,
                },
            )
        return {
            "ok": False,
            "status": "rpc_error",
            "conversation_id": cid,
            "title": title,
            "error": str(exc)[:200],
        }

    _write_state_atomic(
        state_file,
        {
            "conversation_id": cid,
            "last_applied_title": title,
            "updated_at": _utc_now_iso(),
            "last_status": "updated",
            "source": source,
        },
    )
    return {
        "ok": True,
        "status": "updated",
        "conversation_id": cid,
        "title": title,
        "previous_title": current_title,
    }


def _default_state_file(cid: str) -> Path | None:
    app_data = (os.environ.get("ANTIGRAVITY_APP_DATA_DIR") or "").strip()
    if not app_data or not cid:
        return None
    brain_dir = Path(os.path.expanduser(app_data)) / "brain" / cid
    if not brain_dir.is_dir():
        return None
    return brain_dir / "scratch" / ".session_title_state.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Update Antigravity sidebar conversation title via local ConversationService."
    )
    ap.add_argument("title", help="Desired short conversation title")
    ap.add_argument(
        "--conversation-id",
        default="",
        help="Target conversation ID (default: $ANTIGRAVITY_CONVERSATION_ID)",
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--if-unmanaged",
        action="store_true",
        help="Only replace empty/auto-generated titles or the previous auto-applied title (fail-open on RPC error)",
    )
    mode.add_argument(
        "--force",
        action="store_true",
        help="Force overwrite the conversation title (default CLI behavior)",
    )
    ap.add_argument(
        "--state-file",
        default="",
        help="Optional JSON state file tracking last_applied_title",
    )
    ap.add_argument("--json", action="store_true", dest="as_json", help="Print JSON result")
    ap.add_argument("--quiet", action="store_true", help="Suppress stdout on success")
    ap.add_argument("--timeout", type=float, default=1.5, help="HTTP timeout in seconds (default: 1.5)")
    args = ap.parse_args(argv)

    cid = args.conversation_id.strip() or (os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if_unmanaged = bool(args.if_unmanaged) and not bool(args.force)
    state_file = (
        Path(os.path.expanduser(args.state_file.strip()))
        if args.state_file.strip()
        else _default_state_file(cid)
    )

    result = sync_session_title(
        args.title,
        conversation_id=cid,
        if_unmanaged=if_unmanaged,
        state_file=state_file,
        timeout=max(0.2, float(args.timeout)),
        source="cli",
    )

    if args.as_json:
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    elif not (args.quiet and result.get("ok")):
        status = str(result.get("status") or "")
        if result.get("ok"):
            sys.stdout.write(f"SESSION_TITLE [{status}]: {result.get('title', '')}\n")
        else:
            sys.stderr.write(f"SESSION_TITLE [{status}]: {result.get('error', '')}\n")

    if result.get("ok"):
        return 0
    if if_unmanaged and result.get("status") == "rpc_error":
        return 0
    if if_unmanaged and not args.conversation_id.strip() and result.get("status") == "missing_conversation_id":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
