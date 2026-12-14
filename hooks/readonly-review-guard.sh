#!/bin/sh
# Author: elvis
# Default-deny PreToolUse allowlist guard for headless AGY read-only reviews.
# Activated strictly when AGY_READONLY_REVIEW=1.

input=$(cat 2>/dev/null || true)

if [ "${AGY_READONLY_REVIEW:-0}" != "1" ]; then
  printf '{"decision":"allow"}\n'
  exit 0
fi

PYTHON_BIN="${AGY_GUARD_PYTHON:-$(command -v python3 || echo /usr/bin/python3)}"

out=$("$PYTHON_BIN" -c '
import json, os, sys

def evaluate(raw: str) -> dict:
    if not raw.strip():
        return {"decision": "deny", "reason": "Empty PreToolUse JSON payload in readonly review"}

    data = json.loads(raw)
    if not isinstance(data, dict):
        return {"decision": "deny", "reason": "Top-level PreToolUse payload must be a JSON object"}

    tool = data.get("toolCall")
    if not isinstance(tool, dict):
        return {"decision": "deny", "reason": "Missing or non-object toolCall in PreToolUse payload"}

    name_raw = tool.get("name")
    if not isinstance(name_raw, str) or not name_raw.strip():
        return {"decision": "deny", "reason": "Missing or non-string toolCall.name in PreToolUse payload"}
    name = name_raw.strip().lower()

    if name not in ("read_file", "view_file"):
        return {
            "decision": "deny",
            "reason": f"Blocked by readonly-review allowlist: tool \"{name}\" is not permitted in read-only review",
        }

    args = tool.get("args")
    if not isinstance(args, dict):
        return {"decision": "deny", "reason": "Missing or non-object toolCall.args in read_file"}

    raw_targets = []
    for key in ("Path", "AbsolutePath", "path"):
        val = args.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip() or "\x00" in val:
                return {"decision": "deny", "reason": f"Invalid file path argument in {key}"}
            raw_targets.append((key, val.strip()))

    if not raw_targets:
        return {"decision": "deny", "reason": "Missing file path argument in read_file"}

    allowed_roots = []
    real_cwd = None
    cwd = data.get("cwd")
    if cwd is not None:
        if not isinstance(cwd, str):
            return {"decision": "deny", "reason": "Invalid non-string cwd in PreToolUse payload"}
        if cwd.strip():
            cand_cwd = os.path.realpath(os.path.expanduser(cwd.strip()))
            if os.path.isdir(cand_cwd):
                real_cwd = cand_cwd
                allowed_roots.append(cand_cwd)

    workspaces = data.get("workspacePaths")
    if workspaces is not None:
        if not isinstance(workspaces, list):
            return {"decision": "deny", "reason": "Invalid non-list workspacePaths in PreToolUse payload"}
        for entry in workspaces:
            if not isinstance(entry, str):
                return {"decision": "deny", "reason": "Invalid non-string entry in workspacePaths"}
            if entry.strip():
                real_ws = os.path.realpath(os.path.expanduser(entry.strip()))
                if os.path.isdir(real_ws) and real_ws not in allowed_roots:
                    allowed_roots.append(real_ws)

    if not allowed_roots:
        return {"decision": "deny", "reason": "Missing valid workspace roots in PreToolUse payload"}

    resolved_targets = []
    for key, raw_t in raw_targets:
        expanded = os.path.expanduser(raw_t)
        if not os.path.isabs(expanded):
            if not real_cwd:
                return {"decision": "deny", "reason": f"Blocked relative path without valid cwd in {key}: {raw_t}"}
            expanded = os.path.join(real_cwd, expanded)
        real_target = os.path.realpath(expanded)
        if not any(os.path.commonpath([real_target, root]) == root for root in allowed_roots):
            return {"decision": "deny", "reason": f"Blocked outside-workspace read in readonly review ({key}): {real_target}"}
        resolved_targets.append(real_target)

    if len(set(resolved_targets)) > 1:
        return {"decision": "deny", "reason": "Blocked conflicting path arguments across Path/AbsolutePath/path"}

    return {"decision": "allow"}

try:
    result = evaluate(sys.argv[1] if len(sys.argv) > 1 else "")
except BaseException as exc:
    result = {"decision": "deny", "reason": f"Unhandled guard exception ({type(exc).__name__})"}

sys.stdout.write(json.dumps(result) + "\n")
' "$input" 2>/dev/null) || out=""

case "$out" in
  '{"decision":'*'}') printf '%s\n' "$out" ;;
  *) printf '{"decision":"deny","reason":"Guard script execution failure"}\n' ;;
esac
