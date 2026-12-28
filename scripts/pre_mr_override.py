#!/usr/bin/env python3
"""Commit-SHA-bound cryptographically signed human approval receipt manager for AGY Harness L0 delivery gates.

Author: elvis
Security architecture:
  - Issues short-lived (1..900s), immutable-commit-SHA-bound delivery-chain override receipts
    stored under `<autoloop_state>/approvals/pre_mr_overrides.json` with append-only JSONL audit logs.
  - One signed receipt covers the full delivery chain (`git_push` -> `mr_create` -> `mr_ready`) for
    the exact `(repo_identity, source_commit_sha, target_branch)` within its <=15 min TTL, and
    invalidates immediately on any new commit SHA, different target branch, or TTL expiry.
  - Every receipt is signed with an independent passphrase-protected Ed25519 private key via
    native `ssh-keygen -Y sign -n agy-pre-mr-override-v1` (with `SSH_AUTH_SOCK=""` and
    mandatory interactive TTY), and verified offline by `harness-guard.py` + Git `pre-push`
    via `ssh-keygen -Y verify` against a pinned `allowed_signers` file.
  - Passphrase-less keys are rejected at both `init-key` and `issue` time.
  - Agent shell invocations of `issue` / `init-key` and direct edits to `keys/` or `approvals/`
    are blocked by `harness-guard.py`.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

VALID_ACTIONS = ("delivery", "git_push", "mr_create", "mr_ready", "large_churn")
DEFAULT_TTL_SECONDS = 900
MAX_TTL_SECONDS = 900
SIGNING_NAMESPACE = "agy-pre-mr-override-v1"
SIGNER_PRINCIPAL = (os.environ.get("AGY_OVERRIDE_PRINCIPAL") or "owner@agy-override").strip() or "owner@agy-override"
SIG_VERSION = "ssh-ed25519/v1"


def _resolve_home() -> Path:
    raw = (os.environ.get("AGY_HARNESS_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.home().resolve()


def default_keys_dir(home: Path | None = None) -> Path:
    return (home if home is not None else _resolve_home()) / ".gemini" / "harness" / "keys"


def default_private_key(home: Path | None = None) -> Path:
    return default_keys_dir(home) / "pre_mr_override_ed25519"


def default_allowed_signers(home: Path | None = None) -> Path:
    return default_keys_dir(home) / "pre_mr_override_allowed_signers"


def _state_runtime_dir() -> Path:
    raw_env = (os.environ.get("AUTOLOOP_STATE_ROOT") or "").strip()
    if raw_env:
        return Path(os.path.realpath(os.path.expanduser(raw_env)))
    return Path(os.path.realpath(str(_resolve_home() / ".local" / "state" / "governed-cli-autoloop" / "runtime")))


def _approvals_dir() -> Path:
    d = _state_runtime_dir() / "approvals"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _normalize_branch_ref(ref: str) -> str:
    s = (ref or "").strip().strip("\"'")
    for prefix in ("refs/remotes/origin/", "refs/heads/", "origin/"):
        if s.startswith(prefix):
            return s[len(prefix) :]
    return s


def _sanitized_git_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(k, None)
    return env


def _run_git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=_sanitized_git_env(),
        timeout=5,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return (proc.stdout or "").strip()


def _resolve_repo_identity(repo: Path) -> str:
    common = _run_git(repo, ["rev-parse", "--git-common-dir"])
    p = Path(common)
    if not p.is_absolute():
        p = repo / p
    return os.path.realpath(str(p))


def canonical_receipt_payload(receipt: dict) -> bytes:
    """Build deterministic canonical JSON bytes bound by the Ed25519 signature."""
    bound = {
        "schema": "agy-pre-mr-override-sig/v1",
        "id": str(receipt.get("id") or ""),
        "repo_identity": str(receipt.get("repo_identity") or ""),
        "source_commit_sha": str(receipt.get("source_commit_sha") or ""),
        "target_branch": _normalize_branch_ref(str(receipt.get("target_branch") or "")),
        "action": str(receipt.get("action") or ""),
        "reason": str(receipt.get("reason") or ""),
        "issued_by": str(receipt.get("issued_by") or ""),
        "issued_at": int(receipt.get("issued_at") or 0),
        "expires_at": int(receipt.get("expires_at") or 0),
    }
    return json.dumps(bound, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def key_has_empty_passphrase(key_path: Path) -> bool:
    """Return True if `key_path` can be unlocked with an empty passphrase (forbidden in production)."""
    env = dict(os.environ)
    env["SSH_AUTH_SOCK"] = ""
    proc = subprocess.run(
        ["ssh-keygen", "-y", "-P", "", "-f", str(key_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
    )
    return proc.returncode == 0


def sign_receipt_payload(
    payload: bytes,
    *,
    private_key: Path,
    require_passphrase: bool = True,
    interactive_tty: bool = True,
) -> str:
    """Sign canonical receipt payload via `ssh-keygen -Y sign` with `SSH_AUTH_SOCK` disabled."""
    if not private_key.is_file():
        raise RuntimeError(
            f"Approval signing private key not found: {private_key}. "
            f"Run `python3 {Path(__file__).resolve()} init-key` in your human terminal first."
        )
    if require_passphrase and key_has_empty_passphrase(private_key):
        raise RuntimeError(
            f"Refusing to sign with passphrase-less private key: {private_key}. "
            "Re-run `init-key` and set a non-empty human passphrase."
        )
    env = dict(os.environ)
    env["SSH_AUTH_SOCK"] = ""
    with tempfile.TemporaryDirectory(prefix="agy_ovr_sign_") as tmp:
        os.chmod(tmp, 0o700)
        payload_file = Path(tmp) / "receipt.payload"
        payload_file.write_bytes(payload)
        os.chmod(payload_file, 0o600)
        cmd = ["ssh-keygen", "-Y", "sign", "-f", str(private_key), "-n", SIGNING_NAMESPACE, str(payload_file)]
        if interactive_tty:
            proc = subprocess.run(cmd, env=env, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError(f"ssh-keygen -Y sign failed (exit={proc.returncode})")
        else:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"ssh-keygen -Y sign failed: {(proc.stderr or proc.stdout).strip()}")
        sig_file = Path(f"{payload_file}.sig")
        if not sig_file.is_file():
            raise RuntimeError("ssh-keygen -Y sign succeeded but produced no .sig file")
        return sig_file.read_text(encoding="utf-8").strip()


def verify_receipt_signature(
    receipt: dict,
    *,
    allowed_signers: Path | None = None,
) -> tuple[bool, str]:
    """Cryptographically verify a signed override receipt offline (fail-closed, zero prompts)."""
    if not isinstance(receipt, dict):
        return False, "invalid_receipt_object"
    signers_path = allowed_signers if allowed_signers is not None else default_allowed_signers()
    if not signers_path.is_file():
        return False, f"missing_allowed_signers:{signers_path}"
    try:
        signers_txt = signers_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        return False, f"unreadable_allowed_signers:{exc}"
    if not signers_txt:
        return False, "empty_allowed_signers"

    if str(receipt.get("sig_version") or "") != SIG_VERSION:
        return False, f"unsupported_or_missing_sig_version:{receipt.get('sig_version')!r}"
    principal = str(receipt.get("signer_principal") or "").strip()
    if principal != SIGNER_PRINCIPAL:
        return False, f"invalid_signer_principal:{principal!r}"
    sig_text = str(receipt.get("signature") or "").strip()
    if not sig_text or "BEGIN SSH SIGNATURE" not in sig_text:
        return False, "missing_or_malformed_ssh_signature"

    issued_at = receipt.get("issued_at")
    expires_at = receipt.get("expires_at")
    if (
        not isinstance(issued_at, int)
        or isinstance(issued_at, bool)
        or not isinstance(expires_at, int)
        or isinstance(expires_at, bool)
    ):
        return False, "invalid_timestamp_types"
    ttl = expires_at - issued_at
    if ttl < 1 or ttl > MAX_TTL_SECONDS:
        return False, f"invalid_ttl_span:{ttl}"

    payload = canonical_receipt_payload(receipt)
    with tempfile.TemporaryDirectory(prefix="agy_ovr_vfy_") as tmp:
        os.chmod(tmp, 0o700)
        sig_file = Path(tmp) / "receipt.sig"
        sig_file.write_text(sig_text + "\n", encoding="utf-8")
        os.chmod(sig_file, 0o600)
        try:
            proc = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(signers_path),
                    "-I",
                    SIGNER_PRINCIPAL,
                    "-n",
                    SIGNING_NAMESPACE,
                    "-s",
                    str(sig_file),
                ],
                input=payload,
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"ssh_keygen_verify_error:{exc}"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip()
            return False, f"signature_verification_failed:{err[:160]}"
    return True, "verified"


def _atomic_write_json(path: Path, payload: dict) -> None:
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


def _append_audit(audit_path: Path, entry: dict) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(audit_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()


def _load_overrides(path: Path) -> dict:
    if not path.is_file():
        return {"schema": "agy-pre-mr-overrides/v2", "receipts": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Corrupt overrides ledger {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("receipts"), list):
        raise RuntimeError(f"Invalid overrides ledger schema in {path}")
    return data


def mint_signed_receipt(
    *,
    repo: Path,
    commit: str,
    target: str,
    action: str = "delivery",
    reason: str,
    ttl: int = DEFAULT_TTL_SECONDS,
    private_key: Path | None = None,
    require_passphrase: bool = True,
    interactive_tty: bool = True,
    approvals_dir: Path | None = None,
) -> dict:
    """Core receipt minting routine (used by CLI `issue` and isolated unit tests)."""
    repo = Path(os.path.realpath(os.path.expanduser(str(repo))))
    if not repo.is_dir():
        raise ValueError(f"repo directory not found: {repo}")
    reason = (reason or "").strip()
    if len(reason) < 4:
        raise ValueError("--reason must be at least 4 characters explaining why override is authorized.")
    if ttl < 1 or ttl > MAX_TTL_SECONDS:
        raise ValueError(f"--ttl must be between 1 and {MAX_TTL_SECONDS} seconds (max 15 min).")
    if action not in VALID_ACTIONS:
        raise ValueError(f"--action must be one of {VALID_ACTIONS}")
    norm_target = _normalize_branch_ref(target)
    if not norm_target:
        raise ValueError("--target branch is required.")

    repo_identity = _resolve_repo_identity(repo)
    commit_sha = _run_git(repo, ["rev-parse", "--verify", f"{commit}^{{commit}}"])

    app_dir = approvals_dir if approvals_dir is not None else _approvals_dir()
    app_dir.mkdir(parents=True, exist_ok=True)
    lock_path = app_dir / ".pre_mr_gate.lock"
    store_path = app_dir / "pre_mr_overrides.json"
    audit_path = app_dir / "pre_mr_override_audit.jsonl"
    eff_key = private_key if private_key is not None else default_private_key()

    now = int(time.time())
    receipt = {
        "id": f"ovr-{now}-{uuid.uuid4().hex[:8]}",
        "repo_identity": repo_identity,
        "source_commit_sha": commit_sha,
        "target_branch": norm_target,
        "action": action,
        "reason": reason,
        "issued_by": os.environ.get("USER") or "owner",
        "issued_at": now,
        "expires_at": now + ttl,
        "consumed_at": None,
        "use_count": 0,
        "used_actions": [],
        "last_used_at": None,
        "sig_version": SIG_VERSION,
        "signer_principal": SIGNER_PRINCIPAL,
    }
    signature = sign_receipt_payload(
        canonical_receipt_payload(receipt),
        private_key=eff_key,
        require_passphrase=require_passphrase,
        interactive_tty=interactive_tty,
    )
    receipt["signature"] = signature

    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        data = _load_overrides(store_path)
        cutoff = int(time.time()) - 86400
        kept = [
            r for r in data["receipts"]
            if isinstance(r, dict) and int(r.get("expires_at") or 0) >= cutoff
        ]
        kept.append(receipt)
        data["schema"] = "agy-pre-mr-overrides/v2"
        data["receipts"] = kept
        _atomic_write_json(store_path, data)
        audit_rec = {k: v for k, v in receipt.items() if k != "signature"}
        audit_rec["signed"] = True
        _append_audit(audit_path, {"event": "issued", "ts": now, **audit_rec})
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    return receipt


def cmd_init_key(args: argparse.Namespace) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("ERROR: init-key must be executed in an interactive human terminal (TTY required).", file=sys.stderr)
        return 2
    key_path = Path(os.path.realpath(os.path.expanduser(args.key)))
    signers_path = Path(os.path.realpath(os.path.expanduser(args.allowed_signers)))
    if key_path.exists() and not args.force:
        print(f"ERROR: key already exists: {key_path} (pass --force to rotate intentionally).", file=sys.stderr)
        return 2
    key_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(key_path.parent, 0o700)
    if args.force:
        for p in (key_path, Path(f"{key_path}.pub")):
            if p.exists():
                p.unlink()

    print(f"Creating passphrase-protected Ed25519 approval key: {key_path}")
    print("IMPORTANT: Enter a non-empty passphrase known ONLY to you (never stored on disk).")
    proc = subprocess.run(["ssh-keygen", "-t", "ed25519", "-C", SIGNER_PRINCIPAL, "-f", str(key_path)])
    if proc.returncode != 0:
        print(f"ERROR: ssh-keygen failed (exit={proc.returncode})", file=sys.stderr)
        return 2
    if key_has_empty_passphrase(key_path):
        for p in (key_path, Path(f"{key_path}.pub")):
            if p.exists():
                p.unlink()
        print("ERROR: Empty passphrase is NOT allowed for approval signing key; deleted key.", file=sys.stderr)
        return 2
    os.chmod(key_path, 0o600)
    pub_text = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()
    signers_path.parent.mkdir(parents=True, exist_ok=True)
    if signers_path.exists():
        try:
            os.chmod(signers_path, 0o600)
        except OSError:
            pass
    signers_path.write_text(f"{SIGNER_PRINCIPAL} {pub_text}\n", encoding="utf-8")
    os.chmod(signers_path, 0o444)
    print(f"OK: allowed_signers written to {signers_path} (mode 0444)")
    print("Optional kernel-level immutability (prevents even same-UID tampering):")
    print(f"  sudo chown root:wheel {signers_path} && sudo chmod 0444 {signers_path}")
    return 0


def cmd_issue(args: argparse.Namespace) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(
            "ERROR: `pre_mr_override.py issue` requires an interactive human terminal (TTY). "
            "Non-interactive / Agent execution is rejected.",
            file=sys.stderr,
        )
        return 2
    try:
        receipt = mint_signed_receipt(
            repo=Path(args.repo),
            commit=args.commit,
            target=args.target,
            action=args.action,
            reason=args.reason,
            ttl=int(args.ttl),
            private_key=Path(os.path.realpath(os.path.expanduser(args.key))),
            require_passphrase=True,
            interactive_tty=True,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    out = {k: v for k, v in receipt.items() if k != "signature"}
    out["signed"] = True
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    store_path = _approvals_dir() / "pre_mr_overrides.json"
    signers_path = Path(os.path.realpath(os.path.expanduser(args.allowed_signers)))
    data = _load_overrides(store_path)
    results = []
    for r in data["receipts"]:
        if not isinstance(r, dict):
            continue
        if args.id and r.get("id") != args.id:
            continue
        ok, detail = verify_receipt_signature(r, allowed_signers=signers_path)
        results.append({
            "id": r.get("id"),
            "valid_signature": ok,
            "detail": detail,
            "consumed_at": r.get("consumed_at"),
            "use_count": r.get("use_count", 0),
        })
    print(json.dumps({"allowed_signers": str(signers_path), "results": results}, ensure_ascii=False, indent=2))
    return 0 if results and all(x["valid_signature"] for x in results) else 1


def cmd_list(_args: argparse.Namespace) -> int:
    store_path = _approvals_dir() / "pre_mr_overrides.json"
    data = _load_overrides(store_path)
    now = int(time.time())
    rows = []
    for r in data["receipts"]:
        if not isinstance(r, dict):
            continue
        status = "consumed" if r.get("consumed_at") else ("expired" if int(r.get("expires_at") or 0) < now else "active")
        row = {k: v for k, v in r.items() if k != "signature"}
        row["signed"] = bool(r.get("signature"))
        row["status"] = status
        rows.append(row)
    print(json.dumps({"now": now, "receipts": rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    audit_path = _approvals_dir() / "pre_mr_override_audit.jsonl"
    if not audit_path.is_file():
        print("[]")
        return 0
    lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    tail = lines[-max(1, int(args.limit)) :]
    parsed = []
    for ln in tail:
        try:
            parsed.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    print(json.dumps(parsed, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Manage Ed25519-signed 15-min commit-SHA delivery-chain pre-mr approval receipts."
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_init = sub.add_parser("init-key", help="Generate passphrase-protected Ed25519 approval keypair (human TTY).")
    p_init.add_argument("--key", default=str(default_private_key()))
    p_init.add_argument("--allowed-signers", default=str(default_allowed_signers()))
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init_key)

    p_issue = sub.add_parser(
        "issue",
        help="Mint a signed commit-SHA delivery-chain human approval receipt (max 15 min TTL).",
    )
    p_issue.add_argument("--repo", default=".", help="Target git repository or worktree path")
    p_issue.add_argument("--commit", default="HEAD", help="Commit ref/SHA to authorize")
    p_issue.add_argument("--target", required=True, help="Target branch (e.g. main)")
    p_issue.add_argument(
        "--action",
        default="delivery",
        choices=VALID_ACTIONS,
        help="Delivery scope to authorize (default: delivery covers push + mr create/ready for exact SHA; single-stage actions authorize only that stage)",
    )
    p_issue.add_argument("--reason", required=True, help="Explicit human approval justification")
    p_issue.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Validity window in seconds (1..900)")
    p_issue.add_argument("--key", default=str(default_private_key()), help="Ed25519 private key path")
    p_issue.set_defaults(func=cmd_issue)

    p_verify = sub.add_parser("verify", help="Verify stored receipt signatures offline.")
    p_verify.add_argument("--id", default="", help="Optional specific receipt ID")
    p_verify.add_argument("--allowed-signers", default=str(default_allowed_signers()))
    p_verify.set_defaults(func=cmd_verify)

    p_list = sub.add_parser("list", help="List recent override receipts (read-only).")
    p_list.set_defaults(func=cmd_list)

    p_audit = sub.add_parser("audit", help="Show recent override audit events (read-only).")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.set_defaults(func=cmd_audit)

    ns = parser.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
