#!/usr/bin/env python3
"""Public repository privacy & secret leak scanner for agy-harness.

Author: elvis
Prevents accidental commits of machine-local home paths, RFC1918 intranet IPs,
personal/corporate email addresses, or credential/token patterns into a public repo.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", "venv", "local", "handoffs", "reqs"})
SKIP_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".pyc", ".ico", ".zip"})

HOME_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)")
ALLOWED_HOME_PLACEHOLDERS = frozenset({
    "/Users/example",
    "/Users/demo",
    "/Users/alice",
    "/Users/bob",
    "/home/example",
    "/home/demo",
    "/home/runner",
    r"C:\Users\example",
})

PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = frozenset({"users.noreply.github.com", "example.com", "example.org", "localhost.localdomain"})

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("private-key-header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)


def scan_text(rel_path: str, text: str) -> list[str]:
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "privacy-scan: ignore" in line:
            continue

        for m in HOME_PATH_RE.finditer(line):
            hit = m.group(0)
            if hit not in ALLOWED_HOME_PLACEHOLDERS:
                findings.append(f"{rel_path}:{lineno}: hardcoded local home path {hit!r}")

        for m in PRIVATE_IP_RE.finditer(line):
            findings.append(f"{rel_path}:{lineno}: RFC1918 private IP address {m.group(0)!r}")

        for m in EMAIL_RE.finditer(line):
            domain = m.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS:
                findings.append(f"{rel_path}:{lineno}: non-placeholder email domain {domain!r}")

        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(f"{rel_path}:{lineno}: suspected secret material ({label})")

    return findings


def scan_directory(root: Path) -> tuple[list[str], int]:
    findings: list[str] = []
    scanned = 0
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        findings.extend(scan_text(rel, text))
    return findings, scanned


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan repository for private paths, intranet IPs, emails, or secrets.")
    ap.add_argument("root", nargs="?", default=str(REPO_ROOT), help="Root directory to scan (default: repo root)")
    args = ap.parse_args(argv)

    root = Path(args.root).expanduser().resolve()
    findings, scanned = scan_directory(root)
    if findings:
        print(f"PRIVACY_SCAN: FAIL ({len(findings)} finding(s) across {scanned} files)")
        for item in findings:
            print(f"  - {item}")
        return 1
    print(f"PRIVACY_SCAN: PASS (0 findings across {scanned} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
