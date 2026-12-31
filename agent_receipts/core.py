"""Hash-chained proof ledger for coding-agent work.

Local-first, deterministic, no network calls. A receipt records what
changed, what evidence was checked, what was not verified, and who
approved it. Each receipt hashes the previous one, so rewriting
history breaks verification.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

LEDGER_DIR = ".agent-receipts"
LEDGER_FILE = "receipts.jsonl"
GENESIS = "0" * 64

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|auth)\s*[:=]\s*\S+"),
    re.compile(r"\b(sk|ghp|gho|ghu|ghs|ghr|xox[baprs])[-_][A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]
_URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s:]+:[^/@\s]+@")


def redact(text: str) -> str:
    """Strip likely secrets and email addresses from recorded text."""
    out = text
    out = _URL_CREDENTIALS.sub(r"\1[redacted]@", out)
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: m.group(0).split("=")[0].split(":")[0] + "=[redacted]"
                      if ("=" in m.group(0) or ":" in m.group(0)) else "[redacted]", out)
    return out


def canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def receipt_hash(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def ledger_path(root: Path) -> Path:
    return root / LEDGER_DIR / LEDGER_FILE


def read_receipts(root: Path) -> list[dict]:
    path = ledger_path(root)
    if not path.exists():
        return []
    receipts = []
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        try:
            receipt = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{path} line {number}: not valid JSON ({exc.msg})") from exc
        if not isinstance(receipt, dict):
            raise ValueError(f"{path} line {number}: receipt is not a JSON object")
        receipts.append(receipt)
    return receipts


def git_info(root: Path) -> dict:
    def run(*args: str) -> str:
        try:
            r = subprocess.run(["git", *args], cwd=root, capture_output=True,
                               text=True, timeout=10)
            return r.stdout.strip() if r.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            return ""
    head = run("rev-parse", "HEAD")
    changed = run("diff", "--name-only", "HEAD").splitlines() if head else []
    status = run("status", "--porcelain").splitlines()
    untracked = [line[3:] for line in status if line.startswith("?? ")]
    return {"head": head or None,
            "changed_files": sorted(set(changed + untracked))}


def record(root: Path, *, title: str, summary: str = "",
           tests: list[dict] | None = None, urls: list[str] | None = None,
           claims: list[str] | None = None, unverified: list[str] | None = None,
           approver: str = "", actor: str = "agent") -> dict:
    receipts = read_receipts(root)
    prev = receipts[-1]["hash"] if receipts else GENESIS
    receipt = {
        "version": 1,
        "index": len(receipts),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "title": redact(title),
        "summary": redact(summary),
        "actor": redact(actor),
        "approver": redact(approver),
        "git": git_info(root),
        "tests": [{"command": redact(t["command"]), "exit_code": int(t["exit_code"])}
                  for t in (tests or [])],
        "verified_urls": [redact(u) for u in (urls or [])],
        "claims": [redact(c) for c in (claims or [])],
        "unverified": [redact(u) for u in (unverified or [])],
        "prev_hash": prev,
    }
    receipt["hash"] = receipt_hash(receipt)
    path = ledger_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(canonical(receipt) + "\n")
    return receipt


def verify(root: Path, expect_head: str = "",
           expect_count: int | None = None) -> tuple[bool, list[str]]:
    """Check index order, hash chain and per-receipt hashes.

    The chain alone cannot detect deletion of the newest receipts:
    a truncated ledger is still internally consistent. Pass the head
    hash or receipt count recorded somewhere else (a release note, a
    pull request) as expect_head / expect_count to anchor the tail.
    """
    problems: list[str] = []
    try:
        receipts = read_receipts(root)
    except ValueError as exc:
        return (False, [str(exc)])
    if not receipts:
        # An empty or missing ledger proves nothing. Passing here would
        # let CI go green on a repository with no receipts at all.
        return (False, [f"no receipts found at {ledger_path(root)}"])
    prev = GENESIS
    for i, r in enumerate(receipts):
        if r.get("index") != i:
            problems.append(f"receipt {i}: index is {r.get('index')}")
        if r.get("prev_hash") != prev:
            problems.append(f"receipt {i}: prev_hash does not match previous receipt")
        if r.get("hash") != receipt_hash(r):
            problems.append(f"receipt {i}: hash mismatch (tampered or corrupted)")
        prev = r.get("hash", prev)
    if expect_count is not None and len(receipts) != expect_count:
        problems.append(
            f"expected {expect_count} receipt(s), found {len(receipts)}")
    if expect_head and receipts[-1].get("hash") != expect_head:
        problems.append("head hash does not match the expected anchor")
    return (not problems, problems)


def _flat(text: str) -> str:
    return " ".join(str(text).split()).replace("`", "'")


def markdown_summary(receipt: dict) -> str:
    lines = [f"### Receipt #{receipt['index']}: {_flat(receipt['title'])}", ""]
    if receipt.get("summary"):
        lines += [_flat(receipt["summary"]), ""]
    git = receipt.get("git") or {}
    if git.get("head"):
        lines.append(f"- Head commit: `{git['head'][:12]}`")
    if git.get("changed_files"):
        lines.append(f"- Files changed: {len(git['changed_files'])}")
    for t in receipt.get("tests", []):
        mark = "passed" if t["exit_code"] == 0 else f"FAILED (exit {t['exit_code']})"
        lines.append(f"- Test `{_flat(t['command'])}`: {mark}")
    for url in receipt.get("verified_urls", []):
        lines.append(f"- Verified live: {_flat(url)}")
    for claim in receipt.get("claims", []):
        lines.append(f"- Claim: {_flat(claim)}")
    for item in receipt.get("unverified", []):
        lines.append(f"- Not verified: {_flat(item)}")
    if receipt.get("approver"):
        lines.append(f"- Approved by: {_flat(receipt['approver'])}")
    else:
        lines.append("- Approved by: nobody yet")
    lines.append(f"- Receipt hash: `{receipt['hash'][:16]}…`")
    return "\n".join(lines) + "\n"
