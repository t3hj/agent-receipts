"""Command line interface: init, record, verify, summary."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import __version__
from .core import (_flat, check_ledger_path, markdown_summary,
                   read_receipts,
                   record, verify)


def _parse_test(spec: str) -> dict:
    if "=" not in spec:
        raise argparse.ArgumentTypeError("test must look like 'command=exit_code'")
    command, _, code = spec.rpartition("=")
    try:
        return {"command": command, "exit_code": int(code)}
    except ValueError:
        raise argparse.ArgumentTypeError(
            "test exit code must be an integer, e.g. 'pytest=0'")


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-receipts",
                                     description="Proof ledger for coding-agent work")
    parser.add_argument("--root", default=".", help="repository root (default: .)")
    parser.add_argument("--version", action="version",
                        version=f"agent-receipts {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the ledger directory")

    rec = sub.add_parser("record", help="append a receipt")
    rec.add_argument("--title", required=True)
    rec.add_argument("--summary", default="")
    rec.add_argument("--test", action="append", type=_parse_test, default=[],
                     help="'command=exit_code', repeatable")
    rec.add_argument("--run-test", default="",
                     help="run this command now and record its real exit code")
    rec.add_argument("--url", action="append", default=[], help="URL you checked yourself; recorded, not fetched. Repeatable")
    rec.add_argument("--claim", action="append", default=[])
    rec.add_argument("--unverified", action="append", default=[])
    rec.add_argument("--approver", default="")
    rec.add_argument("--actor", default="agent")

    ver = sub.add_parser("verify", help="verify the hash chain")
    ver.add_argument("--expect-head", default="",
                     help="head hash recorded elsewhere; catches tail deletion")
    ver.add_argument("--expect-count", type=int, default=None,
                     help="receipt count recorded elsewhere")
    sub.add_parser("summary", help="print Markdown summary of the latest receipt")
    sub.add_parser("list", help="list receipts")

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.command == "init":
        path = check_ledger_path(root)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)
        # Init over an existing ledger that no longer
        # verifies still printed "ready": the next record
        # then refused and verify failed, so the ready
        # was a claim nothing had checked. An empty
        # ledger is ready to record into; a non-empty
        # one is ready only if its chain is intact.
        if path.stat().st_size and read_receipts(root):
            ok, problems = verify(root)
            if not ok:
                for problem in problems:
                    print(f"FAIL: {problem}", file=sys.stderr)
                return 1
        print(f"Ledger ready at {path}")
        return 0

    if args.command == "record":
        tests = list(args.test)
        if args.run_test:
            proc = subprocess.run(args.run_test, shell=True, cwd=root)
            tests.append({"command": args.run_test, "exit_code": proc.returncode})
        receipt = record(root, title=args.title, summary=args.summary, tests=tests,
                         urls=args.url, claims=args.claim,
                         unverified=args.unverified, approver=args.approver,
                         actor=args.actor)
        print(json.dumps(receipt, indent=2))
        return 0

    if args.command == "verify":
        ok, problems = verify(root, expect_head=args.expect_head,
                              expect_count=args.expect_count)
        if ok:
            print(f"OK: {len(read_receipts(root))} receipt(s), chain intact")
            return 0
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1

    if args.command in ("summary", "list"):
        # A summary of a ledger that does not verify would dress up
        # tampered or malformed receipts as proof. Refuse, cleanly.
        ok, problems = verify(root)
        if not ok:
            for problem in problems:
                print(f"FAIL: {problem}", file=sys.stderr)
            return 1
        receipts = read_receipts(root)
        if args.command == "summary":
            print(markdown_summary(receipts[-1]), end="")
        else:
            for r in receipts:
                # Flattened: a title with a newline or an ANSI
                # escape forged extra receipt lines in the list.
                print(f"#{r['index']} {_flat(r['timestamp'])} "
                      f"{_flat(r['title'])} [{r['hash'][:12]}]")
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (ValueError, OSError) as exc:
        # A ledger directory that is a file, an unwritable
        # root, a --run-test in a missing directory: these
        # raised a traceback where every other bad input
        # gets a clean error and exit 2.
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
