"""Command line."""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path

from . import __version__
from .accounts import AccountsError, read
from .explain import Finding, explain
from .message import parse
from .options import collect, default_files


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mysql-login-why",
        description="Find out why MySQL or MariaDB says 'Access denied'. Never connects, never shows a password.",
        epilog="Exit codes: 0 explained, 1 the text is not a known message, 2 bad arguments, 3 cannot read a file.",
    )
    p.add_argument("message", help="the error message, or - to read it from standard input")
    p.add_argument("--accounts", metavar="FILE", help="saved output of: SELECT user, host, plugin FROM mysql.user")
    p.add_argument(
        "--option-file", metavar="FILE", action="append", help="read this file instead of the usual my.cnf files"
    )
    p.add_argument("--no-local", action="store_true", help="do not look at option files and variables of this computer")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--version", action="version", version=f"mysql-login-why {__version__}")
    return p


def _show(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        lines.append(textwrap.fill(f.text, 108, initial_indent="- ", subsequent_indent="  ", break_on_hyphens=False))
        lines += [f"    {fix}" for fix in f.fixes]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    msg = parse(sys.stdin.read() if args.message == "-" else args.message)
    if msg is None:
        print("mysql-login-why: no known login error of MySQL or MariaDB in this text", file=sys.stderr)
        return 1
    accounts = None
    if args.accounts:
        try:
            accounts = read(Path(args.accounts).read_text(encoding="utf-8", errors="replace"))
        except (OSError, AccountsError) as exc:
            print(f"mysql-login-why: {exc}", file=sys.stderr)
            return 3
    files = [Path(f) for f in args.option_file] if args.option_file else default_files()
    if missing := [f for f in args.option_file or [] if not Path(f).is_file()]:
        print(f"mysql-login-why: no such file: {missing[0]}", file=sys.stderr)
        return 3
    settings = [] if args.no_local else collect(files)
    findings = explain(msg, accounts, settings)
    if args.json:
        data = {
            "error": msg.code,
            "user": msg.user,
            "host": msg.host,
            "password_sent": msg.password,
            "findings": [{"code": f.code, "text": f.text, "fixes": f.fixes} for f in findings],
        }
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    who = f" for '{msg.user}'@'{msg.host}'" if msg.user is not None else ""
    print(f"ERROR {msg.code}{who}\n")
    print(_show(findings))
    return 0
