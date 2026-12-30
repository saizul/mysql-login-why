"""Read a saved list of accounts and find the row that the server uses for a login."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

SOCKET_PLUGINS = {"auth_socket", "unix_socket"}


class AccountsError(ValueError):
    pass


@dataclass(frozen=True)
class Account:
    user: str
    host: str
    plugin: str = ""

    @property
    def name(self) -> str:
        return f"'{self.user}'@'{self.host}'"


def read(text: str) -> list[Account]:
    """Read the output of SELECT user, host, plugin FROM mysql.user (table, tab separated or vertical)."""
    if re.search(r"^\*{5,}.*row \*{5,}", text, re.MULTILINE):
        rows = _vertical(text)
    else:
        table = any(line.startswith("|") for line in text.splitlines())
        rows = []
        for line in text.splitlines():
            if table and line.startswith("|"):
                rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
            elif not table and "\t" in line:
                rows.append([cell.strip() for cell in line.split("\t")])
    head = next((i for i, row in enumerate(rows) if {"user", "host"} <= {c.lower() for c in row}), None)
    if head is None:
        raise AccountsError(
            "no columns user and host found; save the output of: SELECT user, host, plugin FROM mysql.user"
        )
    names = [c.lower() for c in rows[head]]
    out = []
    for row in rows[head + 1 :]:
        if len(row) != len(names):
            continue
        cells = dict(zip(names, row, strict=True))
        out.append(Account(cells["user"], cells["host"], cells.get("plugin", "")))
    return out


def _vertical(text: str) -> list[list[str]]:
    names: list[str] = []
    rows: list[list[str]] = []
    for block in re.split(r"^\*{5,}.*$", text, flags=re.MULTILINE)[1:]:
        cells = re.findall(r"^\s*(\w+): ?(.*)$", block, re.MULTILINE)
        if cells and not names:
            names = [n for n, _ in cells]
            rows.append(names)
        if [n for n, _ in cells] == names:
            rows.append([v.strip() for _, v in cells])
    return rows


def host_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower(), host.lower()
    if pattern in ("", "%") or pattern == host:
        return True
    if "/" in pattern:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, host) is not None


def _rank(account: Account) -> tuple[int, int, int]:
    """The most specific host comes first, and a name before the anonymous user."""
    host = account.host
    wild = min((i for i in (host.find("%"), host.find("_")) if i >= 0), default=-1)
    literal = wild < 0 and "/" not in host and host != ""
    return (0 if literal else 1, 0 if literal else -(wild if wild >= 0 else len(host)), 0 if account.user else 1)


def used(accounts: list[Account], user: str, host: str) -> Account | None:
    """The row that the server takes for this user from this host."""
    fitting = [a for a in accounts if a.user in ("", user) and host_matches(a.host, host)]
    return min(fitting, key=_rank, default=None)
