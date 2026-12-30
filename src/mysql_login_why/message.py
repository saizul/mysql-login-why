"""Read the error message of a client, a driver or a framework."""

from __future__ import annotations

import re
from dataclasses import dataclass

_ACCOUNT = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<host>[^']*)'")
_CODES = (
    re.compile(r"ERROR (\d{4})\b"),
    re.compile(r"\[(\d{4})\]"),
    re.compile(r"\((\d{4}), ?['\"]"),
    re.compile(r"\b(\d{4}) \([0-9A-Z]{5}\)"),
    re.compile(r"\b(\d{4}) - "),
)
_TEXTS = (
    ("Account is locked", 3118),
    ("is not allowed to connect to this M", 1130),
    ("You must reset your password", 1820),
    ("Your password has expired", 1862),
    ("Client does not support authentication protocol", 1251),
    ("Authentication plugin", 2059),
    ("Can't connect to local", 2002),
    ("Can't connect to MySQL server on", 2003),
    ("Can't connect to server on", 2003),
)
_KNOWN = {1044, 1045, 1130, 1251, 1524, 1698, 1820, 1862, 2002, 2003, 2059, 3118}


@dataclass(frozen=True)
class Message:
    code: int
    user: str | None = None
    host: str | None = None
    password: bool | None = None
    """True: a password was sent, False: none was sent, None: the message does not say it."""
    database: str | None = None
    errno: int | None = None
    """Number of the operating system, for example 13 in "through socket '...' (13)"."""
    plugin: str | None = None


def parse(text: str) -> Message | None:
    """Return the facts in the message, or None if it is not about a login."""
    account = _ACCOUNT.search(text)
    sent = re.search(r"\(using password: (YES|NO)\)", text)
    code = next((n for rx in _CODES for m in rx.findall(text) if (n := int(m)) in _KNOWN), 0)
    # A driver may wrap the real error: 2002 (...): ... 1130 - Host ... is not allowed
    code_in_text = next((n for needle, n in _TEXTS if needle in text), 0)
    if code_in_text == 1130 or not code:
        code = code_in_text
    database = re.search(r"to database '([^']*)'", text)
    if not code and account:
        code = 1044 if database else 1045 if sent else 1698
    if not code:
        return None
    host = account["host"] if account else None
    if code == 1130 and (refused := re.search(r"Host '([^']+)' is not allowed", text)):
        host = refused[1]
    errno = re.search(r"Can't connect to .*?\((\d+)(?: \"[^\"]*\")?\)", text, re.DOTALL)
    plugin = re.search(r"[Pp]lugin '([^']+)'", text)
    return Message(
        code=code,
        user=account["user"] if account else None,
        host=host,
        password=sent[1] == "YES" if sent else None,
        database=database[1] if database else None,
        errno=int(errno[1]) if errno else None,
        plugin=plugin[1] if plugin else None,
    )
