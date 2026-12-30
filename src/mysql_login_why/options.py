"""Look for settings that send a password or a user without being asked. Values of passwords are never kept."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

GROUPS = {"client", "mysql", "mariadb", "client-server", "client-mariadb"}


@dataclass(frozen=True)
class Setting:
    where: str
    key: str
    value: str = ""
    """Empty for passwords."""
    cut: bool = False
    """The password has a # outside quotes, so the client reads only the part before it."""


def default_files(home: Path | None = None) -> list[Path]:
    return [Path("/etc/my.cnf"), Path("/etc/mysql/my.cnf"), (home or Path.home()) / ".my.cnf"]


def read_file(path: Path, seen: set[Path] | None = None) -> list[Setting]:
    seen = set() if seen is None else seen
    path = path.absolute()
    if path in seen:
        return []
    seen.add(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[Setting] = []
    active = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if m := re.match(r"!include(dir)?\s+(\S.*)", line):
            target = Path(m[2])
            files = sorted(target.glob("*.cnf")) if m[1] else [target]
            for f in files:
                out += read_file(f, seen)
        elif m := re.match(r"\[([^\]]+)\]", line):
            active = m[1].strip().lower() in GROUPS
        elif active and (m := re.match(r"(password|user|host)\s*=\s*(.*)", line)):
            key, value = m[1], m[2]
            quoted = value[:1] in ("'", '"')
            place = f"{path}:{number}"
            if key == "password":
                out.append(Setting(place, key, cut="#" in value and not quoted))
            else:
                out.append(Setting(place, key, value.strip("'\"") if quoted else value.split("#")[0].strip()))
    return out


def collect(files: list[Path], env: Mapping[str, str] | None = None) -> list[Setting]:
    env = os.environ if env is None else env
    out = [s for f in files for s in read_file(f)]
    if env.get("MYSQL_PWD"):
        out.append(Setting("the variable MYSQL_PWD", "password"))
    if env.get("MYSQL_HOST"):
        out.append(Setting("the variable MYSQL_HOST", "host", env["MYSQL_HOST"]))
    return out
