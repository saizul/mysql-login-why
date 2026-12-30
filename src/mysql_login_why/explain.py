"""Turn the facts into causes."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .accounts import SOCKET_PLUGINS, Account, used
from .message import Message
from .options import Setting

LIST = 'sudo mysql -e "SELECT user, host, plugin FROM mysql.user"'
OWN_USER = (
    "For a program, make an own account: CREATE USER 'app'@'localhost' IDENTIFIED BY '...'; "
    "GRANT ALL PRIVILEGES ON mydb.* TO 'app'@'localhost';"
)


@dataclass
class Finding:
    code: str
    text: str
    fixes: list[str] = field(default_factory=list)


def explain(
    msg: Message, accounts: list[Account] | None = None, settings: list[Setting] | None = None
) -> list[Finding]:
    settings = settings or []
    out: list[Finding] = []
    if msg.code in (1045, 1698) and accounts is not None and msg.user is not None and msg.host is not None:
        out += _by_row(msg, accounts)
    if not out:
        out.append(_by_code(msg))
    if msg.code == 1045:
        out += _by_settings(msg, settings)
        out += _by_place(msg)
    return out


def _by_row(msg: Message, accounts: list[Account]) -> list[Finding]:
    user, host = msg.user or "", msg.host or ""
    row = used(accounts, user, host)
    if row is None:
        same = [a.name for a in accounts if a.user == user]
        if same:
            text = f"'{user}' exists only as {', '.join(same)}. None of these fits a login from '{host}'."
        else:
            text = f"There is no account '{user}'. The server never says so, it only answers 'Access denied'."
        return [
            Finding(
                "no-account",
                text,
                [f"CREATE USER '{user}'@'{host}' IDENTIFIED BY '...'; and GRANT the rights it needs"],
            )
        ]
    if row.user == "" and user:
        text = f"The anonymous account {row.name} is more specific than yours, so the server takes it first."
        return [Finding("anonymous", text, [f"DROP USER {row.name};", f"Or create '{user}'@'{host}'"])]
    if row.plugin in SOCKET_PLUGINS:
        return [_socket(msg, row.name)]
    if msg.code == 1698:
        return []
    text = f"The server used the account {row.name}" + (f" ({row.plugin})" if row.plugin else "") + "."
    if msg.password is False:
        return [Finding("no-password", f"{text} It needs a password, and none was sent.", ["Add -p, without a value"])]
    return [
        Finding(
            "wrong-password",
            f"{text} The password that was sent is not the right one.",
            [f"If you know the administrator: ALTER USER {row.name} IDENTIFIED BY '...';"],
        )
    ]


def _socket(msg: Message, name: str) -> Finding:
    return Finding(
        "socket",
        f"{name} logs in by the name of the system user and through the socket, not with a password. "
        "A password is not even looked at.",
        [
            f"As administrator: sudo mysql{'' if msg.user in (None, 'root') else f' -u {msg.user}'} (without -h)",
            OWN_USER,
        ],
    )


def _by_code(msg: Message) -> Finding:
    who = f"'{msg.user}'@'{msg.host}'" if msg.user is not None else "this account"
    if msg.code == 1698:
        if msg.user == "root":
            return _socket(msg, who)
        return Finding(
            "socket-or-missing",
            f"{who} either logs in through the socket as the system user of that name, or does not exist (MariaDB).",
            [f"Look at the accounts: {LIST}", OWN_USER],
        )
    if msg.code == 1045 and msg.password is False:
        return Finding(
            "no-password",
            f"No password was sent for {who}, and the account needs one or does not exist.",
            ["Add -p, without a value: mysql -u NAME -p", "In a program: is the variable with the password empty?"],
        )
    if msg.code == 1045:
        return Finding(
            "wrong-or-missing",
            f"A password was sent for {who}. Either it is wrong, or there is no such account for this host. "
            "The server does not say which.",
            [f"Look at the accounts: {LIST}", "Save that output and run this tool again with --accounts FILE"],
        )
    if msg.code == 1044:
        name = msg.database or "mydb"
        return Finding(
            "no-right",
            f"The login works. {who} has no right on the database '{name}', or the name is misspelled.",
            [f"SHOW GRANTS FOR {who};", f"GRANT ALL PRIVILEGES ON `{name}`.* TO {who};"],
        )
    if msg.code == 1130:
        return Finding(
            "host",
            f"No account at all is allowed from '{msg.host or 'this host'}'. The password was not checked yet.",
            [
                "On the same machine: use localhost instead of 127.0.0.1, so the client takes the socket",
                f"From another machine: CREATE USER 'app'@'{msg.host or 'IP'}' IDENTIFIED BY '...';",
            ],
        )
    if msg.code == 3118:
        return Finding("locked", f"{who} is locked.", [f"ALTER USER {who} ACCOUNT UNLOCK;"])
    if msg.code in (1820, 1862):
        return Finding("expired", "The password is right but expired.", ["ALTER USER USER() IDENTIFIED BY '...';"])
    if msg.code == 1524:
        plugin = msg.plugin or "the plugin"
        fixes = ["ALTER USER ... IDENTIFIED WITH caching_sha2_password BY '...';"]
        if plugin in SOCKET_PLUGINS:
            fixes = ["Is the server running with --skip-grant-tables? Then set a password first and restart normally"]
        return Finding("plugin", f"The account needs {plugin}, and the server has not loaded it.", fixes)
    if msg.code in (1251, 2059):
        return Finding(
            "old-client",
            "The client is too old for the login method of the account, often caching_sha2_password.",
            ["Update the client library or the driver of your program"],
        )
    if msg.errno == 13:
        return Finding(
            "socket-rights",
            "This is not a login problem. Your system user may not open the socket file or its folder.",
            ["ls -ld /var/run/mysqld /var/run/mysqld/mysqld.sock"],
        )
    fixes = ["systemctl status mysql (or mariadb)"]
    if msg.code == 2002:
        fixes.append("In a container: localhost is the container itself. Use the name of the database service as host")
    return Finding("not-running", "This is not a login problem. No server answers at this address.", fixes)


def _by_settings(msg: Message, settings: list[Setting]) -> list[Finding]:
    out = []
    for s in settings:
        if s.key != "password":
            continue
        if s.cut:
            text = f"The password in {s.where} contains a # without quotes. The client reads only the part before it."
            out.append(Finding("hash", text, ['Write it in quotes: password="..."']))
        elif msg.password:
            text = f"A password comes from {s.where}, also if you did not type one."
            out.append(Finding("stored-password", text, ["Test without it: mysql --no-defaults -u NAME -p"]))
    return out


def _by_place(msg: Message) -> list[Finding]:
    try:
        private = ipaddress.ip_address(msg.host or "") in ipaddress.ip_network("172.16.0.0/12")
    except ValueError:
        return []
    if not private or not msg.password:
        return []
    text = (
        f"{msg.host} looks like a Docker network. The database image reads MYSQL_ROOT_PASSWORD and MYSQL_PASSWORD "
        "only when the volume is empty. A later change in the Compose file does nothing."
    )
    return [Finding("volume", text, ["Use the first password, then change it with ALTER USER"])]
