from __future__ import annotations

import json
from pathlib import Path

import pytest

from mysql_login_why import cli
from mysql_login_why.accounts import Account, AccountsError, host_matches, read, used
from mysql_login_why.explain import explain
from mysql_login_why.message import parse
from mysql_login_why.options import collect

TABS = """user\thost\tplugin
debian-sys-maint\tlocalhost\tcaching_sha2_password
root\tlocalhost\tauth_socket
shop\t10.0.0.5\tcaching_sha2_password
any\t%\tmysql_native_password
\tlocalhost\tmysql_native_password
"""
TABLE = """+------+-----------+-------------+
| user | host      | plugin      |
+------+-----------+-------------+
| root | localhost | auth_socket |
|      | localhost |             |
+------+-----------+-------------+
2 rows in set (0.00 sec)
"""
VERTICAL = """*************************** 1. row ***************************
  user: root
  host: localhost
plugin: auth_socket
*************************** 2. row ***************************
  user: app
  host: %
plugin: caching_sha2_password
"""


def denied(user: str, host: str = "localhost", sent: str = "YES") -> str:
    return f"ERROR 1045 (28000): Access denied for user '{user}'@'{host}' (using password: {sent})"


def codes(text: str, **kw) -> list[str]:
    msg = parse(text)
    assert msg
    return [f.code for f in explain(msg, **kw)]


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("ERROR 1698 (28000): Access denied for user 'root'@'localhost'", 1698),
        ("SQLSTATE[HY000] [1698] Access denied for user 'root'@'localhost'", 1698),
        ("Access denied for user 'root'@'localhost'", 1698),
        ("Access denied for user 'root'@'localhost' (using password: NO)", 1045),
        ("(1045, \"Access denied for user 'a'@'172.20.0.3' (using password: YES)\")", 1045),
        ("1045 (28000): Access denied for user 'a'@'localhost' (using password: YES)", 1045),
        ("ERROR 1044 (42000): Access denied for user 'shop'@'localhost' to database 'mysql'", 1044),
        ("ERROR 3118 (HY000): Access denied for user 'shop'@'localhost'. Account is locked.", 3118),
        ("ERROR 1130 (HY000): Host '10.0.0.9' is not allowed to connect to this MySQL server", 1130),
        ("ERROR 1524 (HY000) at line 1: Plugin 'auth_socket' is not loaded", 1524),
        ("ERROR 2003 (HY000): Can't connect to MySQL server on '172.17.0.2:3306' (111)", 2003),
    ],
)
def test_codes(text, code):
    msg = parse(text)
    assert msg and msg.code == code


def test_wrapped_message_of_mariadb():
    msg = parse(
        "ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the "
        "following error cannot be verified: 1130 - Host '127.0.0.1' is not allowed to connect to this MariaDB server"
    )
    assert msg and (msg.code, msg.host) == (1130, "127.0.0.1")


def test_not_a_login_message():
    assert parse("ERROR 1064 (42000): You have an error in your SQL syntax") is None


def test_socket_error_numbers():
    text = "ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' ({})"
    assert codes(text.format(13)) == ["socket-rights"]
    assert codes(text.format(2)) == ["not-running"]


@pytest.mark.parametrize(("text", "n"), [(TABS, 5), (TABLE, 2), (VERTICAL, 2)])
def test_read_accounts(text, n):
    rows = read(text)
    assert len(rows) == n
    assert Account("root", "localhost", "auth_socket") in rows


def test_read_accounts_refuses_other_text():
    with pytest.raises(AccountsError):
        read("a\tb\n1\t2\n")


@pytest.mark.parametrize(
    ("pattern", "host", "ok"),
    [
        ("%", "10.0.0.5", True),
        ("10.0.0.%", "10.0.0.5", True),
        ("10.0.0.%", "10.0.1.5", False),
        ("10.0.0.0/255.255.255.0", "10.0.0.77", True),
        ("10.0.0.0/24", "localhost", False),
        ("localhost", "127.0.0.1", False),
        ("web_.lan", "web1.lan", True),
        ("LocalHost", "localhost", True),
    ],
)
def test_host_matches(pattern, host, ok):
    assert host_matches(pattern, host) is ok


def test_order_of_rows():
    rows = [Account("any", "%"), Account("", "localhost"), Account("any", "10.%"), Account("any", "10.0.0.%")]
    assert used(rows, "any", "localhost") == Account("", "localhost")
    assert used(rows, "any", "10.0.0.5") == Account("any", "10.0.0.%")
    assert used([*rows, Account("any", "localhost")], "any", "localhost") == Account("any", "localhost")
    assert used(rows[1:2], "any", "10.0.0.5") is None


def test_rows_give_the_cause():
    rows = read(TABS)
    root = "ERROR 1698 (28000): Access denied for user 'root'@'localhost'"
    assert codes(root, accounts=rows) == codes(root) == ["socket"]
    assert codes(denied("any"), accounts=rows) == ["anonymous"]
    without = [r for r in rows if r.user]
    assert codes(denied("shop"), accounts=without) == ["no-account"]
    assert codes(denied("nobody"), accounts=without) == ["no-account"]
    assert codes(denied("any"), accounts=without) == ["wrong-password"]
    assert codes(denied("any", sent="NO"), accounts=without) == ["no-password"]


def test_docker_volume():
    assert codes(denied("root", "172.20.0.3")) == ["wrong-or-missing", "volume"]
    assert codes(denied("root", "192.0.2.3")) == ["wrong-or-missing"]


def test_option_files(tmp_path):
    more = tmp_path / "conf.d"
    more.mkdir()
    (more / "a.cnf").write_text("[mysqld]\npassword=server\n[mysql]\npassword = 'x#y'\n")
    main = tmp_path / "my.cnf"
    main.write_text(f"[client]\nuser=sp # me\npassword=a$b#SECRET\n!includedir {more}\n!include {main}\n")
    found = collect([main], {"MYSQL_PWD": "SECRET"})
    assert [(s.key, s.value, s.cut) for s in found] == [
        ("user", "sp", False),
        ("password", "", True),
        ("password", "", False),
        ("password", "", False),
    ]
    assert "SECRET" not in repr(found)
    assert codes(denied("sp"), settings=found) == ["wrong-or-missing", "hash", "stored-password", "stored-password"]


def test_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("MYSQL_PWD", raising=False)
    accounts = tmp_path / "accounts.txt"
    accounts.write_text(TABS)
    empty = tmp_path / "empty.cnf"
    empty.write_text("")
    args = ["--accounts", str(accounts), "--option-file", str(empty)]
    assert cli.main([denied("nobody", "10.1.1.1"), *args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["error"], data["password_sent"], data["findings"][0]["code"]) == (1045, True, "no-account")
    assert cli.main([denied("nobody", "10.1.1.1"), *args]) == 0
    assert "There is no account 'nobody'" in capsys.readouterr().out
    assert cli.main(["hello", "--no-local"]) == 1
    assert cli.main([denied("a"), "--accounts", str(tmp_path / "no")]) == 3
    assert cli.main([denied("a"), "--option-file", str(Path("no.cnf"))]) == 3
