# mysql-login-why

[![CI](https://github.com/saizul/mysql-login-why/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/mysql-login-why/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find out why MySQL or MariaDB says `Access denied for user`.**

The server gives the same answer to a wrong password, a missing account and an account for another host. This tool reads
the message, and if you give it the list of accounts, it finds the row that the server used.

It never connects to a server, changes nothing and never shows a password.

| Cause | Typical message |
| --- | --- |
| The account logs in through the socket, not with a password | `ERROR 1698` for `root` |
| No account for this user and host | `ERROR 1045`, also with the right password |
| An anonymous account is taken first | `ERROR 1045`, also with the right password |
| No password was sent | `using password: NO` |
| An old password in `my.cnf` or `MYSQL_PWD` is sent | `using password: YES`, although you typed none |
| A `#` without quotes cuts the password in `my.cnf` | `using password: YES` |
| Docker ignores a new `MYSQL_ROOT_PASSWORD` for an old volume | `'root'@'172.…'` |
| The login works, but not for this database | `ERROR 1044` |
| Not a login problem at all | `ERROR 2002`, `ERROR 2003` |

It also knows 1130, 1251, 1524, 1820, 1862, 2059 and 3118, and it reads the messages of PHP and Python drivers.

## Install

```bash
pipx install git+https://github.com/saizul/mysql-login-why
```

Python 3.10+, standard library only. The package is not on PyPI.

## Usage

```bash
mysql-login-why "ERROR 1698 (28000): Access denied for user 'root'@'localhost'"
mysql -u app -p shop 2>&1 | mysql-login-why -

# better: with the accounts of the server
sudo mysql -e "SELECT user, host, plugin FROM mysql.user" > accounts.txt
mysql -u app -p shop 2>&1 | mysql-login-why - --accounts accounts.txt
```

The list may be tab separated, a table or vertical (`\G`). It contains no passwords.

| Option | Meaning |
| --- | --- |
| `--accounts FILE` | saved list of accounts |
| `--option-file FILE` | read this file instead of `/etc/my.cnf`, `/etc/mysql/my.cnf` and `~/.my.cnf` |
| `--no-local` | do not look at option files and variables, for a message from another computer |
| `--json` | machine-readable output |

Exit codes: `0` explained, `1` no known message in the text, `2` bad arguments, `3` cannot read a file.

## Example

```text
ERROR 1045 for 'any'@'localhost'

- The anonymous account ''@'localhost' is more specific than yours, so the server takes it first.
    DROP USER ''@'localhost';
    Or create 'any'@'localhost'
```

## Limits

- Without `--accounts` it cannot tell a wrong password from a missing account. The server does not say it either.
- MariaDB shows only one login method per account in `mysql.user`. `SHOW CREATE USER root@localhost` shows all.
- Host names in accounts are compared as text. The tool makes no DNS lookup.
- The encrypted file `~/.mylogin.cnf` is not read.
- It knows the English messages.

CI makes accounts on real servers (MySQL 8.4, MariaDB 11.8), collects the refusals and checks the diagnosis.

## Related

- [mysql-conn-check](https://github.com/saizul/mysql-conn-check): ERROR 1040, too many connections
- [pg-conn-check](https://github.com/saizul/pg-conn-check): why a connection to PostgreSQL fails

## License

MIT, by [Saizul Amin](https://saizul.com/).
