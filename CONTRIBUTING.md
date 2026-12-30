# Contributing to mysql-login-why

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.14. With Docker, `bash tests/server.sh mysql:8.4` compares the
diagnosis with a real server.

## Good first issues

- Read the login path list of `mysql_config_editor print --all`
- Recognise the messages of more drivers in `message.py`
- Test against more versions in `tests/server.sh`

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- A new cause needs a real example in the tests.
- Keep the tool dependency-free (standard library only).
