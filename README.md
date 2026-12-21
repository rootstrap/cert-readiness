# cert-readiness

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

Free, read-only auditor that finds which servers, appliances and internal endpoints still serve long-lived or manually issued TLS certificates, so you know what breaks when maximum certificate lifetimes drop to 200, 100 and 47 days.

Work in progress, built in the open with Rootshift. Inspired by [this r/sysadmin thread](https://www.reddit.com/r/sysadmin/comments/1ymz7e2/).

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

The runtime uses only the Python 3.9+ standard library. `cryptography` is needed only for tests (`dev` extra) and optional certificate parsing (`pip install "certready[crypto]"`).
