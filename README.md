# cert-readiness

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

Free, read-only auditor that finds which servers, appliances and internal endpoints still serve long-lived or manually issued TLS certificates, so you know what breaks when maximum certificate lifetimes drop to 200, 100 and 47 days.

Work in progress, built in the open with Rootshift. Inspired by [this r/sysadmin thread](https://www.reddit.com/r/sysadmin/comments/1ymz7e2/).

## Usage (work in progress)

```sh
pip install "certready[crypto]"   # cryptography is needed to parse certificates
certready scan web01.corp 10.0.0.0/28 -p common --timeout 5 --workers 16
certready scan --cert-file /etc/ssl/certs/site.pem --cert-file C:/exported-certs/
certready scan -f fleet.txt --ca-file internal-root.pem --json
```

Each target gets an ordinary TLS handshake with verification disabled to read the presented
chain (leaf and intermediates; leaf only on Python 3.9), then a second, verifying handshake
to check whether the chain is trusted by the system trust store (or `--ca-file`).
Per-target status is one of `ok`, `timeout`, `refused`, `unreachable` (DNS or network
error), `handshake_error` or `no_tls`. `--cert-file` reads PEM/DER files and directories;
PKCS#12/PFX files are reported but not opened.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

The runtime uses only the Python 3.9+ standard library. `cryptography` is needed only for tests (`dev` extra) and optional certificate parsing (`pip install "certready[crypto]"`).
