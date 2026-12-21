# Contributing

Thanks for helping. Bug reports, false positives/negatives in the grading, and notes on
how a CA or appliance behaves are all welcome as
[issues](https://github.com/rootstrap/cert-readiness/issues). Please leave out real
hostnames, IPs and certificates from your network; a redacted excerpt of the report is
usually enough.

## Ground rules

- **Read-only and defensive.** `certready` makes ordinary TLS handshakes to targets the
  user lists and reads certificate files. Changes that add credentials, exploitation,
  internet-wide discovery or anything that writes to servers, certificates or keys will
  not be accepted.
- **Standard library at runtime.** Python 3.9+ only; `cryptography` stays an optional
  extra. New runtime dependencies need a very good reason.
- **Small, typed, tested.** Code passes `ruff` and `mypy --strict`; behavior changes come
  with tests.
- **No network in tests.** Generate certificates with `tests/helpers.py` (or build
  `CertInfo` values with `tests/factories.py`) and use the loopback servers in
  `tests/helpers.py`. Never point a test at a real host.

## Setup

```sh
git clone https://github.com/rootstrap/cert-readiness
cd cert-readiness
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Checks

Run these before opening a pull request; CI runs the same on Linux (Python 3.9, 3.11,
3.13), Windows and macOS.

```sh
.venv/bin/ruff check .
.venv/bin/ruff format --check .   # or: ruff format . to fix
.venv/bin/mypy
.venv/bin/pytest
```

If you change report output, regenerate the sample reports in `docs/` (a test fails
otherwise):

```sh
.venv/bin/python tests/sample_fleet.py
```

Keep the README in step with the CLI: a test parses every `certready ...` command in it.
Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

## Releasing (maintainers)

1. Set the version in `src/certready/__init__.py` and `pyproject.toml`, move the
   `Unreleased` notes under the new version in `CHANGELOG.md`, and regenerate the samples.
2. Merge to `main`, then tag and push: `git tag v0.1.0 && git push origin v0.1.0`.
3. The [release workflow](.github/workflows/release.yml) runs the checks, checks that the
   tag matches the package version, builds the sdist and wheel and attaches them to the
   GitHub release for the tag (creating it if needed).
