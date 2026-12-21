# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-21

First release.

### Added

- `certready scan`: targets as hosts, `host:port`, IPs, IPv6, CIDR networks (refused above
  a /24 without `--allow-large`, capped at a /16) and targets files with `name=` labels;
  `-p` extra ports and `-p common`; `--list-targets` dry run.
- TLS collector: ordinary handshakes on a thread pool, presented chain (leaf only on
  Python 3.9), trust check against the system store or `--ca-file`, per-target status
  (`ok`, `timeout`, `refused`, `unreachable`, `handshake_error`, `no_tls`).
- `--cert-file` for PEM/DER files, bundles and directories (PKCS#12 reported, not opened).
- Readiness analysis against the CA/B Forum 200/100/47-day schedule with
  `--target-lifetime` and `--as-of`: READY/ATTENTION/BLOCKER grades, findings for
  lifetime, expiry, weak crypto, trust, name mismatch, manual renewal, wildcard and shared
  certificates, and a fleet summary with a renewal workload estimate.
- Reports as table, JSON, CSV (formula-safe) and a self-contained sortable HTML page.
- `--save-baseline` / `--baseline` change tracking and `--fail-on blocker|attention` exit
  codes for CI and scheduled jobs.
- `certready explain` remediation guidance (ACME clients, IIS, appliances, internal CAs).
- README, sample reports in `docs/`, example targets file, contributing and security
  guides, and a release workflow that attaches the sdist and wheel to GitHub releases.

[Unreleased]: https://github.com/rootstrap/cert-readiness/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rootstrap/cert-readiness/releases/tag/v0.1.0
