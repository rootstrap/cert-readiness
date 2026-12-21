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

### Readiness analysis

Every leaf certificate is graded **READY**, **ATTENTION** or **BLOCKER** against the CA/B
Forum schedule (398 days, then 200 days from 2026-03-15, 100 days from 2027-03-15 and 47
days from 2029-03-15) and a `--target-lifetime` of 47 (default), 100 or 200 days.
`--as-of YYYY-MM-DD` grades as if it were that date.

| Finding | Severity |
| --- | --- |
| `lifetime_too_long` | blocker if a like-for-like reissue at expiry would exceed the limit then in force; attention if only longer than the target, or for private/self-signed certs; info for ACME-length (≤ 90-day) certs from ACME-only CAs, which shorten lifetimes themselves |
| `expired` / `expiring_soon` | blocker when expired or under 7 days left; attention under 14; info under 30 |
| `weak_key` / `weak_signature` | blocker: RSA < 2048, DSA, EC < 256, SHA-1/MD5 signatures |
| `self_signed` / `untrusted_ca` | attention: not trusted by the system store (or `--ca-file`) |
| `name_mismatch` | attention: the host or SNI is not in the certificate's names |
| `manual_renewal` | attention: lifetime over 90 days, which no ACME CA issues (even from an ACME-only CA); certificates in place over twice the fleet median age are noted in the message, but age alone does not raise the finding |
| `wildcard`, `shared_cert` | info: one certificate deployed on several hosts |

The summary shows grade counts, % ready, the worst offenders and a renewal workload
estimate: renewals per year for each distinct certificate at its current lifetime and at
47 days, overall and for the manual-looking ones. The JSON report has all of this under `analysis`.

### Reports

```sh
certready scan -f fleet.txt                                  # plain table (default)
certready scan -f fleet.txt --format html -o report.html     # one self-contained page
certready scan -f fleet.txt --format csv -o certs.csv        # one row per target or file
certready scan -f fleet.txt --json                           # same as --format json
```

- **table**: one aligned row per target and certificate file, the findings per host, then
  the fleet summary. Control characters from certificate fields are shown as escapes
  (`\x1b`, `\n`) so a hostile certificate cannot rewrite terminal output.
- **json**: `targets`, `files` and `analysis` (plus `baseline` when comparing).
- **csv**: one row per target or file; findings as `code:severity` joined by `;`. Cells
  starting with `=`, `+`, `-` or `@` (after any spaces) get a leading `'` so spreadsheets
  do not run them as formulas; control characters are escaped as in the table.
- **html**: a single file with inline CSS and a small inline script for sorting (click a
  column header). It has the fleet summary and the full table, and loads nothing external.

### Baselines and CI

```sh
certready scan -f fleet.txt --save-baseline baseline.json
certready scan -f fleet.txt --baseline baseline.json --fail-on attention
certready scan -f fleet.txt --baseline state.json --save-baseline state.json   # rolling
```

`--save-baseline FILE` writes the JSON report; any earlier `--json` output also works as a
baseline. `--baseline FILE` compares findings by host and finding code:

- **new**: findings missing from the baseline (all findings of a newly listed host count).
- **changed**: the severity differs (messages are ignored, since they include day counts).
- **fixed**: a host graded in both scans no longer has the finding.

Hosts in the baseline that were not graded this time (unreachable or no longer listed) are
listed separately; their findings are not reported as fixed.

`--fail-on blocker|attention` sets the exit code for CI and scheduled jobs. Without a
baseline, any finding at least that severe fails. With `--baseline`, only new or worsened
findings that severe count, so a scheduled run alerts on changes rather than on known
debt. Unreachable targets have no findings, so they never trigger `--fail-on`; with a
baseline they are listed under "not graded this time". The report is always written first.

| Exit code | Meaning |
| --- | --- |
| 0 | scan completed (and `--fail-on` not reached) |
| 1 | `--fail-on` threshold reached |
| 2 | usage or input error: bad arguments, targets, CA file, baseline, or output path |

### Remediation guidance

```sh
certready explain                    # everything
certready explain manual_renewal     # one finding code
certready explain acme iis appliances internal-ca shorten
```

`explain` prints practical guidance for every finding code. It also covers ACME clients
(certbot, acme.sh, win-acme, Posh-ACME, cert-manager), IIS and appliances, internal CA
automation (step-ca, AD CS) and when to shorten lifetimes. It only prints text and never
changes anything.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

The runtime uses only the Python 3.9+ standard library. `cryptography` is needed only for tests (`dev` extra) and optional certificate parsing (`pip install "certready[crypto]"`).
