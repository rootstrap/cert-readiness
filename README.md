# cert-readiness

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

`certready` is a free, read-only auditor that finds which servers, IIS hosts, appliances and
internal endpoints still serve long-lived or manually issued TLS certificates, so you know
what breaks before maximum certificate lifetimes drop to 200, 100 and 47 days.

## Why

The CA/Browser Forum has voted to shorten the maximum lifetime of publicly trusted TLS
certificates:

| From | Maximum lifetime |
| --- | --- |
| before 2026-03-15 | 398 days |
| 2026-03-15 | 200 days |
| 2027-03-15 | 100 days |
| 2029-03-15 | 47 days |

A certificate renewed by hand once a year becomes one renewed by hand eight times a year.
Anything still bought, pasted into a web UI or imported into IIS manually will either break
at expiry or turn into constant busywork. ACME-automated endpoints (Let's Encrypt, ZeroSSL,
cert-manager, win-acme, ...) are fine; the hard part is finding the others: the forgotten
appliance UI, the IIS box with a 2-year internal-CA cert, the wildcard pasted onto six
servers.

`certready` lists every endpoint and certificate file you point it at, grades each one
**READY**, **ATTENTION** or **BLOCKER** for the shorter lifetimes, and estimates the renewal
workload at 47 days. It needs no agents, credentials or inventory system, and it only reads.

It was inspired by the r/sysadmin thread
["With 47-day certs on the way, is anyone still paying for SSL, or is it Let's Encrypt everywhere now?"](https://www.reddit.com/r/sysadmin/comments/1ymz7e2/).

## Install

Python 3.9 or newer. The runtime uses only the standard library, plus
[`cryptography`](https://cryptography.io) (the `crypto` extra) to parse certificates, which
`scan` needs.

```sh
# Latest from GitHub
pip install "certready[crypto] @ git+https://github.com/rootstrap/cert-readiness"

# A tagged release: wheels and sdists are attached to each GitHub release
pip install "certready[crypto] @ https://github.com/rootstrap/cert-readiness/releases/download/v0.1.0/certready-0.1.0-py3-none-any.whl"
```

`pipx install "certready[crypto] @ git+https://github.com/rootstrap/cert-readiness"` works
too and keeps it in its own environment. Check with `certready --version`.

## Quickstart

```sh
certready scan www.example.com                    # one host, port 443
certready scan -f examples/targets.txt -p common  # a targets file, plus 8443, 636, 993, ...
certready scan -f examples/targets.txt --format html -o report.html
certready explain manual_renewal                  # what to do about a finding
```

See [`examples/targets.txt`](examples/targets.txt) for the targets file format.

## Sample report

[`docs/sample-report.html`](https://github.com/rootstrap/cert-readiness/blob/main/docs/sample-report.html)
is a full HTML report for a fictional fleet
([view rendered](https://htmlpreview.github.io/?https://github.com/rootstrap/cert-readiness/blob/main/docs/sample-report.html)),
and [`docs/sample-report.txt`](https://github.com/rootstrap/cert-readiness/blob/main/docs/sample-report.txt)
is the same scan as a table. Both are generated from fixture data by
[`tests/sample_fleet.py`](https://github.com/rootstrap/cert-readiness/blob/main/tests/sample_fleet.py),
and a test keeps them current. An excerpt:

```text
TARGET                           STATUS       GRADE      EXPIRES     LEFT   LIFETIME  KEY      ...
www.example.com:443              ok           READY      2027-03-10  79d    90d       EC256    ...
shop.example.com:443             ok           BLOCKER    2027-03-27  96d    397d      EC256    ...
iis01=intranet.corp.example:443  ok           ATTENTION  2028-12-09  719d   730d      EC256    ...
ilo-db01=10.0.20.15:443          ok           BLOCKER    2031-06-27  1649d  3650d     RSA1024  ...
ilo-db02=10.0.20.16:443          timeout      -          -           -      -         -        ...

summary: 7 graded (1 READY, 1 ATTENTION, 5 BLOCKER), 14.3% ready, 2 without a cert
policy as of 2026-12-21: max validity 200d, 100d from 2027-03-15; target 47d
renewals/year for 6 cert(s): 7 now, 46.6 at 47d; 5 manual-looking: 3 now, 38.9 at 47d
```

## Scanning

### Single host

```sh
certready scan www.example.com
certready scan mail.example.com:993 ldap.corp.example:636
certready scan intranet=10.0.5.20:443 --sni intranet.corp.example
certready scan www.example.com -p common          # also 8443, 636, 993, 995, 465, 3389
```

Targets can be `host`, `host:port`, an IP, `[IPv6]:port`, a CIDR network, and
`name=host:port` to label a row. Without a port, 443 is used plus any `-p` ports.

### A network (CIDR)

```sh
certready scan 10.0.20.0/28 --timeout 3 --workers 32
certready scan 10.0.20.0/24 --list-targets        # show what would be scanned, connect to nothing
```

Networks larger than a /24 (256 addresses; a /120 for IPv6) are refused unless you pass
`--allow-large`, and nothing larger than a /16 is expanded even then.

### A targets file

```sh
certready scan -f examples/targets.txt
certready scan -f web.txt -f appliances.txt --ca-file corp-root.pem
```

One target per line, `#` comments, UTF-8 or UTF-16 (PowerShell `>` output works).
`--ca-file` checks trust against your internal root instead of the system trust store, so
internal-CA certificates show as trusted and private.

### Certificate files

```sh
certready scan --cert-file /etc/ssl/certs/site.pem
certready scan --cert-file C:/exported-certs/ --cert-file /etc/nginx/ssl/
certready scan web01.corp.example --cert-file exported-certs/
```

PEM and DER files, bundles and directories are read (`.pem .crt .cer .cert .der
.ca-bundle` when walking a directory). Only `CERTIFICATE` blocks are decoded: private keys
are never parsed. PKCS#12/PFX files are listed as unsupported rather than opened. This is
how to cover hosts you cannot reach over the network, e.g. certificates exported from IIS
or an appliance backup.

### Scheduled checks with `--fail-on` and a baseline

```sh
# once: record today's state, known debt included
certready scan -f fleet.txt --save-baseline baseline.json
# nightly: exit 1 only for new or worsened findings at attention level or worse
certready scan -f fleet.txt --baseline baseline.json --fail-on attention --format html -o report.html
# without a baseline: exit 1 if anything is a blocker
certready scan -f fleet.txt --fail-on blocker
```

A cron entry that mails the report when something new turns up:

```cron
0 6 * * 1-5  certready scan -f /etc/certready/fleet.txt --baseline /var/lib/certready/baseline.json --fail-on attention > /tmp/certready.txt || mail -s "certready: new certificate findings" ops@example.com < /tmp/certready.txt
```

The same command works as a CI job, a Windows scheduled task or a Kubernetes CronJob: the
exit code is the signal and the report (`-o`) is the artifact.

## Reference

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

## Security and scope

- **Read-only.** `certready` makes ordinary TLS handshakes (one to read the presented chain
  with verification off, one verifying handshake to check trust) and reads the certificate
  files you name. It sends no application data, tries no credentials, probes no
  vulnerabilities and never changes certificates, keys or configuration.
- **Only what you list.** There is no discovery beyond the hosts, networks and files you
  give it; networks larger than a /24 need `--allow-large`, and a /16 is the hard cap.
- **Scan only what you own** or are authorized to test. Even ordinary handshakes against
  other people's networks can trip intrusion detection and may break acceptable-use rules.
- **Reports may be sensitive.** They map your internal hosts and certificates; store them
  accordingly. Certificate fields are escaped in every format (no terminal escapes, HTML
  injection or spreadsheet formulas from a hostile certificate), and the HTML report loads
  nothing external.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Limitations

- **ACME detection is a heuristic.** A certificate cannot say how it was obtained.
  `certready` treats certificates from ACME-only CAs (Let's Encrypt, ZeroSSL, Google Trust
  Services) as automated, marks CAs that offer both ACME and manual issuance (Sectigo,
  SSL.com, Buypass) with `?`, and calls anything with a lifetime over 90 days manual. A
  hand-renewed Let's Encrypt certificate looks automated; an automated internal-CA
  certificate (step-ca, AD CS autoenrollment) can look manual. Treat `manual_renewal` as a
  lead to check, not a verdict.
- **Private CAs are guessed** from trust: an untrusted chain is assumed private (or missing
  an intermediate). Use `--ca-file` with your internal root for a clearer picture.
- **One certificate per endpoint and name.** Servers choosing certificates by SNI show the
  one for the name sent (`--sni` or the host name; none for IP targets). STARTTLS
  (SMTP on 25/587, LDAP on 389, ...) is not spoken; use the implicit-TLS ports.
- **Python 3.9** can read only the leaf certificate, not the full presented chain.
- **No continuous inventory.** It reports what it can reach when it runs; use the baseline
  and a schedule for change tracking.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

Tests need no network: they generate certificates locally and run TLS servers on 127.0.0.1.
Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
