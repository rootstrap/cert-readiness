# Security policy

## Supported versions

Security fixes go into the latest release on `main`.

## Reporting a vulnerability

Please do not put exploit details in a public issue, pull request or discussion.

Instead, open an issue titled "Security contact request" with no technical details, and a
maintainer will arrange a private channel, or reach Rootstrap through
[www.rootstrap.com](https://www.rootstrap.com). Include the affected version, what an
attacker can do, and steps or a sample certificate to reproduce. We aim to acknowledge
reports within a few working days and will credit you in the changelog unless you prefer
otherwise.

## What is in scope

`certready` processes untrusted input: certificates presented by the servers it connects
to, certificate files, targets files and baselines. Issues such as these are in scope:

- a hostile certificate or server that crashes or hangs a scan, or injects content into
  the table (terminal escapes), CSV (spreadsheet formulas) or HTML report;
- reading files or connecting to hosts the user did not list;
- anything that makes `certready` modify certificates, keys or remote systems.

## Design notes

- Only ordinary TLS handshakes are made, to targets the user lists. The first handshake
  disables verification on purpose to read whatever chain a server presents; it is never
  used to send data. A second, verifying handshake checks trust.
- Network ranges larger than a /24 are refused unless `--allow-large` is given, with a
  hard cap of a /16.
- Certificate files: only `CERTIFICATE` PEM blocks or DER are parsed; private keys are
  never decoded, PKCS#12 files are not opened, and files over 10 MiB are skipped.
- Reports escape certificate-derived text for each format, and the HTML report contains
  no external resources.

Please scan only systems you own or are authorized to test.
