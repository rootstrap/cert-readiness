"""A fictional, deterministic fleet used for the sample reports in ``docs/``.

Regenerate the committed samples after changing the report code (or the version)::

    python tests/sample_fleet.py

``tests/test_docs.py`` fails when the committed files are out of date. No network and no
``cryptography`` are needed: the certificates are built directly as ``CertInfo`` values.
"""

from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

if __name__ == "__main__":  # run as a script: make ``factories`` and ``certready`` importable
    sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1] / "src")]

from certready.analyze import analyze, subjects_from
from certready.certinfo import CertInfo
from certready.collect import TargetResult
from certready.files import FileResult
from certready.report import Scan, render_html, render_table
from certready.targets import Target
from factories import AS_OF, cert, manual

DOCS = Path(__file__).resolve().parents[1] / "docs"
SAMPLES = {"sample-report.html": render_html, "sample-report.txt": render_table}


def _ok(target: Target, leaf: CertInfo, trusted: bool | None = True) -> TargetResult:
    return TargetResult(
        target,
        "ok",
        sni=None if target.host[0].isdigit() else target.host,
        tls_version="TLSv1.3",
        chain=[leaf],
        trusted=trusted,
    )


def sample_scan() -> Scan:
    """A mixed fleet: ACME, commercial, internal-CA, appliance and unreachable endpoints."""
    wildcard = manual(
        cn="*.example.com",
        sans=["*.example.com", "example.com"],
        days=397,
        issued=AS_OF - timedelta(days=300),
        issuer="CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
        issuer_cn="DigiCert Global G2 TLS RSA SHA256 2020 CA1",
    )
    internal: dict[str, Any] = {
        "issuer": "CN=Corp Issuing CA,DC=corp,DC=example",
        "issuer_cn": "Corp Issuing CA",
        "issuer_org": None,
    }
    results = [
        _ok(Target("www.example.com", 443), cert(cn="www.example.com", days=90)),
        _ok(Target("shop.example.com", 443), wildcard),
        _ok(Target("api.example.com", 443), wildcard),
        _ok(
            Target("mail.example.com", 993),
            manual(
                cn="mail.example.com",
                days=365,
                issued=AS_OF - timedelta(days=360),
                issuer="CN=Sectigo RSA Domain Validation Secure Server CA,O=Sectigo Limited",
                issuer_cn="Sectigo RSA Domain Validation Secure Server CA",
                issuer_org="Sectigo Limited",
                acme_ca="Sectigo",
                acme_hint="heuristic",
                key_type="RSA",
                key_size=2048,
                signature_algorithm="sha256WithRSAEncryption",
            ),
        ),
        _ok(
            Target("intranet.corp.example", 443, "iis01"),
            manual(cn="intranet.corp.example", days=730, **internal),
            trusted=False,
        ),
        _ok(
            Target("10.0.20.15", 443, "ilo-db01"),
            manual(
                cn="ILO-DB01",
                sans=[],
                days=3650,
                issued=AS_OF - timedelta(days=2000),
                issuer="CN=ILO-DB01",
                issuer_cn="ILO-DB01",
                issuer_org=None,
                self_signed=True,
                key_type="RSA",
                key_size=1024,
                signature_algorithm="sha1WithRSAEncryption",
            ),
            trusted=False,
        ),
        TargetResult(Target("10.0.20.16", 443, "ilo-db02"), "timeout", "timed out after 5s"),
    ]
    files = [
        FileResult(
            "exported-certs/legacy-app.cer",
            "ok",
            certs=[manual(cn="legacy-app.corp.example", days=825, **internal)],
        ),
        FileResult("exported-certs/rdp01.pfx", "unsupported", "PKCS#12/PFX files are not read"),
    ]
    subjects, unscanned = subjects_from(results, files)
    return Scan(results, files, analyze(subjects, AS_OF, 47, unscanned))


def render_samples() -> dict[str, str]:
    scan = sample_scan()
    return {name: render(scan) for name, render in SAMPLES.items()}


def main() -> None:
    DOCS.mkdir(exist_ok=True)
    for name, text in render_samples().items():
        with open(DOCS / name, "w", encoding="utf-8", newline="\n") as handle:  # LF everywhere
            handle.write(text)
        print(f"wrote docs/{name}")


if __name__ == "__main__":
    main()
