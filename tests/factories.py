"""CertInfo factories for tests that need no real certificates (no cryptography)."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone
from typing import Any

from certready.certinfo import CertInfo

AS_OF = datetime(2026, 12, 21, tzinfo=timezone.utc)


def cert(
    *,
    days: float = 90,
    issued: datetime | None = None,
    cn: str = "www.example.test",
    sans: list[str] | None = None,
    sha256: str | None = None,
    **changes: Any,
) -> CertInfo:
    """A CertInfo valid for ``days`` from ``issued`` (default: 10 days before AS_OF)."""
    start = issued or AS_OF - timedelta(days=10)
    end = start + timedelta(days=days) - timedelta(seconds=1)
    base = CertInfo(
        subject=f"CN={cn}",
        subject_cn=cn,
        sans=[cn] if sans is None else sans,
        issuer="CN=R11,O=Let's Encrypt",
        issuer_cn="R11",
        issuer_org="Let's Encrypt",
        serial="01",
        not_before=start,
        not_after=end,
        lifetime_days=days,
        days_until_expiry=0,
        key_type="EC",
        key_size=256,
        signature_algorithm="ecdsa-with-SHA256",
        sha256=sha256 or f"{cn}-{days}-{start:%Y%m%d}",
        self_signed=False,
        is_ca=False,
        acme_ca="Let's Encrypt",
        acme_hint="issuer",
    )
    return dataclasses.replace(base, **changes)


def manual(days: float = 365, **changes: Any) -> CertInfo:
    """A long-lived certificate from a commercial, non-ACME CA."""
    fields: dict[str, Any] = {
        "issuer": "CN=Corp CA,O=DigiCert Inc",
        "issuer_cn": "Corp CA",
        "issuer_org": "DigiCert Inc",
        "acme_ca": None,
        "acme_hint": None,
    }
    fields.update(changes)
    return cert(days=days, **fields)
