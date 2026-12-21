"""Parse X.509 certificates into plain, JSON-friendly records.

Parsing needs the optional ``cryptography`` package (``pip install "certready[crypto]"``);
it is imported lazily so the rest of certready works with the standard library alone.
"""

from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from cryptography import x509

#: Issuer organisations whose certificates are (almost) always issued through ACME.
#: Matched case-insensitively against the issuer O and CN.
ACME_ISSUERS: tuple[tuple[str, str], ...] = (
    ("let's encrypt", "Let's Encrypt"),
    ("zerossl", "ZeroSSL"),
    ("google trust services", "Google Trust Services"),
)
#: CAs that offer ACME but also issue manually from the same intermediates, so the
#: issuer alone cannot tell how a certificate was obtained (Sectigo ACME is the usual case).
ACME_CAPABLE_ISSUERS: tuple[tuple[str, str], ...] = (
    ("buypass", "Buypass"),
    ("ssl corporation", "SSL.com"),
    ("ssl.com", "SSL.com"),
    ("sectigo", "Sectigo"),
)


class CertParseError(ValueError):
    """Raised for data that is not a parseable certificate."""


class MissingCryptographyError(RuntimeError):
    """Raised when certificate parsing is requested without ``cryptography`` installed."""

    def __init__(self) -> None:
        super().__init__(
            "certificate parsing needs the 'cryptography' package: "
            'pip install "certready[crypto]"'
        )


def have_cryptography() -> bool:
    try:
        import cryptography.x509  # noqa: F401
    except ImportError:
        return False
    return True


@dataclass(frozen=True)
class CertInfo:
    """The audit-relevant fields of one certificate. Datetimes are UTC."""

    subject: str
    subject_cn: str | None
    sans: list[str]
    issuer: str
    issuer_cn: str | None
    issuer_org: str | None
    serial: str
    not_before: datetime
    not_after: datetime
    #: Validity period in days; RFC 5280 validity is inclusive, so a 90-day certificate
    #: (notAfter = notBefore + 90d - 1s) reports 90.0.
    lifetime_days: float
    #: Whole days left at parse time; negative once expired.
    days_until_expiry: int
    key_type: str
    key_size: int | None
    signature_algorithm: str
    sha256: str
    self_signed: bool
    is_ca: bool
    ocsp_urls: list[str] = field(default_factory=list)
    ca_issuers_urls: list[str] = field(default_factory=list)
    crl_urls: list[str] = field(default_factory=list)
    #: Name of the ACME CA the issuer points to, if any.
    acme_ca: str | None = None
    #: ``"issuer"``: the CA issues (almost) only via ACME; ``"heuristic"``: the CA offers
    #: ACME but also manual issuance, so this is a guess; ``None``: no ACME hint.
    acme_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["not_before"] = self.not_before.isoformat()
        data["not_after"] = self.not_after.isoformat()
        return data


def acme_hint(issuer_org: str | None, issuer_cn: str | None) -> tuple[str | None, str | None]:
    """Return ``(acme_ca, acme_hint)`` for an issuer, see :class:`CertInfo`."""
    text = f"{issuer_org or ''} {issuer_cn or ''}".lower()
    for table, hint in ((ACME_ISSUERS, "issuer"), (ACME_CAPABLE_ISSUERS, "heuristic")):
        for needle, name in table:
            if needle in text:
                return name, hint
    return None, None


def require_cryptography() -> None:
    """Raise :class:`MissingCryptographyError` unless ``cryptography`` is importable."""
    if not have_cryptography():
        raise MissingCryptographyError()


def _attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def _ext(cert: x509.Certificate, ext_type: type[Any]) -> Any:
    try:
        return cert.extensions.get_extension_for_class(ext_type).value
    except Exception:  # missing or malformed extension: treat as absent
        return None


def _key(cert: x509.Certificate) -> tuple[str, int | None]:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    try:
        key = cert.public_key()
    except Exception:  # unsupported or malformed key
        return "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return "unknown", None


def _utc(cert: x509.Certificate, attr: str) -> datetime:
    value = getattr(cert, f"{attr}_utc", None)  # cryptography >= 42
    if isinstance(value, datetime):
        return value
    naive: datetime = getattr(cert, attr)
    return naive.replace(tzinfo=timezone.utc)


def _from_x509(cert: x509.Certificate, der: bytes, now: datetime) -> CertInfo:
    from cryptography import x509
    from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

    sans: list[str] = []
    san = _ext(cert, x509.SubjectAlternativeName)
    if san is not None:
        sans = [*san.get_values_for_type(x509.DNSName)]
        sans += [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]

    ocsp: list[str] = []
    ca_issuers: list[str] = []
    for desc in _ext(cert, x509.AuthorityInformationAccess) or []:
        if isinstance(desc.access_location, x509.UniformResourceIdentifier):
            if desc.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp.append(desc.access_location.value)
            elif desc.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuers.append(desc.access_location.value)
    crls = [
        name.value
        for point in _ext(cert, x509.CRLDistributionPoints) or []
        for name in point.full_name or []
        if isinstance(name, x509.UniformResourceIdentifier)
    ]

    constraints = _ext(cert, x509.BasicConstraints)
    sig_oid = cert.signature_algorithm_oid
    not_before, not_after = _utc(cert, "not_valid_before"), _utc(cert, "not_valid_after")
    lifetime = not_after - not_before + timedelta(seconds=1)
    issuer_cn = _attr(cert.issuer, NameOID.COMMON_NAME)
    issuer_org = _attr(cert.issuer, NameOID.ORGANIZATION_NAME)
    key_type, key_size = _key(cert)
    acme_ca, hint = acme_hint(issuer_org, issuer_cn)
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        subject_cn=_attr(cert.subject, NameOID.COMMON_NAME),
        sans=sans,
        issuer=cert.issuer.rfc4514_string(),
        issuer_cn=issuer_cn,
        issuer_org=issuer_org,
        serial=format(cert.serial_number, "X"),
        not_before=not_before,
        not_after=not_after,
        lifetime_days=round(lifetime.total_seconds() / 86400, 2),
        days_until_expiry=(not_after - now).days,
        key_type=key_type,
        key_size=key_size,
        signature_algorithm=getattr(sig_oid, "_name", None) or sig_oid.dotted_string,
        sha256=hashlib.sha256(der).hexdigest(),
        self_signed=cert.issuer == cert.subject,
        is_ca=bool(constraints is not None and constraints.ca),
        ocsp_urls=ocsp,
        ca_issuers_urls=ca_issuers,
        crl_urls=crls,
        acme_ca=acme_ca,
        acme_hint=hint,
    )


def parse_der(der: bytes, now: datetime | None = None) -> CertInfo:
    """Parse one DER-encoded certificate; raises :class:`CertParseError`."""
    require_cryptography()
    from cryptography import x509

    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CertParseError(f"not a DER certificate: {exc}") from exc
    try:
        # Some fields (names, dates) are decoded lazily and can fail on malformed certs.
        return _from_x509(cert, der, now or datetime.now(timezone.utc))
    except ValueError as exc:
        raise CertParseError(f"malformed certificate: {exc}") from exc
