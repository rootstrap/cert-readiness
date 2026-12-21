from __future__ import annotations

from datetime import timedelta

import pytest

from certready.certinfo import CertParseError, acme_hint, parse_der
from helpers import NOW, make_cert, make_key


def test_parse_leaf_fields() -> None:
    ca = make_cert("Example Issuing CA", org="Example Corp", ca=True, days=3650)
    leaf = make_cert(
        "www.example.test",
        ca,
        key=make_key("rsa"),
        sans=["www.example.test", "example.test", "192.0.2.7"],
        not_before=NOW - timedelta(days=30),
        days=90,
        serial=0xABCDEF,
        ocsp="http://ocsp.example.test",
        ca_issuers="http://ca.example.test/issuing.crt",
        crl="http://crl.example.test/issuing.crl",
    )
    info = parse_der(leaf.der, now=NOW)
    assert info.subject == "CN=www.example.test"
    assert info.subject_cn == "www.example.test"
    assert info.sans == ["www.example.test", "example.test", "192.0.2.7"]
    assert info.issuer == "CN=Example Issuing CA,O=Example Corp"
    assert (info.issuer_cn, info.issuer_org) == ("Example Issuing CA", "Example Corp")
    assert info.serial == "ABCDEF"
    assert info.not_before == NOW - timedelta(days=30)
    assert info.not_before.tzinfo is not None
    assert info.lifetime_days == 90
    assert info.days_until_expiry == 59
    assert (info.key_type, info.key_size) == ("RSA", 2048)
    assert info.signature_algorithm == "ecdsa-with-SHA256"
    assert len(info.sha256) == 64
    assert not info.self_signed and not info.is_ca
    assert info.ocsp_urls == ["http://ocsp.example.test"]
    assert info.ca_issuers_urls == ["http://ca.example.test/issuing.crt"]
    assert info.crl_urls == ["http://crl.example.test/issuing.crl"]
    assert (info.acme_ca, info.acme_hint) == (None, None)


def test_self_signed_ca_and_long_lifetime() -> None:
    root = make_cert("Root", ca=True, key=make_key("rsa"), not_before=NOW, days=3650)
    info = parse_der(root.der, now=NOW)
    assert info.self_signed and info.is_ca
    assert info.lifetime_days == 3650
    assert info.signature_algorithm == "sha256WithRSAEncryption"
    assert info.sans == [] and info.ocsp_urls == [] and info.crl_urls == []


def test_expired_certificate_has_negative_days() -> None:
    cert = make_cert("old", not_before=NOW - timedelta(days=400), days=398)
    assert parse_der(cert.der, now=NOW).days_until_expiry == -3


@pytest.mark.parametrize(
    ("kind", "key_type", "key_size", "sig"),
    [("ec", "EC", 256, "ecdsa-with-SHA256"), ("ed25519", "Ed25519", 256, "ed25519")],
)
def test_key_types(kind: str, key_type: str, key_size: int, sig: str) -> None:
    info = parse_der(make_cert("k", key=make_key(kind)).der, now=NOW)
    assert (info.key_type, info.key_size, info.signature_algorithm) == (key_type, key_size, sig)


@pytest.mark.parametrize(
    ("org", "cn", "expected"),
    [
        ("Let's Encrypt", "R11", ("Let's Encrypt", "issuer")),
        ("ZeroSSL", "ZeroSSL RSA Domain Secure Site CA", ("ZeroSSL", "issuer")),
        ("Google Trust Services", "WR1", ("Google Trust Services", "issuer")),
        ("Buypass AS-983163327", "Buypass Class 2 CA 5", ("Buypass", "heuristic")),
        ("SSL Corporation", "SSL.com RSA SSL subCA", ("SSL.com", "heuristic")),
        (
            "Sectigo Limited",
            "Sectigo RSA Domain Validation Secure Server CA",
            ("Sectigo", "heuristic"),
        ),
        ("DigiCert Inc", "DigiCert Global G2 TLS RSA SHA256 2020 CA1", (None, None)),
        (None, None, (None, None)),
    ],
)
def test_acme_hint(
    org: str | None, cn: str | None, expected: tuple[str | None, str | None]
) -> None:
    assert acme_hint(org, cn) == expected


def test_acme_hint_from_parsed_issuer() -> None:
    le = make_cert("R11", org="Let's Encrypt", ca=True)
    info = parse_der(make_cert("host.example.test", le).der, now=NOW)
    assert (info.acme_ca, info.acme_hint) == ("Let's Encrypt", "issuer")


def test_to_dict_is_json_friendly() -> None:
    import json

    data = parse_der(make_cert("j", not_before=NOW).der, now=NOW).to_dict()
    assert data["not_before"] == "2027-01-01T00:00:00+00:00"
    json.dumps(data)


def test_garbage_is_rejected() -> None:
    with pytest.raises(CertParseError):
        parse_der(b"not a certificate")
