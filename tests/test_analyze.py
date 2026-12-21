from __future__ import annotations

import dataclasses
import json
from datetime import date, datetime, timedelta, timezone
from typing import Any

import pytest

from certready.analyze import (
    Finding,
    HostReport,
    Subject,
    analyze,
    check_crypto,
    check_expiry,
    check_lifetime,
    check_manual_renewal,
    check_name,
    check_trust,
    check_wildcard,
    max_validity,
    name_matches,
    next_reduction,
    subjects_from,
    summarize,
)
from certready.certinfo import CertInfo
from certready.collect import TargetResult
from certready.files import FileResult
from certready.targets import Target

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


def codes(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(f.code, f.severity) for f in findings]


# --- schedule ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("day", "limit"),
    [
        (date(2025, 1, 1), 398),
        (date(2026, 3, 14), 398),
        (date(2026, 3, 15), 200),
        (date(2027, 3, 14), 200),
        (date(2027, 3, 15), 100),
        (date(2029, 3, 14), 100),
        (date(2029, 3, 15), 47),
        (date(2040, 1, 1), 47),
    ],
)
def test_max_validity(day: date, limit: int) -> None:
    assert max_validity(day) == limit


def test_next_reduction() -> None:
    assert next_reduction(date(2026, 1, 1)) == (date(2026, 3, 15), 200)
    assert next_reduction(date(2026, 12, 21)) == (date(2027, 3, 15), 100)
    assert next_reduction(date(2029, 3, 15)) is None


# --- lifetime ----------------------------------------------------------------------


def test_lifetime_within_target_is_fine() -> None:
    assert check_lifetime(Subject("a", cert(days=47)), AS_OF, 47) == []
    assert check_lifetime(Subject("a", cert(days=90)), AS_OF, 100) == []


def test_lifetime_over_target_is_attention() -> None:
    findings = check_lifetime(Subject("a", manual(90)), AS_OF, 47)
    assert codes(findings) == [("lifetime_too_long", "attention")]
    assert "47-day target" in findings[0].message


def test_acme_only_issuers_shorten_lifetimes_themselves() -> None:
    findings = check_lifetime(Subject("a", cert(days=90)), AS_OF, 47)
    assert codes(findings) == [("lifetime_too_long", "info")]
    assert "Let's Encrypt issues via ACME" in findings[0].message
    # Even when the 90-day certificate renews under the 47-day rule.
    late = cert(days=90, issued=datetime(2029, 1, 1, tzinfo=timezone.utc))
    assert codes(check_lifetime(Subject("a", late), AS_OF, 100)) == [("lifetime_too_long", "info")]


def test_long_lived_cert_from_acme_only_issuer_is_graded_normally() -> None:
    # ZeroSSL also sells 1-year certificates from its dashboard: not ACME-issued.
    zerossl = cert(days=365, issuer_org="ZeroSSL", acme_ca="ZeroSSL")
    findings = check_lifetime(Subject("a", zerossl), AS_OF, 47)
    assert codes(findings) == [("lifetime_too_long", "blocker")]
    assert "issues via ACME" not in findings[0].message
    # Under the limit in force at renewal, but over the target: ATTENTION, not INFO.
    early = cert(days=120, issued=datetime(2026, 9, 1, tzinfo=timezone.utc))
    assert codes(check_lifetime(Subject("a", early), AS_OF, 47)) == [
        ("lifetime_too_long", "attention")
    ]


@pytest.mark.parametrize(
    "leaf",
    [
        cert(days=365, issuer_org="ZeroSSL", acme_ca="ZeroSSL"),
        cert(days=398, issued=datetime(2026, 3, 1, tzinfo=timezone.utc)),
    ],
)
def test_long_lived_acme_issuer_cert_is_not_ready(leaf: CertInfo) -> None:
    subject = Subject("x", leaf, host="www.example.test", trusted=True, server="x")
    report = analyze([subject], AS_OF, 47).hosts[0]
    assert report.grade == "BLOCKER"
    assert ("manual_renewal", "attention") in codes(report.findings)


def test_lifetime_rejected_at_next_renewal_is_blocker() -> None:
    # Issued before the 200-day rule, expires after 2027-03-15 when only 100 days are allowed.
    old = manual(398, issued=datetime(2026, 3, 1, tzinfo=timezone.utc))
    findings = check_lifetime(Subject("a", old), AS_OF, 200)
    assert codes(findings) == [("lifetime_too_long", "blocker")]
    assert "2027-04-02" in findings[0].message and "100-day maximum" in findings[0].message


def test_lifetime_limit_is_by_renewal_date_and_inclusive() -> None:
    # Renewal (expiry) on 2027-03-14 is still under the 200-day rule.
    renew_before = datetime(2027, 3, 14, 12, tzinfo=timezone.utc)
    at_limit = manual(200, issued=renew_before - timedelta(days=200))
    assert check_lifetime(Subject("a", at_limit), AS_OF, 200) == []
    over = manual(200.01, issued=renew_before - timedelta(days=200))
    assert codes(check_lifetime(Subject("a", over), AS_OF, 200)) == [
        ("lifetime_too_long", "blocker")
    ]
    # The same 200-day certificate renewing on 2027-03-15 falls under the 100-day rule.
    renew_after = datetime(2027, 3, 15, tzinfo=timezone.utc)
    late = manual(200, issued=renew_after - timedelta(days=200) + timedelta(seconds=1))
    assert codes(check_lifetime(Subject("a", late), AS_OF, 200)) == [
        ("lifetime_too_long", "blocker")
    ]


def test_expired_cert_renews_now() -> None:
    expired = manual(365, issued=AS_OF - timedelta(days=400))
    findings = check_lifetime(Subject("a", expired), AS_OF, 200)
    assert codes(findings) == [("lifetime_too_long", "blocker")]
    assert "2026-12-21" in findings[0].message and "200-day" in findings[0].message


@pytest.mark.parametrize(
    "subject",
    [
        Subject("a", manual(825, self_signed=True)),
        Subject("a", manual(825), host="a", trusted=False, private=True),
    ],
)
def test_private_certs_are_not_bound_by_cab_forum(subject: Subject) -> None:
    findings = check_lifetime(subject, AS_OF, 47)
    assert codes(findings) == [("lifetime_too_long", "attention")]
    assert "not enforced" in findings[0].message


# --- expiry ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("left", "expected"),
    [
        (timedelta(days=60), []),
        (timedelta(days=30), []),
        (timedelta(days=29, hours=23), [("expiring_soon", "info")]),
        (timedelta(days=14), [("expiring_soon", "info")]),
        (timedelta(days=13), [("expiring_soon", "attention")]),
        (timedelta(days=7), [("expiring_soon", "attention")]),
        (timedelta(days=6, hours=23), [("expiring_soon", "blocker")]),
        (timedelta(seconds=1), [("expiring_soon", "blocker")]),
        (timedelta(0), [("expired", "blocker")]),
        (timedelta(days=-3), [("expired", "blocker")]),
    ],
)
def test_expiry_tiers(left: timedelta, expected: list[tuple[str, str]]) -> None:
    c = dataclasses.replace(cert(), not_after=AS_OF + left)
    assert codes(check_expiry(c, AS_OF)) == expected


def test_expiry_uses_as_of_not_parse_time() -> None:
    c = cert(days=90, issued=AS_OF)
    assert check_expiry(c, AS_OF) == []
    assert codes(check_expiry(c, AS_OF + timedelta(days=85))) == [("expiring_soon", "blocker")]
    assert codes(check_expiry(c, AS_OF + timedelta(days=91))) == [("expired", "blocker")]


# --- trust, crypto, names ------------------------------------------------------------


def test_trust() -> None:
    assert check_trust(Subject("a", cert(), trusted=True), AS_OF) == []
    assert check_trust(Subject("a", cert()), AS_OF) == []  # unknown: files
    assert codes(check_trust(Subject("a", cert(self_signed=True), trusted=False), AS_OF)) == [
        ("self_signed", "attention")
    ]
    assert codes(check_trust(Subject("a", cert(), trusted=False), AS_OF)) == [
        ("untrusted_ca", "attention")
    ]
    expired = dataclasses.replace(cert(), not_after=AS_OF - timedelta(days=1))
    assert check_trust(Subject("a", expired, trusted=False), AS_OF) == []


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, []),
        (
            {"key_type": "RSA", "key_size": 2048, "signature_algorithm": "sha256WithRSAEncryption"},
            [],
        ),
        ({"key_type": "Ed25519", "key_size": 256, "signature_algorithm": "ed25519"}, []),
        ({"key_type": "RSA", "key_size": 1024}, [("weak_key", "blocker")]),
        ({"key_type": "DSA", "key_size": 2048}, [("weak_key", "blocker")]),
        ({"key_type": "EC", "key_size": 192}, [("weak_key", "blocker")]),
        ({"signature_algorithm": "sha1WithRSAEncryption"}, [("weak_signature", "blocker")]),
        ({"signature_algorithm": "ecdsa-with-SHA1"}, [("weak_signature", "blocker")]),
        ({"signature_algorithm": "md5WithRSAEncryption"}, [("weak_signature", "blocker")]),
        ({"signature_algorithm": "1.2.840.113549.1.1.5"}, [("weak_signature", "blocker")]),
        (
            {"key_type": "RSA", "key_size": 1024, "signature_algorithm": "sha1WithRSAEncryption"},
            [("weak_key", "blocker"), ("weak_signature", "blocker")],
        ),
    ],
)
def test_crypto(changes: dict[str, Any], expected: list[tuple[str, str]]) -> None:
    assert codes(check_crypto(cert(**changes))) == expected


def test_wildcard() -> None:
    assert check_wildcard(cert()) == []
    findings = check_wildcard(cert(sans=["*.example.test", "example.test"]))
    assert codes(findings) == [("wildcard", "info")]
    assert "*.example.test" in findings[0].message
    assert codes(check_wildcard(cert(cn="*.corp.test", sans=[]))) == [("wildcard", "info")]


@pytest.mark.parametrize(
    ("pattern", "host", "ok"),
    [
        ("www.example.test", "www.example.test", True),
        ("WWW.Example.Test", "www.example.test.", True),
        ("*.example.test", "www.example.test", True),
        ("*.example.test", "a.b.example.test", False),
        ("*.example.test", "example.test", False),
        ("example.test", "www.example.test", False),
        ("w*.example.test", "www.example.test", False),
    ],
)
def test_name_matches(pattern: str, host: str, ok: bool) -> None:
    assert name_matches(pattern, host) is ok


def test_name_check() -> None:
    c = cert(sans=["*.example.test", "example.test", "192.0.2.7", "2001:db8::1"])
    assert check_name(Subject("f.pem", c)) == []  # files have no host
    for host in ("www.example.test", "example.test", "192.0.2.7", "2001:db8:0::1"):
        assert check_name(Subject("t", c, host=host)) == [], host
    for host in ("a.b.example.test", "other.test", "192.0.2.8"):
        assert codes(check_name(Subject("t", c, host=host))) == [("name_mismatch", "attention")]
    # Without SANs the subject CN is used (legacy certificates).
    assert check_name(Subject("t", cert(cn="legacy.test", sans=[]), host="legacy.test")) == []
    findings = check_name(Subject("t", cert(sans=[]), host="10.0.0.1"))
    assert "names: www.example.test" in findings[0].message


# --- manual renewal ------------------------------------------------------------------


def test_manual_renewal_heuristic() -> None:
    assert check_manual_renewal(cert(days=90), AS_OF) == []
    assert check_manual_renewal(manual(90), AS_OF) == []  # short-lived: probably automated
    # An ACME-only issuer is no excuse for a lifetime no ACME CA issues.
    findings = check_manual_renewal(cert(days=180), AS_OF)
    assert codes(findings) == [("manual_renewal", "attention")]
    assert "Let's Encrypt issues via ACME, but a 180-day lifetime" in findings[0].message
    findings = check_manual_renewal(manual(365), AS_OF)
    assert codes(findings) == [("manual_renewal", "attention")]
    assert "non-ACME issuer DigiCert Inc" in findings[0].message
    sectigo = manual(365, issuer_org="Sectigo Limited", acme_ca="Sectigo", acme_hint="heuristic")
    assert "Sectigo Limited offers ACME" in check_manual_renewal(sectigo, AS_OF)[0].message


def test_manual_renewal_peer_age() -> None:
    old = manual(365, issued=AS_OF - timedelta(days=300))
    assert "fleet median of 30" in check_manual_renewal(old, AS_OF, 30)[0].message
    assert "fleet median" not in check_manual_renewal(old, AS_OF, 200)[0].message
    assert "fleet median" not in check_manual_renewal(old, AS_OF, None)[0].message


# --- fleet ---------------------------------------------------------------------------


def test_grades() -> None:
    assert HostReport(Subject("a", cert())).grade == "READY"
    info = Finding("wildcard", "info", "")
    attention = Finding("x", "attention", "")
    blocker = Finding("y", "blocker", "")
    assert HostReport(Subject("a", cert()), [info]).grade == "READY"
    assert HostReport(Subject("a", cert()), [info, attention]).grade == "ATTENTION"
    assert HostReport(Subject("a", cert()), [attention, blocker]).grade == "BLOCKER"


def fleet() -> list[Subject]:
    shared = cert(sans=["*.example.test"], sha256="shared")

    def web(label: str, name: str) -> Subject:
        return Subject(label, shared, host=name, trusted=True, server=name)

    return [
        web("web1:443", "web1.example.test"),
        web("web2:443", "web2.example.test"),
        web("web1:8443", "web1.example.test"),
        Subject("api:443", manual(90, cn="api.example.test"), "api.example.test", True),
        Subject(
            "iis:443",
            manual(365, cn="iis.corp.test", issued=AS_OF - timedelta(days=200)),
            host="iis.corp.test",
            trusted=True,
        ),
        Subject(
            "ilo:443",
            manual(3650, cn="ilo", self_signed=True, key_type="RSA", key_size=1024),
            host="10.0.0.5",
            trusted=False,
            private=True,
        ),
    ]


def test_analyze_fleet() -> None:
    result = analyze(fleet(), AS_OF, 47, unscanned=2)
    by_label = {h.subject.label: h for h in result.hosts}
    assert {label: h.grade for label, h in by_label.items()} == {
        "web1:443": "READY",
        "web2:443": "READY",
        "web1:8443": "READY",
        "api:443": "ATTENTION",
        "iis:443": "BLOCKER",
        "ilo:443": "BLOCKER",
    }
    web1 = codes(by_label["web1:443"].findings)
    assert web1 == [("lifetime_too_long", "info"), ("wildcard", "info"), ("shared_cert", "info")]
    assert "web1:8443, web2:443" in by_label["web1:443"].findings[-1].message
    assert codes(by_label["api:443"].findings) == [("lifetime_too_long", "attention")]
    iis = codes(by_label["iis:443"].findings)
    assert iis == [("lifetime_too_long", "blocker"), ("manual_renewal", "attention")]
    assert "fleet median" in by_label["iis:443"].findings[1].message
    ilo = {code for code, _ in codes(by_label["ilo:443"].findings)}
    assert ilo == {
        "lifetime_too_long",
        "weak_key",
        "self_signed",
        "name_mismatch",
        "manual_renewal",
    }

    s = result.summary
    assert s.total == 6 and s.unscanned == 2
    assert s.grades == {"READY": 3, "ATTENTION": 1, "BLOCKER": 2}
    assert s.percent_ready == 50
    assert s.worst == ["ilo:443", "iis:443", "api:443"]  # more blockers/attention first
    assert s.findings["shared_cert"] == 3 and s.findings["manual_renewal"] == 2
    w = s.workload
    assert w.certificates == 4  # the shared cert is counted once
    assert w.now == pytest.approx(365.25 / 90 * 2 + 365.25 / 365 + 365.25 / 3650, abs=0.1)
    assert w.at_47 == w.at_target == pytest.approx(4 * 365.25 / 47, abs=0.1)
    assert w.manual_certificates == 2
    assert w.manual_now == pytest.approx(365.25 / 365 + 365.25 / 3650, abs=0.1)
    assert w.manual_at_47 == pytest.approx(2 * 365.25 / 47, abs=0.1)
    assert analyze(fleet(), AS_OF, 200).summary.workload.at_target == pytest.approx(
        365.25 / 90 * 2 + 2 * 365.25 / 200, abs=0.1
    )


def test_shared_cert_is_by_server_not_sni() -> None:
    # A global --sni makes every endpoint send the same name; the servers still differ.
    same = cert(sha256="same")
    subjects = [
        Subject(f"10.0.0.{i}:443", same, "www.example.test", True, server=f"10.0.0.{i}")
        for i in (1, 2)
    ]
    hosts = analyze(subjects, AS_OF).hosts
    assert [codes(h.findings)[-1] for h in hosts] == [("shared_cert", "info")] * 2


def test_analyze_ready_and_target() -> None:
    subjects = [Subject("a", cert(days=47), host="www.example.test", trusted=True)]
    result = analyze(subjects, AS_OF, 47)
    assert result.hosts[0].grade == "READY" and result.summary.percent_ready == 100
    assert result.summary.worst == []
    # A 90-day manual cert is fine for a 100-day target, not for 47.
    subjects = [Subject("a", manual(90), host="www.example.test", trusted=True)]
    assert analyze(subjects, AS_OF, 100).hosts[0].grade == "READY"
    assert analyze(subjects, AS_OF, 47).hosts[0].grade == "ATTENTION"
    # The same lifetime from an ACME-only CA is ready for any target.
    subjects = [Subject("a", cert(days=90), host="www.example.test", trusted=True)]
    assert analyze(subjects, AS_OF, 47).hosts[0].grade == "READY"


def test_analyze_as_of_changes_the_outcome() -> None:
    subjects = [Subject("a", cert(days=90), host="www.example.test", trusted=True)]
    later = analyze(subjects, AS_OF + timedelta(days=75), 100)
    assert codes(later.hosts[0].findings) == [("expiring_soon", "blocker")]


def test_analyze_empty_and_validation() -> None:
    result = analyze([], AS_OF, unscanned=3)
    assert result.summary.total == 0 and result.summary.percent_ready is None
    assert result.summary.unscanned == 3 and result.summary.workload.now == 0
    with pytest.raises(ValueError):
        analyze([], datetime(2026, 12, 21))
    with pytest.raises(ValueError):
        analyze([], AS_OF, 0)


def test_worst_offenders_are_deterministic() -> None:
    hosts = [
        HostReport(Subject(label, cert()), [Finding("x", "attention", "")])
        for label in ("b", "a", "c")
    ]
    hosts.append(HostReport(Subject("ok", cert())))
    assert summarize(hosts, 47).worst == ["a", "b", "c"]


def test_to_dict_is_json_friendly() -> None:
    data = analyze(fleet(), AS_OF, 100).to_dict()
    json.dumps(data)
    assert data["as_of"] == "2026-12-21T00:00:00+00:00"
    assert data["max_validity_now"] == 200
    assert data["next_reduction"] == {"date": "2027-03-15", "max_days": 100}
    assert data["summary"]["grades"]["BLOCKER"] == 2
    assert data["hosts"][0]["findings"][0]["code"] == "wildcard"
    assert data["hosts"][0]["renewals_per_year"] == {"now": 4.1, "at_47": 7.8}


def test_subjects_from_results() -> None:
    leaf, root = cert(), cert(cn="Root", is_ca=True, self_signed=True)
    expired = dataclasses.replace(leaf, days_until_expiry=-1)
    results = [
        TargetResult(Target("Web", 443), "ok", sni="www.example.test", chain=[leaf], trusted=True),
        TargetResult(Target("10.0.0.1", 443, "ilo"), "ok", chain=[leaf], trusted=False),
        TargetResult(Target("old", 443), "ok", chain=[expired], trusted=False),
        # Appliances often serve a self-signed CA:TRUE certificate: it is still graded.
        TargetResult(Target("bmc", 443), "ok", chain=[root], trusted=False),
        TargetResult(Target("down", 443), "timeout"),
    ]
    files = [
        FileResult("leaf.pem", "ok", certs=[leaf, root]),
        FileResult("root.pem", "ok", certs=[root]),
        FileResult("bad.pem", "not_certificate"),
    ]
    subjects, unscanned = subjects_from(results, files)
    assert unscanned == 2
    assert [(s.label, s.host, s.server, s.trusted, s.private) for s in subjects] == [
        ("Web:443", "www.example.test", "web", True, False),
        ("ilo=10.0.0.1:443", "10.0.0.1", "10.0.0.1", False, True),
        ("old:443", "old", "old", False, False),  # untrusted because expired: unknown
        ("bmc:443", "bmc", "bmc", False, True),
        ("leaf.pem", None, None, None, False),
    ]


def test_subjects_from_with_custom_ca_file() -> None:
    results = [
        TargetResult(Target("internal", 443), "ok", chain=[cert()], trusted=True),
        TargetResult(Target("public", 443), "ok", chain=[cert()], trusted=False),
    ]
    subjects, _ = subjects_from(results, custom_ca=True)
    assert [s.private for s in subjects] == [True, False]
