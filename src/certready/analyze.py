"""Readiness analysis: grade certificates against the shrinking CA/B Forum lifetime limits.

Everything here is a pure function of the parsed certificates, an ``as_of`` instant and a
target lifetime: no clock reads, no I/O. The leaf each TLS endpoint serves is always graded;
certificate files whose first certificate is a CA (roots, intermediates) are skipped.
"""

from __future__ import annotations

import ipaddress
import statistics
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any, Literal

from certready.certinfo import CertInfo
from certready.collect import TargetResult
from certready.files import FileResult

#: CA/B Forum Baseline Requirements (ballot SC-081): maximum TLS certificate validity in
#: days for certificates issued on or after each date.
SCHEDULE: tuple[tuple[date, int], ...] = (
    (date(2026, 3, 15), 200),
    (date(2027, 3, 15), 100),
    (date(2029, 3, 15), 47),
)
LEGACY_MAX_DAYS = 398
FINAL_MAX_DAYS = 47
TARGET_LIFETIMES = (47, 100, 200)
DEFAULT_TARGET_LIFETIME = FINAL_MAX_DAYS

#: Lifetimes above this are not what ACME CAs issue (they issue 90 days or less).
LONG_LIFETIME_DAYS = 90
#: The peer comparison of the manual-renewal heuristic needs at least this many certificates.
MIN_PEERS = 4
WORST_OFFENDERS = 5
DAYS_PER_YEAR = 365.25

Severity = Literal["info", "attention", "blocker"]
Grade = Literal["READY", "ATTENTION", "BLOCKER"]
SEVERITY_RANK: dict[str, int] = {"info": 0, "attention": 1, "blocker": 2}
GRADES: tuple[Grade, ...] = ("READY", "ATTENTION", "BLOCKER")

#: Expiry tiers: fewer than this many days left gives this severity (tightest one wins).
EXPIRY_TIERS: tuple[tuple[int, Severity], ...] = ((7, "blocker"), (14, "attention"), (30, "info"))

# Stable finding codes (used by reports, baselines and ``explain``).
LIFETIME_TOO_LONG = "lifetime_too_long"
EXPIRED = "expired"
EXPIRING_SOON = "expiring_soon"
SELF_SIGNED = "self_signed"
UNTRUSTED_CA = "untrusted_ca"
WEAK_KEY = "weak_key"
WEAK_SIGNATURE = "weak_signature"
WILDCARD = "wildcard"
NAME_MISMATCH = "name_mismatch"
MANUAL_RENEWAL = "manual_renewal"
SHARED_CERT = "shared_cert"

_WEAK_SIGNATURE_OIDS = frozenset(
    {
        "1.2.840.113549.1.1.2",  # md2WithRSAEncryption
        "1.2.840.113549.1.1.4",  # md5WithRSAEncryption
        "1.2.840.113549.1.1.5",  # sha1WithRSAEncryption
        "1.2.840.10045.4.1",  # ecdsa-with-SHA1
        "1.2.840.10040.4.3",  # dsa-with-sha1
    }
)


def max_validity(day: date) -> int:
    """Maximum validity in days for a publicly trusted certificate issued on ``day``."""
    limit = LEGACY_MAX_DAYS
    for start, days in SCHEDULE:
        if day >= start:
            limit = days
    return limit


def next_reduction(day: date) -> tuple[date, int] | None:
    """The next scheduled ``(date, max_days)`` step after ``day``, if any."""
    return next(((start, days) for start, days in SCHEDULE if start > day), None)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(frozen=True)
class Subject:
    """One leaf certificate to grade, with where it was seen."""

    #: Display label: the target (``name=host:port``) or the file path.
    label: str
    cert: CertInfo
    #: Name the certificate should be valid for (SNI or host); None for certificate files.
    host: str | None = None
    #: True/False when the chain was checked against a trust store; None when unknown.
    trusted: bool | None = None
    #: The server (target host) it was served by, to spot one certificate on several hosts.
    server: str | None = None
    #: Issued by a private CA, so not bound by the CA/B Forum limits (see ``subjects_from``).
    private: bool = False


@dataclass
class HostReport:
    subject: Subject
    findings: list[Finding] = field(default_factory=list)

    @property
    def grade(self) -> Grade:
        worst = max((SEVERITY_RANK[f.severity] for f in self.findings), default=0)
        return GRADES[worst]

    def to_dict(self) -> dict[str, Any]:
        cert = self.subject.cert
        return {
            "label": self.subject.label,
            "host": self.subject.host,
            "grade": self.grade,
            "subject_cn": cert.subject_cn,
            "issuer": cert.issuer_cn or cert.issuer,
            "not_after": cert.not_after.isoformat(),
            "lifetime_days": cert.lifetime_days,
            "sha256": cert.sha256,
            "renewals_per_year": {
                "now": round(renewals_per_year(cert.lifetime_days), 1),
                "at_47": round(renewals_per_year(cert.lifetime_days, FINAL_MAX_DAYS), 1),
            },
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class Workload:
    """Estimated renewals per year, counting each distinct certificate once.

    ``now`` assumes each certificate is renewed once per its current lifetime; ``at_47`` and
    ``at_target`` assume lifetimes capped at 47 days and at the target. All are lower bounds:
    automated clients renew before expiry. ``manual_*`` covers certificates whose renewal
    looks manual: the work someone does by hand.
    """

    certificates: int
    now: float
    at_47: float
    at_target: float
    manual_certificates: int
    manual_now: float
    manual_at_47: float


@dataclass(frozen=True)
class FleetSummary:
    total: int
    grades: dict[str, int]
    #: Targets or files that yielded no certificate (unreachable, not TLS, unreadable).
    unscanned: int
    #: Share of graded certificates that are READY; None when nothing was graded.
    percent_ready: float | None
    #: Labels of the worst non-READY hosts, worst first.
    worst: list[str]
    findings: dict[str, int]
    workload: Workload


@dataclass
class Analysis:
    as_of: datetime
    target_lifetime: int
    hosts: list[HostReport]
    summary: FleetSummary

    def to_dict(self) -> dict[str, Any]:
        day = self.as_of.date()
        step = next_reduction(day)
        summary = self.summary
        return {
            "as_of": self.as_of.isoformat(),
            "target_lifetime": self.target_lifetime,
            "max_validity_now": max_validity(day),
            "next_reduction": (
                {"date": step[0].isoformat(), "max_days": step[1]} if step else None
            ),
            "summary": {
                "total": summary.total,
                "grades": summary.grades,
                "unscanned": summary.unscanned,
                "percent_ready": summary.percent_ready,
                "worst": summary.worst,
                "findings": summary.findings,
                "workload": vars(summary.workload),
            },
            "hosts": [h.to_dict() for h in self.hosts],
        }


# --- per-certificate checks ------------------------------------------------------


def _is_private(subject: Subject) -> bool:
    return subject.private or subject.cert.self_signed


def renewals_per_year(lifetime_days: float, cap: float | None = None) -> float:
    """Renewals per year for a certificate renewed once per lifetime (capped at ``cap``)."""
    days = max(min(lifetime_days, cap or lifetime_days), 1.0)
    return DAYS_PER_YEAR / days


def _days(delta: timedelta) -> float:
    return delta.total_seconds() / 86400


def check_lifetime(subject: Subject, as_of: datetime, target: int) -> list[Finding]:
    """Too long for the limit in force at the next renewal (BLOCKER) or for the target.

    The next renewal is assumed to happen at expiry (or now, if already expired). Private
    and self-signed certificates are not bound by the CA/B Forum rules, so for them
    exceeding the limit is only ATTENTION. ACME-only CAs shorten lifetimes themselves, so
    for their ACME-length certificates (at most ``LONG_LIFETIME_DAYS``) this is only INFO;
    a longer one from such a CA was not ACME-issued and is graded like any other.
    """
    cert = subject.cert
    lifetime = cert.lifetime_days
    renewal = max(cert.not_after, as_of).date()
    limit = max_validity(renewal)
    acme_length = cert.acme_hint == "issuer" and lifetime <= LONG_LIFETIME_DAYS
    if acme_length and lifetime > min(limit, target):
        msg = (
            f"lifetime {lifetime:g}d is over the {min(limit, target)}-day mark, but "
            f"{cert.acme_ca} issues via ACME and shortens lifetimes itself"
        )
        return [Finding(LIFETIME_TOO_LONG, "info", msg)]
    if lifetime > limit:
        reissue = f"a like-for-like reissue on {renewal} would exceed the {limit}-day maximum"
        if _is_private(subject):
            msg = f"lifetime {lifetime:g}d: {reissue} for public CAs (not enforced here)"
            return [Finding(LIFETIME_TOO_LONG, "attention", msg)]
        msg = f"lifetime {lifetime:g}d: {reissue} and be rejected"
        return [Finding(LIFETIME_TOO_LONG, "blocker", msg)]
    if lifetime > target:
        msg = f"lifetime {lifetime:g}d is longer than the {target}-day target"
        return [Finding(LIFETIME_TOO_LONG, "attention", msg)]
    return []


def check_expiry(cert: CertInfo, as_of: datetime) -> list[Finding]:
    left = cert.not_after - as_of
    if left <= timedelta(0):
        msg = f"expired on {cert.not_after:%Y-%m-%d} ({_days(-left):.0f} days ago)"
        return [Finding(EXPIRED, "blocker", msg)]
    for days, severity in EXPIRY_TIERS:
        if left < timedelta(days=days):
            msg = f"expires on {cert.not_after:%Y-%m-%d}, in {_days(left):.1f} days"
            return [Finding(EXPIRING_SOON, severity, msg)]
    return []


def check_trust(subject: Subject, as_of: datetime) -> list[Finding]:
    if subject.cert.self_signed:
        return [Finding(SELF_SIGNED, "attention", "self-signed: clients must trust it manually")]
    # An expired leaf also fails verification; that is reported as EXPIRED instead.
    if subject.trusted is False and subject.cert.not_after > as_of:
        msg = "chain not trusted by the trust store: private CA or missing intermediate"
        return [Finding(UNTRUSTED_CA, "attention", msg)]
    return []


def check_crypto(cert: CertInfo) -> list[Finding]:
    findings = []
    size = cert.key_size or 0
    weak = (
        (cert.key_type == "RSA" and size < 2048)
        or cert.key_type == "DSA"
        or (cert.key_type == "EC" and size < 256)
    )
    if weak:
        msg = f"weak key: {cert.key_type}{cert.key_size or ''}"
        findings.append(Finding(WEAK_KEY, "blocker", msg))
    sig = cert.signature_algorithm.lower()
    if sig in _WEAK_SIGNATURE_OIDS or any(h in sig for h in ("sha1", "md5", "md2")):
        msg = f"weak signature algorithm: {cert.signature_algorithm}"
        findings.append(Finding(WEAK_SIGNATURE, "blocker", msg))
    return findings


def _names(cert: CertInfo) -> list[str]:
    if cert.sans:
        return cert.sans
    return [cert.subject_cn] if cert.subject_cn else []


def check_wildcard(cert: CertInfo) -> list[Finding]:
    wildcards = [name for name in _names(cert) if name.startswith("*.")]
    if not wildcards:
        return []
    msg = f"wildcard {', '.join(wildcards)}: every host using it must be updated at renewal"
    return [Finding(WILDCARD, "info", msg)]


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def name_matches(pattern: str, host: str) -> bool:
    """RFC 6125 style match: case-insensitive, ``*`` only as the whole leftmost label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern == host:
        return True
    if not pattern.startswith("*."):
        return False
    first, _, rest = host.partition(".")
    return bool(first) and rest == pattern[2:]


def check_name(subject: Subject) -> list[Finding]:
    host = subject.host
    if not host:
        return []
    names = _names(subject.cert)
    ip = _ip(host)
    if ip is not None:
        ok = any(_ip(name) == ip for name in names)
    else:
        ok = any(name_matches(name, host) for name in names if _ip(name) is None)
    if ok:
        return []
    listed = ", ".join(names) or "none"
    return [Finding(NAME_MISMATCH, "attention", f"not valid for {host} (names: {listed})")]


def check_manual_renewal(
    cert: CertInfo, as_of: datetime, median_age: float | None = None
) -> list[Finding]:
    """Heuristic: a certificate that looks issued and renewed by hand.

    Flagged when the lifetime is longer than ACME CAs issue (over ``LONG_LIFETIME_DAYS``),
    whatever the issuer: an ACME-only CA's certificate that long was obtained another way
    (e.g. a 1-year certificate from ZeroSSL's dashboard). Given the fleet's median certificate age
    (``as_of - not_before``), a certificate in place more than twice as long as the median
    (and over 90 days) is also noted as renewed far less often than its peers.
    """
    if cert.lifetime_days <= LONG_LIFETIME_DAYS:
        return []
    issuer = cert.issuer_org or cert.issuer_cn or cert.issuer
    if cert.acme_hint == "issuer":
        reasons = [
            f"{cert.acme_ca or issuer} issues via ACME, but a {cert.lifetime_days:g}-day "
            "lifetime is not ACME-issued"
        ]
    elif cert.acme_hint == "heuristic":
        reasons = [f"{issuer} offers ACME, but not with a {cert.lifetime_days:g}-day lifetime"]
    else:
        reasons = [f"{cert.lifetime_days:g}-day lifetime from non-ACME issuer {issuer}"]
    age = _days(as_of - cert.not_before)
    if median_age is not None and age > 90 and age > 2 * median_age:
        reasons.append(f"in place {age:.0f} days vs. a fleet median of {median_age:.0f}")
    msg = "renewal looks manual: " + "; ".join(reasons)
    return [Finding(MANUAL_RENEWAL, "attention", msg)]


# --- fleet analysis ----------------------------------------------------------------


def _private(result: TargetResult, custom_ca: bool) -> bool:
    """Best guess whether the served leaf comes from a private CA.

    With the system trust store, an untrusted chain (and a leaf that had not expired when
    scanned) means a private CA, or a public one with a missing intermediate. With a custom
    ``--ca-file``, a chain trusted by that file is private and an untrusted one is unknown.
    """
    leaf = result.leaf
    if leaf is None:
        return False
    if custom_ca:
        return result.trusted is True
    return result.trusted is False and leaf.days_until_expiry >= 0


def subjects_from(
    results: Iterable[TargetResult] = (),
    files: Iterable[FileResult] = (),
    custom_ca: bool = False,
) -> tuple[list[Subject], int]:
    """Turn collector and file results into subjects; also return how many had no cert.

    ``custom_ca`` tells whether trust was checked against a custom CA file. Certificate
    files whose first certificate is a CA (a root or intermediate) are skipped, not counted.
    """
    subjects, unscanned = [], 0
    for result in results:
        if result.leaf is None:
            unscanned += 1
            continue
        subject = Subject(
            label=str(result.target),
            cert=result.leaf,
            host=result.sni or result.target.host,
            trusted=result.trusted,
            server=result.target.host.lower(),
            private=_private(result, custom_ca),
        )
        subjects.append(subject)
    for file in files:
        if file.leaf is None:
            unscanned += 1
        elif not file.leaf.is_ca:
            subjects.append(Subject(file.path, file.leaf))
    return subjects, unscanned


def _shared(subjects: Sequence[Subject]) -> dict[int, Finding]:
    """Findings for endpoints whose certificate is also served by a different host."""
    by_cert: dict[str, list[int]] = defaultdict(list)
    for index, subject in enumerate(subjects):
        if subject.server is not None:
            by_cert[subject.cert.sha256].append(index)
    findings = {}
    for indexes in by_cert.values():
        hosts = {subjects[i].server for i in indexes}
        if len(hosts) < 2:
            continue
        for i in indexes:
            others = sorted({subjects[j].label for j in indexes if j != i})
            msg = f"same certificate also served by {', '.join(others)}"
            findings[i] = Finding(SHARED_CERT, "info", msg)
    return findings


def _workload(hosts: Sequence[HostReport], target: int) -> Workload:
    certs: dict[str, tuple[CertInfo, bool]] = {}
    for host in hosts:
        manual = any(f.code == MANUAL_RENEWAL for f in host.findings)
        cert = host.subject.cert
        certs[cert.sha256] = (cert, manual or certs.get(cert.sha256, (cert, False))[1])

    def total(cap: float | None, manual_only: bool = False) -> float:
        rates = [
            renewals_per_year(cert.lifetime_days, cap)
            for cert, manual in certs.values()
            if manual or not manual_only
        ]
        return round(sum(rates), 1)

    return Workload(
        certificates=len(certs),
        now=total(None),
        at_47=total(FINAL_MAX_DAYS),
        at_target=total(target),
        manual_certificates=sum(manual for _, manual in certs.values()),
        manual_now=total(None, manual_only=True),
        manual_at_47=total(FINAL_MAX_DAYS, manual_only=True),
    )


def _badness(host: HostReport) -> tuple[int, int, int, datetime, str]:
    count = {s: sum(f.severity == s for f in host.findings) for s in SEVERITY_RANK}
    rank = GRADES.index(host.grade)
    # Sorted ascending, so negate "more is worse" keys; sooner expiry is worse.
    cert = host.subject.cert
    return (-rank, -count["blocker"], -count["attention"], cert.not_after, host.subject.label)


def summarize(hosts: Sequence[HostReport], target: int, unscanned: int = 0) -> FleetSummary:
    grades: dict[str, int] = {grade: sum(h.grade == grade for h in hosts) for grade in GRADES}
    codes: dict[str, int] = defaultdict(int)
    for host in hosts:
        for finding in host.findings:
            codes[finding.code] += 1
    worst = sorted((h for h in hosts if h.grade != "READY"), key=_badness)
    return FleetSummary(
        total=len(hosts),
        grades=grades,
        unscanned=unscanned,
        percent_ready=round(100 * grades["READY"] / len(hosts), 1) if hosts else None,
        worst=[h.subject.label for h in worst[:WORST_OFFENDERS]],
        findings=dict(sorted(codes.items())),
        workload=_workload(hosts, target),
    )


def analyze(
    subjects: Sequence[Subject],
    as_of: datetime,
    target_lifetime: int = DEFAULT_TARGET_LIFETIME,
    unscanned: int = 0,
) -> Analysis:
    """Grade every subject and summarize the fleet. ``as_of`` must be timezone-aware."""
    if as_of.tzinfo is None:
        raise ValueError("as_of must be timezone-aware")
    if target_lifetime <= 0:
        raise ValueError("target_lifetime must be positive")
    ages = [_days(as_of - s.cert.not_before) for s in subjects]
    median_age = statistics.median(ages) if len(ages) >= MIN_PEERS else None
    shared = _shared(subjects)
    hosts = []
    for index, subject in enumerate(subjects):
        cert = subject.cert
        findings = [
            *check_expiry(cert, as_of),
            *check_lifetime(subject, as_of, target_lifetime),
            *check_crypto(cert),
            *check_trust(subject, as_of),
            *check_name(subject),
            *check_manual_renewal(cert, as_of, median_age),
            *check_wildcard(cert),
        ]
        if index in shared:
            findings.append(shared[index])
        findings.sort(key=lambda f: -SEVERITY_RANK[f.severity])
        hosts.append(HostReport(subject, findings))
    return Analysis(as_of, target_lifetime, hosts, summarize(hosts, target_lifetime, unscanned))
