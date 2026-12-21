from __future__ import annotations

import pytest

import certready.analyze
import certready.certinfo
from certready.cli import main
from certready.explain import GUIDANCE, UnknownTopicError, explain

CODES = [
    certready.analyze.LIFETIME_TOO_LONG,
    certready.analyze.EXPIRED,
    certready.analyze.EXPIRING_SOON,
    certready.analyze.SELF_SIGNED,
    certready.analyze.UNTRUSTED_CA,
    certready.analyze.WEAK_KEY,
    certready.analyze.WEAK_SIGNATURE,
    certready.analyze.WILDCARD,
    certready.analyze.NAME_MISMATCH,
    certready.analyze.MANUAL_RENEWAL,
    certready.analyze.SHARED_CERT,
]


def test_every_finding_code_has_guidance() -> None:
    assert set(CODES) <= set(GUIDANCE)
    assert set(list(GUIDANCE)[: len(CODES)]) == set(CODES)  # codes first, then topics


def test_guidance_covers_the_practical_options() -> None:
    text = explain()
    for keyword in (
        "certbot",
        "win-acme",
        "acme.sh",
        "cert-manager",
        "IIS",
        "iLO",
        "step-ca",
        "AD CS",
        "47 days",
        "External Account Binding",
    ):
        assert keyword in text
    assert all(len(line) <= 80 for line in text.splitlines())


def test_explain_selected_topics() -> None:
    text = explain(["manual_renewal", "iis"])
    assert text.startswith("manual_renewal: Renewal looks manual\n  ")
    assert "\niis: IIS and Windows servers\n" in text
    assert "certbot (Linux" not in text


def test_unknown_topic() -> None:
    with pytest.raises(UnknownTopicError, match="no guidance for nope"):
        explain(["nope"])


def test_cli_explain_needs_no_cryptography(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(certready.certinfo, "have_cryptography", lambda: False)
    assert main(["explain", "expired"]) == 0
    assert capsys.readouterr().out.startswith("expired: Certificate expired\n")
    assert main(["explain"]) == 0
    out = capsys.readouterr().out
    assert all(f"\n{code}: " in f"\n{out}" for code in GUIDANCE)


def test_cli_explain_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "expired", "bogus"]) == 2
    assert "no guidance for bogus" in capsys.readouterr().err
