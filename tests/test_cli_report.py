"""``certready scan`` end to end: formats, output files, baselines and --fail-on.

Certificate files and a loopback TLS server stand in for a fleet; no network is needed.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from certready.cli import main
from helpers import Server, make_cert, make_pki, server_context

TIMEOUT = 10.0


#: Fixed issue date, so grades at the --as-of dates below do not depend on today.
START = datetime(2026, 12, 1, tzinfo=timezone.utc)


@pytest.fixture
def certs(tmp_path: Path) -> Path:
    """A 90-day leaf from a private CA (plus the root) and a 1-year self-signed cert.

    Leaf expires 2027-03-01, the self-signed one 2027-12-01.
    """
    folder = tmp_path / "certs"
    folder.mkdir()
    root = make_cert("Corp Root", org="Corp", ca=True, days=3650, not_before=START)
    leaf = make_cert("app.corp.test", root, sans=["app.corp.test"], not_before=START)
    appliance = make_cert("ilo.corp.test", days=365, not_before=START)
    (folder / "app.pem").write_bytes(leaf.pem + root.pem)
    (folder / "root.pem").write_bytes(root.pem)
    (folder / "appliance.pem").write_bytes(appliance.pem)
    return folder


def scan(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    rc = main(["scan", *argv])
    return rc, capsys.readouterr().out


def test_formats(certs: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, table = scan(capsys, "--cert-file", str(certs), "--as-of", "2026-12-21")
    assert rc == 0 and table.startswith("TARGET ")
    assert "summary: 2 graded" in table
    rc, text = scan(capsys, "--cert-file", str(certs), "--as-of", "2026-12-21", "--format", "json")
    assert rc == 0 and json.loads(text)["analysis"]["summary"]["total"] == 2
    _, alias = scan(capsys, "--cert-file", str(certs), "--as-of", "2026-12-21", "--json")
    assert json.loads(alias).keys() == json.loads(text).keys()
    rc, text = scan(capsys, "--cert-file", str(certs), "--as-of", "2026-12-21", "--format", "csv")
    rows = list(csv.DictReader(io.StringIO(text)))
    assert rc == 0 and len(rows) == 3  # app, appliance, root (not graded)
    assert [r["grade"] for r in rows] == ["ATTENTION", "ATTENTION", ""]
    rc, page = scan(capsys, "--cert-file", str(certs), "--as-of", "2026-12-21", "--format", "html")
    assert rc == 0 and page.startswith("<!DOCTYPE html>") and "ilo.corp.test" in page


def test_tls_target_in_html_and_csv(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pki = make_pki(tmp_path)
    with Server(context=server_context(pki)) as server:
        argv = [f"web=127.0.0.1:{server.port}", "--sni", "localhost", "-t", str(TIMEOUT)]
        argv += ["--ca-file", str(pki.root_file)]
        _, page = scan(capsys, *argv, "--format", "html")
        _, text = scan(capsys, *argv, "--format", "csv")
    assert f"<tr><td>web=127.0.0.1:{server.port}</td><td>ok</td>" in page
    row = next(csv.DictReader(io.StringIO(text)))
    assert row["kind"] == "tls" and row["tls"].endswith(" trusted")
    assert row["subject_cn"] == "localhost" and row["issuer"] == "Test CA Issuing"


def test_output_file(certs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "report.html"
    rc = main(["scan", "--cert-file", str(certs), "--format", "html", "-o", str(out)])
    captured = capsys.readouterr()
    assert rc == 0 and captured.out == ""
    assert f"wrote html report to {out}" in captured.err
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_unwritable_output(certs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "no" / "such" / "dir" / "report.csv"
    assert main(["scan", "--cert-file", str(certs), "-o", str(missing)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_baseline_cycle(certs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    baseline = tmp_path / "baseline.json"
    base = ["--cert-file", str(certs), "--as-of", "2026-12-21"]
    rc, _ = scan(capsys, *base, "--save-baseline", str(baseline))
    assert rc == 0
    saved = json.loads(baseline.read_text(encoding="utf-8"))
    assert saved["analysis"]["as_of"] == "2026-12-21T00:00:00+00:00"

    rc, out = scan(capsys, *base, "--baseline", str(baseline))
    assert rc == 0 and "baseline (2026-12-21T00:00:00+00:00): 0 new, 0 changed, 0 fixed" in out

    # A year later every certificate has expired: new findings.
    rc, out = scan(
        capsys,
        "--cert-file",
        str(certs),
        "--as-of",
        "2028-01-01",
        "--baseline",
        str(baseline),
        "--json",
    )
    changes = json.loads(out)["baseline"]
    assert rc == 0
    assert {(c["code"], c["severity"]) for c in changes["new"]} >= {("expired", "blocker")}

    # The same file as --baseline and --save-baseline rolls the baseline forward.
    later = ["--cert-file", str(certs), "--as-of", "2028-01-01"]
    rc, _ = scan(capsys, *later, "--baseline", str(baseline), "--save-baseline", str(baseline))
    rc, out = scan(capsys, *later, "--baseline", str(baseline))
    assert "0 new, 0 changed, 0 fixed" in out


def test_baseline_errors(certs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--cert-file", str(certs), "--baseline", str(tmp_path / "x")]) == 2
    assert "cannot read baseline" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    assert main(["scan", "--cert-file", str(certs), "--baseline", str(bad)]) == 2
    assert "not a certready JSON report" in capsys.readouterr().err


def test_fail_on(certs: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Only ATTENTION findings today: private CA / self-signed lifetimes are not blockers.
    base = ["--cert-file", str(certs), "--as-of", "2026-12-21"]
    assert scan(capsys, *base)[0] == 0
    assert scan(capsys, *base, "--fail-on", "blocker")[0] == 0
    assert scan(capsys, *base, "--fail-on", "attention")[0] == 1
    # Expired later: blockers.
    expired = ["--cert-file", str(certs), "--as-of", "2028-01-01"]
    rc, out = scan(capsys, *expired, "--fail-on", "blocker")
    assert rc == 1 and "expired" in out  # the report is still printed
    # With a baseline only new or worse findings count.
    baseline = tmp_path / "baseline.json"
    scan(capsys, *base, "--save-baseline", str(baseline))
    assert scan(capsys, *base, "--baseline", str(baseline), "--fail-on", "attention")[0] == 0
    rc, _ = scan(capsys, *expired, "--baseline", str(baseline), "--fail-on", "blocker")
    assert rc == 1


def test_table_escapes_hostile_certificate_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    forged = make_cert("evil\x1b[2K\rfake.test  ok  READY\nx", days=365, not_before=START)
    (tmp_path / "evil.pem").write_bytes(forged.pem)
    rc, out = scan(capsys, "--cert-file", str(tmp_path / "evil.pem"), "--as-of", "2026-12-21")
    assert rc == 0
    assert all(line.isprintable() for line in out.splitlines())
    row = out.splitlines()[1]
    assert row.split()[1:3] == ["ok", "ATTENTION"]  # the real grade, not the forged one
    assert "evil\\x1b[2K\\rfake.test  ok  READY\\nx" in row


def test_json_conflicts_with_other_format(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "127.0.0.1", "--json", "--format", "csv"])
    assert exc.value.code == 2
    assert "--json conflicts with --format csv" in capsys.readouterr().err


def test_bad_format_and_fail_on(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["--format", "xml"], ["--fail-on", "info"]):
        with pytest.raises(SystemExit) as exc:
            main(["scan", "127.0.0.1", *argv])
        assert exc.value.code == 2
