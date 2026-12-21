from __future__ import annotations

import csv
import io
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from certready.analyze import Analysis, Subject, analyze
from certready.collect import TargetResult
from certready.files import FileResult
from certready.report import (
    CSV_COLUMNS,
    TABLE_COLUMNS,
    Baseline,
    BaselineError,
    Scan,
    diff,
    load_baseline,
    render_csv,
    render_html,
    render_json,
    render_table,
    safe_text,
    should_fail,
)
from certready.targets import Target
from factories import AS_OF, cert, manual

EVIL = '<script>alert("x")</script>'


def fleet(as_of_days: int = 0) -> Scan:
    """A small fleet: one READY host, one manual long-lived cert, one unreachable target,
    and a certificate file with a hostile CN."""
    good = cert(cn="good.example.test")
    bad = manual(cn="bad.example.test", days=365)
    hostile = manual(cn=EVIL, sans=[EVIL], days=100)
    results = [
        TargetResult(
            Target("good.example.test", 443),
            "ok",
            sni="good.example.test",
            tls_version="TLSv1.3",
            chain=[good],
            trusted=True,
        ),
        TargetResult(Target("bad.example.test", 443), "ok", sni="bad.example.test", chain=[bad]),
        TargetResult(Target("down.example.test", 443), "refused", "connection refused"),
    ]
    files = [FileResult("certs/=evil.pem", "ok", certs=[hostile])]
    subjects = [
        Subject("good.example.test:443", good, host="good.example.test", trusted=True),
        Subject("bad.example.test:443", bad, host="bad.example.test", trusted=True),
        Subject("certs/=evil.pem", hostile),
    ]
    analysis = analyze(subjects, AS_OF + timedelta(days=as_of_days), 47, unscanned=1)
    return Scan(results, files, analysis)


def grades(analysis: Analysis) -> dict[str, str]:
    return {h.subject.label: h.grade for h in analysis.hosts}


def test_fleet_fixture_grades() -> None:
    assert grades(fleet().analysis) == {
        "good.example.test:443": "READY",
        "bad.example.test:443": "BLOCKER",
        "certs/=evil.pem": "ATTENTION",
    }


# --- table -------------------------------------------------------------------------


def test_table_lists_every_target_and_file() -> None:
    lines = render_table(fleet()).splitlines()
    assert lines[0].split() == list(TABLE_COLUMNS)
    # Columns are aligned: every row starts its STATUS cell at the same offset.
    offset = lines[0].index("STATUS")
    assert [line[offset:].split()[0] for line in lines[1:5]] == ["ok", "ok", "refused", "ok"]
    assert lines[1].split()[:3] == ["good.example.test:443", "ok", "READY"]
    assert lines[3].split()[:3] == ["down.example.test:443", "refused", "-"]
    assert lines[3].endswith("connection refused")
    assert lines[1].split()[3:6] == ["2027-03-10", "79d", "90d"]


def test_table_findings_and_summary() -> None:
    out = render_table(fleet())
    assert "  bad.example.test:443  BLOCKER\n    blocker   lifetime_too_long:" in out
    assert "  good.example.test:443  READY\n    info      lifetime_too_long:" in out
    assert "down.example.test:443  refused" in out and "  down.example.test" not in out
    assert "summary: 3 graded (1 READY, 1 ATTENTION, 1 BLOCKER), 33.3% ready, 1 without" in out
    assert "policy as of 2026-12-21: max validity 200d, 100d from 2027-03-15" in out
    assert "certready explain CODE" in out
    assert "baseline" not in out


# --- JSON --------------------------------------------------------------------------


def test_json_report() -> None:
    data = json.loads(render_json(fleet()))
    assert data["report_version"] == 1
    assert [t["status"] for t in data["targets"]] == ["ok", "ok", "refused"]
    assert data["files"][0]["path"] == "certs/=evil.pem"
    assert data["analysis"]["summary"]["grades"] == {"READY": 1, "ATTENTION": 1, "BLOCKER": 1}
    assert "baseline" not in data


# --- CSV ---------------------------------------------------------------------------


def test_csv_report() -> None:
    rows = list(csv.DictReader(io.StringIO(render_csv(fleet()))))
    assert list(rows[0]) == list(CSV_COLUMNS)
    assert [r["label"] for r in rows] == [
        "good.example.test:443",
        "bad.example.test:443",
        "down.example.test:443",
        "certs/=evil.pem",
    ]
    good, bad, down, hostile = rows
    assert good["grade"] == "READY" and good["findings"] == "lifetime_too_long:info"
    assert good["days_left"] == "79"
    assert good["tls"] == "TLSv1.3 trusted" and good["lifetime_days"] == "90"
    assert bad["findings"].split(";")[0] == "lifetime_too_long:blocker"
    assert "manual_renewal:attention" in bad["findings"]
    assert down["status"] == "refused" and down["error"] == "connection refused"
    assert down["grade"] == "" and down["not_after"] == ""
    assert hostile["kind"] == "file" and hostile["subject_cn"] == EVIL


def test_csv_neutralises_formulas() -> None:
    formula = manual(cn="=HYPERLINK(1)", sans=["-x"], issuer_cn="@SUM(A1)")
    results = [TargetResult(Target("a.test", 443), "ok", chain=[formula])]
    analysis = analyze([Subject("a.test:443", formula, host="a.test")], AS_OF)
    row = next(csv.DictReader(io.StringIO(render_csv(Scan(results, [], analysis)))))
    assert row["subject_cn"] == "'=HYPERLINK(1)"
    assert row["sans"] == "'-x"
    assert row["issuer"] == "'@SUM(A1)"


#: Erases the current line and prints a fake READY row, then splits the row in two.
FORGE = "evil\x1b]0;PWNED\x07\x1b[2K\rfake.example  ok  READY\nx\u202e"
FORGE_SHOWN = "evil\\x1b]0;PWNED\\x07\\x1b[2K\\rfake.example  ok  READY\\nx\\u202e"


def forged_scan() -> Scan:
    hostile = manual(cn=FORGE, sans=[FORGE], issuer_cn=FORGE)
    results = [TargetResult(Target("a.test", 443), "ok", chain=[hostile], trusted=True)]
    analysis = analyze([Subject("a.test:443", hostile, host="a.test", trusted=True)], AS_OF)
    return Scan(results, [], analysis)


def test_safe_text() -> None:
    assert safe_text("plain text, naïve ünïcode") == "plain text, naïve ünïcode"
    assert safe_text(FORGE) == FORGE_SHOWN
    assert safe_text("\x7f\x9b\t") == "\\x7f\\x9b\\t"


def test_table_escapes_control_characters_from_certificates() -> None:
    scan = forged_scan()
    text = render_table(scan)
    lines = text.splitlines()
    assert all(line.isprintable() for line in lines)  # no ESC, BEL, CR, bidi overrides
    # Same number of lines as a harmless name: nothing split a row in two.
    assert len(lines) == len(render_table(fleet_of_one()).splitlines())
    # The real row and grade survive, and the name and issuer are shown escaped.
    assert lines[1].split()[:3] == ["a.test:443", "ok", "BLOCKER"]
    assert lines[1].count(FORGE_SHOWN) == 2
    # Findings quote certificate fields too: name_mismatch lists the SANs.
    mismatch = next(line for line in lines if "name_mismatch:" in line)
    assert mismatch.endswith(f"(names: {FORGE_SHOWN})")


def fleet_of_one() -> Scan:
    """The same host with a harmless name, to compare line counts."""
    plain = manual(cn="x", sans=["x"], issuer_cn="x")
    results = [TargetResult(Target("a.test", 443), "ok", chain=[plain], trusted=True)]
    analysis = analyze([Subject("a.test:443", plain, host="a.test", trusted=True)], AS_OF)
    return Scan(results, [], analysis)


def test_csv_escapes_control_characters_and_spaced_formulas() -> None:
    row = next(csv.DictReader(io.StringIO(render_csv(forged_scan()))))
    assert row["subject_cn"] == FORGE_SHOWN and row["issuer"] == FORGE_SHOWN
    spaced = manual(cn="  =HYPERLINK(1)", sans=["\t=1+1"])
    results = [TargetResult(Target("a.test", 443), "ok", chain=[spaced])]
    analysis = analyze([Subject("a.test:443", spaced, host="a.test")], AS_OF)
    row = next(csv.DictReader(io.StringIO(render_csv(Scan(results, [], analysis)))))
    assert row["subject_cn"] == "'  =HYPERLINK(1)"
    assert row["sans"] == "\\t=1+1"  # escaped, so it no longer starts a formula


# --- HTML --------------------------------------------------------------------------


def test_html_is_self_contained_and_escaped() -> None:
    page = render_html(fleet())
    assert page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>")
    for external in ("<link", "src=", "@import", "url(", "http://", "https://"):
        assert external not in page
    # The only script is our inline sorter; certificate text is escaped.
    assert page.count("<script>") == 1
    assert EVIL not in page
    assert html_escaped(EVIL) in page


def html_escaped(text: str) -> str:
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


def test_html_summary_and_sortable_table() -> None:
    page = render_html(fleet())
    assert '<div class="card BLOCKER"><b>1</b>BLOCKER</div>' in page
    assert "<b>33.3%</b>ready" in page
    assert '<table class="sortable">' in page
    assert '<th data-type="num">Days left</th>' in page
    # Grades sort by severity and days numerically, via data-sort.
    assert '<td data-sort="2"><span class="g BLOCKER">BLOCKER</span></td>' in page
    assert '<td data-sort="79">79d</td>' in page
    rows = re.findall(r"<tr><td>(.*?)</td>", page)
    assert rows == [
        "good.example.test:443",
        "bad.example.test:443",
        "down.example.test:443",
        "certs/=evil.pem",
    ]
    assert "Changes since baseline" not in page


# --- baseline ----------------------------------------------------------------------


def baseline_of(scan: Scan, tmp_path: Path) -> Baseline:
    path = tmp_path / "baseline.json"
    path.write_text(render_json(scan), encoding="utf-8")
    return load_baseline(path)


def test_baseline_roundtrip_has_no_changes(tmp_path: Path) -> None:
    scan = fleet()
    changes = diff(baseline_of(scan, tmp_path), scan.analysis)
    assert (changes.new, changes.changed, changes.fixed, changes.missing) == ([], [], [], [])
    assert changes.baseline_as_of == AS_OF.isoformat()


def test_baseline_new_changed_fixed_missing(tmp_path: Path) -> None:
    before = fleet()
    baseline = baseline_of(before, tmp_path)
    # Pretend the good host's certificate moved on 75 days (expiring soon), the hostile
    # file's findings were fixed, and the bad host was not reachable this time.
    baseline.hosts["certs/=evil.pem"]["weak_key"] = "blocker"
    baseline.hosts["good.example.test:443"]["expiring_soon"] = "info"
    later = fleet(as_of_days=75)
    later.analysis.hosts = [
        h for h in later.analysis.hosts if h.subject.label != "bad.example.test:443"
    ]
    changes = diff(baseline, later.analysis)
    assert [(c.label, c.code, c.previous, c.severity) for c in changes.changed] == [
        ("good.example.test:443", "expiring_soon", "info", "blocker")
    ]
    assert [(c.label, c.code, c.severity) for c in changes.fixed] == [
        ("certs/=evil.pem", "weak_key", "blocker")
    ]
    assert changes.missing == ["bad.example.test:443"]  # not reported as fixed
    assert all(c.label != "bad.example.test:443" for c in changes.fixed)
    assert [c.code for c in changes.worse()] == [c.code for c in [*changes.new, *changes.changed]]


def test_baseline_new_host_findings_are_new(tmp_path: Path) -> None:
    scan = fleet()
    baseline = baseline_of(scan, tmp_path)
    del baseline.hosts["bad.example.test:443"]
    changes = diff(baseline, scan.analysis)
    assert {c.label for c in changes.new} == {"bad.example.test:443"}
    assert {c.code for c in changes.new} == {"lifetime_too_long", "manual_renewal"}
    assert all(c.previous is None and c.worse for c in changes.new)


def test_diff_rendering(tmp_path: Path) -> None:
    scan = fleet()
    baseline = baseline_of(scan, tmp_path)
    baseline.hosts["good.example.test:443"]["weak_key"] = "blocker"
    baseline.hosts["bad.example.test:443"]["lifetime_too_long"] = "attention"
    baseline.hosts["gone.example.test:443"] = {}
    scan.diff = diff(baseline, scan.analysis)
    table = render_table(scan)
    assert f"baseline ({AS_OF.isoformat()}): 0 new, 1 changed, 1 fixed" in table
    assert "  changed bad.example.test:443  lifetime_too_long (attention -> blocker)" in table
    assert "  fixed   good.example.test:443  weak_key (blocker)" in table
    assert "  not graded this time: gone.example.test:443" in table
    data = json.loads(render_json(scan))
    assert data["baseline"]["changed"][0]["previous"] == "attention"
    assert data["baseline"]["missing"] == ["gone.example.test:443"]
    rows = list(csv.DictReader(io.StringIO(render_csv(scan))))
    assert rows[0]["baseline_changes"] == "fixed:weak_key"
    assert rows[1]["baseline_changes"] == "changed:lifetime_too_long"
    page = render_html(scan)
    assert "Changes since baseline" in page and "attention &rarr; blocker" in page


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "cannot read baseline"),
        ("{not json", "not valid JSON"),
        ('{"targets": []}', "not a certready JSON report"),
        ('{"analysis": {"hosts": [{"label": "a"}]}}', "not a certready JSON report"),
        (
            '{"analysis": {"hosts": [{"label": "a", "findings": '
            '[{"code": "x", "severity": "fatal"}]}]}}',
            "unknown finding severity",
        ),
    ],
)
def test_load_baseline_errors(tmp_path: Path, content: str | None, message: str) -> None:
    path = tmp_path / "baseline.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    with pytest.raises(BaselineError, match=message):
        load_baseline(path)


# --- --fail-on ---------------------------------------------------------------------


def test_should_fail_without_baseline() -> None:
    analysis = fleet().analysis
    assert should_fail(analysis, "blocker") and should_fail(analysis, "attention")
    ready = analyze([Subject("ok:443", cert(), host="www.example.test")], AS_OF)
    assert not should_fail(ready, "blocker") and not should_fail(ready, "attention")
    attention = analyze([Subject("a:443", cert(days=100), host="www.example.test")], AS_OF)
    assert should_fail(attention, "attention") and not should_fail(attention, "blocker")


def test_should_fail_with_baseline_only_counts_new_or_worse(tmp_path: Path) -> None:
    scan = fleet()
    baseline = baseline_of(scan, tmp_path)
    unchanged = diff(baseline, scan.analysis)
    assert not should_fail(scan.analysis, "attention", unchanged)
    baseline.hosts["bad.example.test:443"]["lifetime_too_long"] = "attention"
    worse = diff(baseline, scan.analysis)
    assert should_fail(scan.analysis, "blocker", worse)
    baseline.hosts["bad.example.test:443"]["lifetime_too_long"] = "blocker"
    baseline.hosts["bad.example.test:443"]["manual_renewal"] = "blocker"
    better = diff(baseline, scan.analysis)
    assert better.changed and not should_fail(scan.analysis, "attention", better)


def test_html_is_ascii_whatever_the_certificate_says() -> None:
    leaf = manual(cn="www.münchen.example", sans=["www.münchen.example"])
    results = [TargetResult(Target("a.test", 443), "ok", chain=[leaf])]
    analysis = analyze([Subject("a.test:443", leaf, host="a.test")], AS_OF)
    page = render_html(Scan(results, [], analysis))
    assert page.isascii() and "www.m&#252;nchen.example" in page
