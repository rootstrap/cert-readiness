"""Reports: plain terminal table, JSON, CSV and a self-contained HTML page.

Renderers are pure functions of a :class:`Scan` and return text; the CLI decides where it
goes. Baselines are earlier JSON reports: :func:`load_baseline` reads one and :func:`diff`
compares its findings with the current scan.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from certready import __version__
from certready.analyze import (
    GRADES,
    SEVERITY_RANK,
    Analysis,
    HostReport,
    max_validity,
    next_reduction,
)
from certready.certinfo import CertInfo
from certready.collect import TargetResult
from certready.files import FileResult

FORMATS = ("table", "json", "csv", "html")
FAIL_ON = ("blocker", "attention")
#: Version of the JSON report layout (also the baseline file format).
REPORT_VERSION = 1


class BaselineError(ValueError):
    """Raised for a baseline file that cannot be read or is not a certready report."""


# --- baseline diff -------------------------------------------------------------------


@dataclass(frozen=True)
class Change:
    """One finding that differs from the baseline."""

    label: str
    code: str
    #: Current severity (the baseline's for fixed findings).
    severity: str
    #: Baseline severity, for changed findings.
    previous: str | None = None
    message: str = ""

    @property
    def worse(self) -> bool:
        """New, or more severe than in the baseline."""
        if self.previous is None:
            return True
        return SEVERITY_RANK[self.severity] > SEVERITY_RANK[self.previous]

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "code": self.code,
            "severity": self.severity,
            "previous": self.previous,
            "message": self.message,
        }


@dataclass
class Baseline:
    as_of: str | None
    #: label -> {finding code -> severity} for every graded host in the baseline.
    hosts: dict[str, dict[str, str]]


@dataclass
class Diff:
    """Findings compared with a baseline, keyed by ``(label, code)``.

    ``changed`` means the severity changed; messages are ignored since they embed day
    counts. Findings of hosts not graded in this scan (unreachable, or no longer listed)
    are not counted as fixed: those labels are listed in ``missing`` instead.
    """

    baseline_as_of: str | None
    new: list[Change] = field(default_factory=list)
    changed: list[Change] = field(default_factory=list)
    fixed: list[Change] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    def all(self) -> Iterator[tuple[str, Change]]:
        """``(kind, change)`` for every new, changed and fixed finding, in that order."""
        groups = (("new", self.new), ("changed", self.changed), ("fixed", self.fixed))
        for kind, group in groups:
            for change in group:
                yield kind, change

    def worse(self) -> list[Change]:
        return [c for c in [*self.new, *self.changed] if c.worse]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_as_of": self.baseline_as_of,
            "new": [c.to_dict() for c in self.new],
            "changed": [c.to_dict() for c in self.changed],
            "fixed": [c.to_dict() for c in self.fixed],
            "missing": self.missing,
        }


def load_baseline(path: str | Path) -> Baseline:
    """Read a JSON report written by ``--json`` or ``--save-baseline``."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise BaselineError(f"baseline {path} is not valid JSON: {exc}") from exc
    try:
        analysis = data["analysis"]
        hosts = {
            str(host["label"]): {str(f["code"]): str(f["severity"]) for f in host["findings"]}
            for host in analysis["hosts"]
        }
    except (KeyError, TypeError) as exc:
        raise BaselineError(f"baseline {path} is not a certready JSON report") from exc
    for findings in hosts.values():
        if any(severity not in SEVERITY_RANK for severity in findings.values()):
            raise BaselineError(f"baseline {path} has an unknown finding severity")
    as_of = analysis.get("as_of")
    return Baseline(as_of if isinstance(as_of, str) else None, hosts)


def diff(baseline: Baseline, analysis: Analysis) -> Diff:
    result = Diff(baseline.as_of)
    current = {h.subject.label: h for h in analysis.hosts}
    for label, host in current.items():
        before = baseline.hosts.get(label, {})
        codes = set()
        for f in host.findings:
            codes.add(f.code)
            if f.code not in before:
                result.new.append(Change(label, f.code, f.severity, None, f.message))
            elif before[f.code] != f.severity:
                result.changed.append(Change(label, f.code, f.severity, before[f.code], f.message))
        for code, severity in sorted(before.items()):
            if code not in codes:
                result.fixed.append(Change(label, code, severity))
    result.missing = sorted(label for label in baseline.hosts if label not in current)
    return result


def should_fail(analysis: Analysis, level: str, changes: Diff | None = None) -> bool:
    """True when a finding at or above ``level`` warrants a non-zero exit.

    Without a baseline any such finding counts; with one, only new or worsened findings do.
    """
    threshold = SEVERITY_RANK[level]
    if changes is not None:
        return any(SEVERITY_RANK[c.severity] >= threshold for c in changes.worse())
    return any(
        SEVERITY_RANK[f.severity] >= threshold for host in analysis.hosts for f in host.findings
    )


# --- rows ----------------------------------------------------------------------------


@dataclass
class Scan:
    """Everything one ``certready scan`` produced."""

    results: list[TargetResult]
    files: list[FileResult]
    analysis: Analysis
    diff: Diff | None = None


@dataclass(frozen=True)
class Row:
    """One scanned target or file, whether or not it yielded a graded certificate."""

    label: str
    kind: str
    status: str
    error: str | None
    cert: CertInfo | None
    report: HostReport | None
    detail: str
    tls_version: str | None = None
    trusted: bool | None = None

    @property
    def grade(self) -> str:
        return self.report.grade if self.report else ""


def safe_text(text: str) -> str:
    """Replace control and format characters with visible escapes (``\\x1b``, ``\\n``).

    Certificate fields are chosen by whoever runs the endpoint; this keeps them from
    moving the cursor, rewriting lines or splitting one row into several in a terminal.
    """
    if text.isprintable():
        return text
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text
    )


def _trust(trusted: bool | None) -> str:
    return {True: "trusted", False: "untrusted", None: "trust-unknown"}[trusted]


def rows(scan: Scan) -> Iterator[Row]:
    reports = {h.subject.label: h for h in scan.analysis.hosts}
    for r in scan.results:
        label = str(r.target)
        detail = f"{r.tls_version or '?'} {_trust(r.trusted)}" if r.status == "ok" else ""
        report = reports.get(label)
        yield Row(label, "tls", r.status, r.error, r.leaf, report, detail, r.tls_version, r.trusted)
    for f in scan.files:
        detail = f"{len(f.certs)} cert(s)" if f.status == "ok" else ""
        if f.leaf is not None and f.leaf.is_ca:
            detail += ", CA (not graded)"
        yield Row(f.path, "file", f.status, f.error, f.leaf, reports.get(f.path), detail)


def cert_name(cert: CertInfo) -> str:
    return cert.subject_cn or (cert.sans[0] if cert.sans else cert.subject)


def _issuer(cert: CertInfo) -> str:
    acme = f" (ACME: {cert.acme_ca}{'?' if cert.acme_hint == 'heuristic' else ''})"
    return (cert.issuer_cn or cert.issuer) + (acme if cert.acme_ca else "")


def _key(cert: CertInfo) -> str:
    return f"{cert.key_type}{cert.key_size or ''}"


def days_left(cert: CertInfo, analysis: Analysis) -> int:
    """Whole days from the analysis date to expiry; negative once expired."""
    return (cert.not_after - analysis.as_of).days


# --- table ---------------------------------------------------------------------------

TABLE_COLUMNS = (
    "TARGET",
    "STATUS",
    "GRADE",
    "EXPIRES",
    "LEFT",
    "LIFETIME",
    "KEY",
    "TLS",
    "TRUST",
    "NAME",
    "ISSUER",
)


def _table_cells(row: Row, analysis: Analysis) -> list[str]:
    cert = row.cert
    if cert is None:
        return [row.label, row.status, *["-"] * (len(TABLE_COLUMNS) - 3), row.error or ""]
    return [
        row.label,
        row.status,
        row.grade or "-",
        f"{cert.not_after:%Y-%m-%d}",
        f"{days_left(cert, analysis)}d",
        f"{cert.lifetime_days:g}d",
        _key(cert),
        row.tls_version or "-",
        _trust(row.trusted) if row.kind == "tls" else "-",
        cert_name(cert),
        _issuer(cert),
    ]


def format_table(header: tuple[str, ...], body: list[list[str]]) -> list[str]:
    body = [[safe_text(cell) for cell in cells] for cells in body]
    widths = [max(len(cell) for cell in column) for column in zip(header, *body)]
    lines = []
    for cells in [list(header), *body]:
        padded = [cell.ljust(width) for cell, width in zip(cells, widths)]
        lines.append("  ".join(padded).rstrip())
    return lines


def summary_lines(analysis: Analysis) -> list[str]:
    s, day = analysis.summary, analysis.as_of.date()
    grades = ", ".join(f"{count} {grade}" for grade, count in s.grades.items())
    ready = "n/a" if s.percent_ready is None else f"{s.percent_ready:g}%"
    step = next_reduction(day)
    policy = f"max validity {max_validity(day)}d" + (f", {step[1]}d from {step[0]}" if step else "")
    w = s.workload
    lines = [
        f"summary: {s.total} graded ({grades}), {ready} ready, {s.unscanned} without a cert",
        f"policy as of {day}: {policy}; target {analysis.target_lifetime}d",
        f"renewals/year for {w.certificates} cert(s): {w.now:g} now, {w.at_47:g} at 47d; "
        f"{w.manual_certificates} manual-looking: {w.manual_now:g} now, "
        f"{w.manual_at_47:g} at 47d",
    ]
    if s.worst:
        lines.append(f"worst: {', '.join(s.worst)}")
    return lines


def _change_line(kind: str, change: Change) -> str:
    severity = change.severity
    if change.previous is not None:
        severity = f"{change.previous} -> {change.severity}"
    return f"  {kind:<7} {change.label}  {change.code} ({severity})"


def diff_lines(changes: Diff) -> list[str]:
    since = f" ({changes.baseline_as_of})" if changes.baseline_as_of else ""
    lines = [
        f"baseline{since}: {len(changes.new)} new, {len(changes.changed)} changed, "
        f"{len(changes.fixed)} fixed"
    ]
    lines += [_change_line(kind, c) for kind, c in changes.all()]
    if changes.missing:
        lines.append(f"  not graded this time: {', '.join(changes.missing)}")
    return lines


def render_table(scan: Scan) -> str:
    """Plain-text table, then findings per target, the fleet summary and any diff."""
    all_rows = list(rows(scan))
    body = [_table_cells(row, scan.analysis) for row in all_rows]
    lines = format_table(TABLE_COLUMNS, body)
    flagged = [row for row in all_rows if row.report and row.report.findings]
    if flagged:
        lines += ["", "findings:"]
        for row in flagged:
            assert row.report is not None
            lines.append(f"  {row.label}  {row.grade}")
            lines += [f"    {f.severity:<9} {f.code}: {f.message}" for f in row.report.findings]
    lines += ["", *summary_lines(scan.analysis)]
    if scan.diff is not None:
        lines += diff_lines(scan.diff)
    if flagged:
        lines.append("run 'certready explain CODE' for remediation guidance")
    # Every line goes through safe_text: findings and summaries quote certificate fields.
    return "\n".join(safe_text(line) for line in lines) + "\n"


# --- JSON ----------------------------------------------------------------------------


def report_dict(scan: Scan) -> dict[str, Any]:
    data: dict[str, Any] = {
        "certready": __version__,
        "report_version": REPORT_VERSION,
        "targets": [r.to_dict() for r in scan.results],
        "files": [f.to_dict() for f in scan.files],
        "analysis": scan.analysis.to_dict(),
    }
    if scan.diff is not None:
        data["baseline"] = scan.diff.to_dict()
    return data


def render_json(scan: Scan) -> str:
    return json.dumps(report_dict(scan), indent=2) + "\n"


# --- CSV -----------------------------------------------------------------------------

CSV_COLUMNS = (
    "label",
    "kind",
    "status",
    "error",
    "grade",
    "subject_cn",
    "sans",
    "issuer",
    "acme_ca",
    "not_after",
    "days_left",
    "lifetime_days",
    "key",
    "tls",
    "sha256",
    "findings",
    "baseline_changes",
)


def _csv_safe(value: Any) -> Any:
    """Escape control characters and keep spreadsheet apps from evaluating formulas.

    Text taken from certificates could otherwise start a formula, also after leading
    spaces, which some spreadsheet apps ignore.
    """
    if not isinstance(value, str):
        return value
    value = safe_text(value)
    if value.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def _changes_by_label(changes: Diff | None) -> dict[str, list[str]]:
    by_label: dict[str, list[str]] = {}
    if changes is None:
        return by_label
    for kind, c in changes.all():
        by_label.setdefault(c.label, []).append(f"{kind}:{c.code}")
    return by_label


def render_csv(scan: Scan) -> str:
    """One row per target or certificate file; findings are ``code:severity`` joined by ``;``."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    changes = _changes_by_label(scan.diff)
    for row in rows(scan):
        cert, findings = row.cert, row.report.findings if row.report else []
        values: list[Any] = [row.label, row.kind, row.status, row.error or "", row.grade]
        if cert is None:
            values += [""] * 9
        else:
            values += [
                cert.subject_cn or "",
                " ".join(cert.sans),
                cert.issuer_cn or cert.issuer,
                cert.acme_ca or "",
                cert.not_after.isoformat(),
                days_left(cert, scan.analysis),
                cert.lifetime_days,
                _key(cert),
                row.detail if row.kind == "tls" else "",
                cert.sha256,
            ]
        values.append(";".join(f"{f.code}:{f.severity}" for f in findings))
        values.append(";".join(changes.get(row.label, [])))
        writer.writerow([_csv_safe(v) for v in values])
    return buffer.getvalue()


# --- HTML ----------------------------------------------------------------------------

_CSS = """
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:24px;color:#1f2328}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.muted{color:#59636e}.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{border:1px solid #d1d9e0;border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px}
table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #d1d9e0;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa;position:sticky;top:0}
th[data-type]{cursor:pointer;user-select:none}th[data-type]:after{content:" \\2195";color:#8c959f}
.g{font-weight:600;border-radius:4px;padding:1px 6px;white-space:nowrap}
.READY{background:#dafbe1;color:#116329}.ATTENTION{background:#fff8c5;color:#7d4e00}
.BLOCKER{background:#ffebe9;color:#a40e26}
.blocker{color:#a40e26}.attention{color:#7d4e00}.info{color:#59636e}
ul{margin:0;padding-left:18px}code{font-size:13px}
"""

_JS = """
document.querySelectorAll("table.sortable th[data-type]").forEach(function (th) {
  th.addEventListener("click", function () {
    var table = th.closest("table"), body = table.tBodies[0];
    var index = Array.prototype.indexOf.call(th.parentNode.children, th);
    var numeric = th.dataset.type === "num", asc = th.dataset.dir !== "asc";
    th.dataset.dir = asc ? "asc" : "desc";
    var key = function (tr) {
      var cell = tr.children[index], value = cell.dataset.sort || cell.textContent.trim();
      return numeric ? parseFloat(value) : value.toLowerCase();
    };
    Array.prototype.slice.call(body.rows).sort(function (a, b) {
      var x = key(a), y = key(b);
      if (numeric) {
        if (isNaN(x)) return 1;
        if (isNaN(y)) return -1;
      }
      return (x < y ? -1 : x > y ? 1 : 0) * (asc ? 1 : -1);
    }).forEach(function (tr) { body.appendChild(tr); });
  });
});
"""

_HTML_COLUMNS = (
    ("Target", "text"),
    ("Status", "text"),
    ("Grade", "num"),
    ("Expires", "text"),
    ("Days left", "num"),
    ("Lifetime", "num"),
    ("Key", "text"),
    ("Name", "text"),
    ("Issuer", "text"),
    ("Findings", None),
)


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _td(text: object, sort: object | None = None, css: str = "") -> str:
    attrs = f' data-sort="{_e(sort)}"' if sort is not None else ""
    attrs += f' class="{css}"' if css else ""
    return f"<td{attrs}>{_e(text)}</td>"


def _grade_td(report: HostReport | None) -> str:
    if report is None:
        return '<td data-sort="-1">-</td>'
    grade = report.grade
    rank = GRADES.index(grade)
    return f'<td data-sort="{rank}"><span class="g {grade}">{grade}</span></td>'


def _html_row(row: Row, analysis: Analysis) -> str:
    cells = [_td(row.label), _td(row.status), _grade_td(row.report)]
    cert = row.cert
    if cert is None:
        cells += [_td("-"), _td("-", ""), _td("-", ""), _td("-"), _td("-"), _td(row.error or "")]
    else:
        left = days_left(cert, analysis)
        cells += [
            _td(f"{cert.not_after:%Y-%m-%d}"),
            _td(f"{left}d", left),
            _td(f"{cert.lifetime_days:g}d", cert.lifetime_days),
            _td(_key(cert)),
            _td(cert_name(cert)),
            _td(_issuer(cert) + (f" - {row.detail}" if row.detail else "")),
        ]
    findings = row.report.findings if row.report else []
    items = "".join(
        f'<li class="{f.severity}"><code>{_e(f.code)}</code> {_e(f.message)}</li>' for f in findings
    )
    cells.append(f"<td><ul>{items}</ul></td>" if items else "<td></td>")
    return "<tr>" + "".join(cells) + "</tr>"


def _card(value: object, label: str, css: str = "") -> str:
    cls = f"card {css}".strip()
    return f'<div class="{cls}"><b>{_e(value)}</b>{_e(label)}</div>'


def _html_list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"


def _html_diff(changes: Diff) -> list[str]:
    since = f" ({changes.baseline_as_of})" if changes.baseline_as_of else ""
    out = [
        f"<h2>Changes since baseline{_e(since)}</h2>",
        f"<p>{len(changes.new)} new, {len(changes.changed)} changed, "
        f"{len(changes.fixed)} fixed</p>",
    ]
    items = []
    for kind, c in changes.all():
        severity = f"{_e(c.previous)} &rarr; {_e(c.severity)}" if c.previous else _e(c.severity)
        items.append(
            f'<span class="{_e(c.severity)}">{kind}</span> {_e(c.label)} '
            f"<code>{_e(c.code)}</code> ({severity})"
        )
    if changes.missing:
        items.append("not graded this time: " + _e(", ".join(changes.missing)))
    if items:
        out.append(_html_list(items))
    return out


def render_html(scan: Scan) -> str:
    """A single self-contained page: inline CSS and JS, no external assets or links."""
    analysis = scan.analysis
    s, w = analysis.summary, analysis.summary.workload
    ready = "n/a" if s.percent_ready is None else f"{s.percent_ready:g}%"
    head = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>certready report</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>certready report</h1>",
        f'<p class="muted">{_e(summary_lines(analysis)[1])}. '
        f"Generated by certready {_e(__version__)} (read-only).</p>",
        '<div class="cards">',
        _card(s.total, "graded"),
        *(_card(s.grades[g], g, g) for g in GRADES),
        _card(ready, "ready"),
        _card(s.unscanned, "without a cert"),
        "</div>",
        "<h2>Fleet summary</h2>",
        _html_list(
            [
                f"Renewals per year for {w.certificates} certificate(s): {w.now:g} now, "
                f"{w.at_47:g} at 47 days.",
                f"{w.manual_certificates} manual-looking certificate(s): {w.manual_now:g} "
                f"renewals per year now, {w.manual_at_47:g} at 47 days.",
                "Worst: " + (_e(", ".join(s.worst)) if s.worst else "none"),
                "Findings: "
                + (", ".join(f"<code>{_e(c)}</code> {n}" for c, n in s.findings.items()) or "none"),
            ]
        ),
    ]
    if scan.diff is not None:
        head += _html_diff(scan.diff)
    header = "".join(
        f'<th data-type="{kind}">{_e(name)}</th>' if kind else f"<th>{_e(name)}</th>"
        for name, kind in _HTML_COLUMNS
    )
    table = [
        "<h2>Targets and files</h2>",
        '<table class="sortable"><thead><tr>' + header + "</tr></thead><tbody>",
        *(_html_row(row, analysis) for row in rows(scan)),
        "</tbody></table>",
        '<p class="muted">Click a column header to sort. Run <code>certready explain '
        "CODE</code> for remediation guidance.</p>",
        f"<script>{_JS}</script>",
        "</body></html>",
    ]
    page = "\n".join(head + table) + "\n"
    # ASCII with character references reads correctly whatever encoding saves it.
    return page.encode("ascii", "xmlcharrefreplace").decode("ascii")


RENDERERS: Mapping[str, Callable[[Scan], str]] = {
    "table": render_table,
    "json": render_json,
    "csv": render_csv,
    "html": render_html,
}


def render(scan: Scan, fmt: str) -> str:
    return RENDERERS[fmt](scan)
