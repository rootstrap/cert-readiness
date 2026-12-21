"""Command-line entry point for ``certready``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import date, datetime, timezone

from certready import __version__
from certready.analyze import (
    DEFAULT_TARGET_LIFETIME,
    TARGET_LIFETIMES,
    analyze,
    subjects_from,
)
from certready.certinfo import MissingCryptographyError, require_cryptography
from certready.collect import DEFAULT_TIMEOUT, DEFAULT_WORKERS, ContextError, collect
from certready.explain import GUIDANCE, UnknownTopicError, explain
from certready.files import read_cert_paths
from certready.report import (
    FAIL_ON,
    FORMATS,
    BaselineError,
    Scan,
    diff,
    load_baseline,
    render,
    render_json,
    should_fail,
)
from certready.targets import COMMON_PORTS, Target, TargetError, expand_targets, parse_ports

#: Exit codes: 0 success, 1 ``--fail-on`` threshold reached, 2 usage or input error.
EXIT_FAIL_ON = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certready",
        description=(
            "Read-only audit of TLS endpoints and certificate files for long-lived or "
            "manually issued certificates."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser(
        "scan",
        help="inspect certificates served by TLS endpoints",
        description=(
            "Inspect the certificates served by the listed TLS endpoints. Only ordinary "
            "TLS handshakes are made, and only against the targets you list."
        ),
    )
    scan.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="host, host:port, [IPv6]:port, IP, or CIDR network (e.g. 10.0.0.0/28)",
    )
    scan.add_argument(
        "-f",
        "--file",
        dest="files",
        action="append",
        default=[],
        metavar="FILE",
        help="read targets from FILE: one per line, '#' comments, optional name=host:port "
        "(repeatable)",
    )
    scan.add_argument(
        "-p",
        "--ports",
        metavar="PORTS",
        help="extra comma-separated ports to try, in addition to 443, for targets without "
        f"an explicit port; 'common' means {','.join(map(str, COMMON_PORTS))}",
    )
    scan.add_argument(
        "--allow-large",
        action="store_true",
        help="allow CIDR networks larger than a /24 (256 addresses)",
    )
    scan.add_argument(
        "--list-targets",
        action="store_true",
        help="print the expanded target list and exit without connecting",
    )
    scan.add_argument(
        "--cert-file",
        dest="cert_files",
        action="append",
        default=[],
        metavar="PATH",
        help="also read PEM/DER certificate files, or directories of them (repeatable)",
    )
    scan.add_argument(
        "-w",
        "--workers",
        type=_positive(int),
        default=DEFAULT_WORKERS,
        metavar="N",
        help=f"concurrent connections (default {DEFAULT_WORKERS})",
    )
    scan.add_argument(
        "-t",
        "--timeout",
        type=_positive(float),
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"connect and handshake timeout per connection (default {DEFAULT_TIMEOUT:g})",
    )
    scan.add_argument(
        "--sni",
        metavar="NAME",
        help="server name to send to every target (default: the host name; none for IPs)",
    )
    scan.add_argument(
        "--ca-file",
        metavar="FILE",
        help="check trust against this PEM CA bundle instead of the system trust store",
    )
    scan.add_argument(
        "--as-of",
        type=_as_of,
        metavar="YYYY-MM-DD",
        help="grade as if today were this date, 00:00 UTC (default: now)",
    )
    scan.add_argument(
        "--target-lifetime",
        type=int,
        choices=TARGET_LIFETIMES,
        default=DEFAULT_TARGET_LIFETIME,
        metavar="DAYS",
        help="certificate lifetime to be ready for: "
        f"{'/'.join(map(str, TARGET_LIFETIMES))} (default {DEFAULT_TARGET_LIFETIME})",
    )
    scan.add_argument(
        "--format",
        choices=FORMATS,
        help="report format (default table); html is one self-contained page",
    )
    scan.add_argument(
        "--json", action="store_true", help="same as --format json (not with another --format)"
    )
    scan.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    scan.add_argument(
        "--baseline",
        metavar="FILE",
        help="compare with an earlier JSON report or saved baseline: new, changed, fixed",
    )
    scan.add_argument(
        "--save-baseline",
        metavar="FILE",
        help="save this scan as a JSON baseline for a later --baseline",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        help=f"exit {EXIT_FAIL_ON} if any finding is at least this severe (with --baseline: "
        "only new or worsened findings); unreachable targets have no findings and never "
        "trigger it",
    )

    explain_parser = sub.add_parser(
        "explain",
        help="print remediation guidance for finding codes",
        description="Print practical remediation guidance. Text only: nothing is changed.",
    )
    explain_parser.add_argument(
        "topics",
        nargs="*",
        metavar="CODE",
        help=f"finding code or topic (default: all): {', '.join(GUIDANCE)}",
    )
    return parser


def _positive(kind: type[int] | type[float]) -> Callable[[str], float]:
    def parse(text: str) -> float:
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid number {text!r}") from None
        if value <= 0:
            raise argparse.ArgumentTypeError(f"must be greater than 0, got {text!r}")
        return value

    return parse


def _as_of(text: str) -> datetime:
    try:
        day = date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid date {text!r}, expected YYYY-MM-DD") from None
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def resolve_targets(args: argparse.Namespace) -> list[Target]:
    """Expand the ``scan`` arguments into endpoints; raises :class:`TargetError`."""
    if not args.targets and not args.files:
        if args.cert_files:
            return []
        raise TargetError("no targets given: pass TARGET arguments, -f FILE or --cert-file")
    return expand_targets(
        args.targets,
        files=args.files,
        ports=parse_ports(args.ports),
        allow_large=args.allow_large,
    )


class OutputError(OSError):
    """Raised when a report or baseline file cannot be written."""


def _write(path: str, text: str) -> None:
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    except OSError as exc:
        raise OutputError(f"cannot write {path}: {exc.strerror or exc}") from exc


def cmd_scan(args: argparse.Namespace) -> int:
    targets = resolve_targets(args)
    if args.list_targets:
        for target in targets:
            print(target)
        return 0
    require_cryptography()
    # Read the baseline first: it may be the same file --save-baseline overwrites.
    baseline = load_baseline(args.baseline) if args.baseline else None
    results = collect(
        targets, workers=args.workers, timeout=args.timeout, sni=args.sni, cafile=args.ca_file
    )
    file_results = read_cert_paths(args.cert_files)
    subjects, unscanned = subjects_from(results, file_results, custom_ca=bool(args.ca_file))
    as_of = args.as_of or datetime.now(timezone.utc)
    analysis = analyze(subjects, as_of, args.target_lifetime, unscanned)
    changes = diff(baseline, analysis) if baseline is not None else None
    scan = Scan(results, file_results, analysis, changes)
    fmt = "json" if args.json else args.format or "table"
    text = render(scan, fmt)
    if args.output:
        _write(args.output, text)
        print(f"certready: wrote {fmt} report to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.save_baseline:
        _write(args.save_baseline, render_json(scan))
    if args.fail_on and should_fail(analysis, args.fail_on, changes):
        return EXIT_FAIL_ON
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    print(explain(args.topics), end="")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan" and args.json and args.format not in (None, "json"):
        parser.error(f"--json conflicts with --format {args.format}")
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command == "explain":
            return cmd_explain(args)
        return cmd_scan(args)
    except (
        TargetError,
        MissingCryptographyError,
        ContextError,
        BaselineError,
        OutputError,
        UnknownTopicError,
    ) as exc:
        print(f"certready: error: {exc}", file=sys.stderr)
        return 2
