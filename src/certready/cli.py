"""Command-line entry point for ``certready``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence

from certready import __version__
from certready.certinfo import CertInfo, MissingCryptographyError, require_cryptography
from certready.collect import (
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    ContextError,
    TargetResult,
    collect,
)
from certready.files import FileResult, read_cert_paths
from certready.targets import COMMON_PORTS, Target, TargetError, expand_targets, parse_ports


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
    scan.add_argument("--json", action="store_true", help="print raw results as JSON")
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


def _describe(cert: CertInfo | None) -> str:
    if cert is None:
        return ""
    name = cert.subject_cn or (cert.sans[0] if cert.sans else cert.subject)
    acme = f" acme={cert.acme_ca}" + ("?" if cert.acme_hint == "heuristic" else "")
    return (
        f"{name} issuer={cert.issuer_cn or cert.issuer} "
        f"expires={cert.not_after:%Y-%m-%d} ({cert.days_until_expiry}d) "
        f"lifetime={cert.lifetime_days:g}d key={cert.key_type}"
        f"{cert.key_size or ''}{acme if cert.acme_ca else ''}"
    )


def _tls_line(result: TargetResult) -> str:
    if result.status != "ok":
        return f"{result.target}  {result.status}  {result.error}"
    trust = {True: "trusted", False: "untrusted", None: "trust-unknown"}[result.trusted]
    return f"{result.target}  ok  {result.tls_version}  {trust}  {_describe(result.leaf)}"


def _file_line(result: FileResult) -> str:
    if result.status != "ok":
        return f"{result.path}  {result.status}  {result.error}"
    return f"{result.path}  ok  {len(result.certs)} cert(s)  {_describe(result.leaf)}"


def cmd_scan(args: argparse.Namespace) -> int:
    targets = resolve_targets(args)
    if args.list_targets:
        for target in targets:
            print(target)
        return 0
    require_cryptography()
    results = collect(
        targets, workers=args.workers, timeout=args.timeout, sni=args.sni, cafile=args.ca_file
    )
    file_results = read_cert_paths(args.cert_files)
    if args.json:
        data = {
            "targets": [r.to_dict() for r in results],
            "files": [r.to_dict() for r in file_results],
        }
        print(json.dumps(data, indent=2))
    else:
        for result in results:
            print(_tls_line(result))
        for file_result in file_results:
            print(_file_line(file_result))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return cmd_scan(args)
    except (TargetError, MissingCryptographyError, ContextError) as exc:
        print(f"certready: error: {exc}", file=sys.stderr)
        return 2
