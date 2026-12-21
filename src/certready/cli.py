"""Command-line entry point for ``certready``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from certready import __version__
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
    return parser


def resolve_targets(args: argparse.Namespace) -> list[Target]:
    """Expand the ``scan`` arguments into endpoints; raises :class:`TargetError`."""
    if not args.targets and not args.files:
        raise TargetError("no targets given: pass TARGET arguments or -f FILE")
    return expand_targets(
        args.targets,
        files=args.files,
        ports=parse_ports(args.ports),
        allow_large=args.allow_large,
    )


def cmd_scan(args: argparse.Namespace) -> int:
    targets = resolve_targets(args)
    for target in targets:
        print(target)
    if not args.list_targets:
        # The TLS collector (next milestone) plugs in here and consumes ``targets``.
        print(
            f"certready: {len(targets)} target(s) parsed; TLS scanning is not implemented yet",
            file=sys.stderr,
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return cmd_scan(args)
    except TargetError as exc:
        print(f"certready: error: {exc}", file=sys.stderr)
        return 2
