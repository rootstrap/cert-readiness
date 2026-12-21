"""Command-line entry point for ``certready``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from certready import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certready",
        description=(
            "Read-only audit of TLS endpoints and certificate files for long-lived or "
            "manually issued certificates."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
