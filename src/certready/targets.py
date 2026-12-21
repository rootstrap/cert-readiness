"""Target discovery: turn host, ``host:port``, CIDR and file arguments into endpoints.

Validation is purely syntactic; no DNS lookups or connections happen here.
"""

from __future__ import annotations

import codecs
import ipaddress
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Union

DEFAULT_PORT = 443
#: Ports commonly serving TLS certificates (HTTPS alt, LDAPS, IMAPS, POP3S, SMTPS, RDP).
COMMON_PORTS: tuple[int, ...] = (8443, 636, 993, 995, 465, 3389)
#: Largest network expanded without ``allow_large`` (a /24 for IPv4, a /120 for IPv6).
MAX_CIDR_ADDRESSES = 256
#: Hard ceiling even with ``allow_large`` (a /16 for IPv4) so expansion stays bounded.
MAX_CIDR_ADDRESSES_LARGE = 65536

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class TargetError(ValueError):
    """Raised for a target, port list or targets file that cannot be used."""


@dataclass(frozen=True)
class Target:
    """One TLS endpoint to inspect. ``name`` is an optional user-supplied label."""

    host: str
    port: int
    name: str | None = None

    @property
    def address(self) -> str:
        """``host:port``, with IPv6 literals bracketed."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def __str__(self) -> str:
        return f"{self.name}={self.address}" if self.name else self.address


def parse_port(text: str) -> int:
    """Parse a single TCP port number (1-65535)."""
    text = text.strip()
    # ASCII digits only: str.isdigit() also accepts e.g. "²", which int() rejects.
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise TargetError(f"invalid port {text!r}: expected a number between 1 and 65535")
    return int(text)


def parse_ports(text: str | None) -> tuple[int, ...]:
    """Return the ports tried for targets without an explicit port.

    443 is always included; ``text`` is a comma-separated list of extra ports, where the
    word ``common`` stands for :data:`COMMON_PORTS`.
    """
    ports = [DEFAULT_PORT]
    for item in (text or "").split(","):
        item = item.strip()
        if not item:
            continue
        ports.extend(COMMON_PORTS if item.lower() == "common" else [parse_port(item)])
    return tuple(dict.fromkeys(ports))


def _normalize_host(host: str, spec: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        raise TargetError(f"invalid IP address in target {spec!r}")
    host = host.rstrip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError(f"invalid hostname in target {spec!r}") from exc
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        raise TargetError(f"invalid hostname in target {spec!r}")
    return host


def _split_host_port(spec: str) -> tuple[str, int | None]:
    if spec.startswith("["):
        host, sep, rest = spec[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise TargetError(f"invalid bracketed IPv6 target {spec!r}")
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise TargetError(f"invalid IPv6 address in target {spec!r}") from exc
        return host, parse_port(rest[1:]) if rest else None
    if spec.count(":") == 1:
        host, _, port = spec.partition(":")
        return host, parse_port(port)
    return spec, None


def _cidr_hosts(net: IPNetwork, allow_large: bool) -> Iterator[str]:
    size = net.num_addresses
    if size > MAX_CIDR_ADDRESSES and not allow_large:
        raise TargetError(
            f"network {net} has {size} addresses; refusing ranges larger than a /24 "
            f"({MAX_CIDR_ADDRESSES} addresses) without --allow-large"
        )
    if size > MAX_CIDR_ADDRESSES_LARGE:
        raise TargetError(
            f"network {net} has {size} addresses; the limit is "
            f"{MAX_CIDR_ADDRESSES_LARGE} even with --allow-large"
        )
    # /31, /32, /127, /128: every address is usable (hosts() differs across versions).
    addresses = net if size <= 2 else net.hosts()
    return (str(addr) for addr in addresses)


def parse_target(
    spec: str, ports: Sequence[int] = (DEFAULT_PORT,), allow_large: bool = False
) -> list[Target]:
    """Expand one target spec into endpoints.

    Accepted forms: ``host``, ``host:port``, ``1.2.3.4``, ``2001:db8::1``,
    ``[2001:db8::1]:8443``, ``10.0.0.0/28``, ``2001:db8::/124``, optionally prefixed
    with ``name=`` (not for CIDR). Specs without a port expand over ``ports``.
    """
    spec = spec.strip()
    name: str | None = None
    if "=" in spec:
        name, _, spec = (part.strip() for part in spec.partition("="))
        if not _NAME_RE.match(name):
            raise TargetError(f"invalid name {name!r}: use letters, digits and _ . @ -")
    if not spec:
        raise TargetError("empty target")
    if "://" in spec:
        raise TargetError(f"invalid target {spec!r}: give host or host:port, not a URL")

    if "/" in spec:
        if name:
            raise TargetError(f"a name cannot be given for network target {spec!r}")
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise TargetError(f"invalid network {spec!r}: {exc}") from exc
        return [Target(h, p) for h in _cidr_hosts(net, allow_large) for p in ports]

    try:
        host, port = str(ipaddress.ip_address(spec)), None
    except ValueError:
        raw_host, port = _split_host_port(spec)
        host = _normalize_host(raw_host, spec)
    return [Target(host, p, name) for p in ([port] if port else ports)]


def read_target_file(path: str | Path) -> list[tuple[str, str]]:
    """Read target specs from a file: one per line, ``#`` starts a comment.

    Returns ``(spec, "file:line")`` pairs so errors can point at the offending line.
    """
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise TargetError(f"cannot read targets file {str(path)!r}: {exc.strerror}") from exc
    # Windows PowerShell 5.1 writes UTF-16 (with a BOM) by default for `>` and Out-File.
    is_utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        text = data.decode("utf-16" if is_utf16 else "utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TargetError(
            f"cannot read targets file {str(path)!r}: not valid UTF-8 or UTF-16 text "
            f"(byte offset {exc.start})"
        ) from exc
    specs = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if line:
            specs.append((line, f"{path}:{lineno}"))
    return specs


def expand_targets(
    specs: Iterable[str] = (),
    files: Iterable[str | Path] = (),
    ports: Sequence[int] = (DEFAULT_PORT,),
    allow_large: bool = False,
) -> list[Target]:
    """Expand command-line specs and targets files into a deduplicated endpoint list.

    Order is preserved; the first occurrence of a ``(host, port)`` pair wins.
    """
    sourced = [(spec, "") for spec in specs]
    for path in files:
        sourced.extend(read_target_file(path))
    seen: dict[tuple[str, int], Target] = {}
    for spec, origin in sourced:
        try:
            expanded = parse_target(spec, ports, allow_large)
        except TargetError as exc:
            raise TargetError(f"{origin}: {exc}" if origin else str(exc)) from None
        for target in expanded:
            seen.setdefault((target.host, target.port), target)
    return list(seen.values())
