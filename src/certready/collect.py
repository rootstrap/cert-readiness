"""TLS collector: fetch and parse the certificate chain each target serves.

Each target gets at most two ordinary TLS handshakes:

1. with verification disabled (we audit, not trust) to read the presented chain, the
   negotiated protocol version, and anything else the server offers;
2. with a default, verifying client context to learn whether the chain is trusted by the
   system trust store (or by ``cafile``).

Nothing is sent after the handshakes; connections are closed straight away.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import sys
import warnings
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from certready.certinfo import CertInfo, CertParseError, parse_der
from certready.targets import Target

DEFAULT_TIMEOUT = 5.0
DEFAULT_WORKERS = 16

#: ``unreachable`` covers DNS failures and network errors other than a refused connection.
Status = Literal["ok", "timeout", "refused", "unreachable", "handshake_error", "no_tls"]

#: OpenSSL reasons seen when the peer answers with something that is not TLS at all
#: (an HTTP response, an SSH banner, ...). They vary across OpenSSL versions and builds.
_NOT_TLS_REASONS = frozenset(
    {
        "WRONG_VERSION_NUMBER",
        "UNKNOWN_PROTOCOL",
        "HTTP_REQUEST",
        "HTTPS_PROXY_REQUEST",
        "PACKET_LENGTH_TOO_LONG",
        "RECORD_LAYER_FAILURE",
        "RECORD_LENGTH_MISMATCH",
        "UNEXPECTED_RECORD",
    }
)


@dataclass
class TargetResult:
    """Outcome of inspecting one target. ``chain[0]`` is the leaf when present."""

    target: Target
    status: Status
    error: str | None = None
    sni: str | None = None
    tls_version: str | None = None
    #: Presented certificates in server order.
    chain: list[CertInfo] = field(default_factory=list)
    #: False when only the leaf could be read (Python 3.9 has no chain API).
    chain_complete: bool = False
    #: True/False when the verifying handshake succeeded/failed on certificate checks;
    #: None when it could not be completed for another reason (see ``verify_error``).
    trusted: bool | None = None
    verify_error: str | None = None

    @property
    def leaf(self) -> CertInfo | None:
        return self.chain[0] if self.chain else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": str(self.target),
            "host": self.target.host,
            "port": self.target.port,
            "name": self.target.name,
            "status": self.status,
            "error": self.error,
            "sni": self.sni,
            "tls_version": self.tls_version,
            "trusted": self.trusted,
            "verify_error": self.verify_error,
            "chain_complete": self.chain_complete,
            "chain": [cert.to_dict() for cert in self.chain],
        }


class _Failure(Exception):
    def __init__(self, status: Status, message: str) -> None:
        super().__init__(message)
        self.status: Status = status


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def audit_context() -> ssl.SSLContext:
    """A client context that accepts any certificate and as many old servers as possible."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Old appliances (iLO, IPMI, printers) may still speak only TLS 1.0/1.1; we want to
    # see their certificates and report the version, not refuse them.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):  # restricted OpenSSL builds
            pass
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0)
    return ctx


def verify_context(cafile: str | None = None) -> ssl.SSLContext:
    """A verifying context: the system trust store, or only ``cafile`` when given.

    Only the chain is checked, not the host name (the SANs are reported separately), and
    X.509 strict mode (default since Python 3.13) is relaxed to match what browsers accept.
    """
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = False
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def _presented_chain(sock: ssl.SSLSocket) -> tuple[list[bytes], bool]:
    """Return the DER certificates the peer presented and whether the list is complete."""
    if sys.version_info >= (3, 13):
        return list(sock.get_unverified_chain()), True
    sslobj: Any = getattr(sock, "_sslobj", None)
    private = getattr(sslobj, "get_unverified_chain", None)  # Python 3.10 - 3.12
    if private is not None:
        import _ssl

        encoding: Any = getattr(_ssl, "ENCODING_DER", None)
        if encoding is not None:
            return [cert.public_bytes(encoding) for cert in private() or []], True
    leaf = sock.getpeercert(binary_form=True)
    return ([leaf] if leaf else []), False


def _handshake(
    target: Target, ctx: ssl.SSLContext, sni: str | None, timeout: float
) -> tuple[str | None, list[bytes], bool]:
    """Connect and handshake; return ``(tls_version, chain, chain_complete)``."""
    try:
        raw = socket.create_connection((target.host, target.port), timeout=timeout)
    except (socket.timeout, TimeoutError) as exc:
        raise _Failure("timeout", f"connect timed out after {timeout:g}s") from exc
    except ConnectionRefusedError as exc:
        raise _Failure("refused", "connection refused") from exc
    except socket.gaierror as exc:
        raise _Failure("unreachable", f"cannot resolve {target.host}: {exc.strerror}") from exc
    except OSError as exc:
        raise _Failure("unreachable", f"cannot connect: {exc.strerror or exc}") from exc
    with raw:
        try:
            with ctx.wrap_socket(raw, server_hostname=sni) as sock:
                chain, complete = _presented_chain(sock)
                return sock.version(), chain, complete
        except (socket.timeout, TimeoutError) as exc:
            raise _Failure("timeout", f"TLS handshake timed out after {timeout:g}s") from exc
        except ssl.SSLCertVerificationError:
            raise
        except ssl.SSLError as exc:
            status: Status = "no_tls" if exc.reason in _NOT_TLS_REASONS else "handshake_error"
            raise _Failure(status, f"TLS handshake failed: {exc.reason or exc}") from exc
        except OSError as exc:  # reset or closed by the peer mid-handshake
            raise _Failure("handshake_error", f"TLS handshake failed: {exc}") from exc


class ContextError(ValueError):
    """Raised when the verification trust store (``cafile``) cannot be loaded."""


def _contexts(cafile: str | None) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    try:
        return audit_context(), verify_context(cafile)
    except (OSError, ssl.SSLError) as exc:
        detail = getattr(exc, "strerror", None) or exc
        raise ContextError(f"cannot load CA file {cafile!r}: {detail}") from exc


def inspect(
    target: Target,
    timeout: float = DEFAULT_TIMEOUT,
    sni: str | None = None,
    cafile: str | None = None,
    now: datetime | None = None,
    contexts: tuple[ssl.SSLContext, ssl.SSLContext] | None = None,
) -> TargetResult:
    """Inspect one target. Never raises for network or TLS problems.

    ``sni`` overrides the server name sent; by default host names are sent as SNI and IP
    addresses are not. ``contexts`` (audit, verify) can be shared across calls; otherwise
    they are built here and :class:`ContextError` is raised for an unusable ``cafile``.
    """
    audit_ctx, verify_ctx = contexts or _contexts(cafile)
    if sni is None and not _is_ip(target.host):
        sni = target.host
    result = TargetResult(target, "ok", sni=sni)
    try:
        result.tls_version, ders, result.chain_complete = _handshake(
            target, audit_ctx, sni, timeout
        )
    except _Failure as exc:
        result.status, result.error = exc.status, str(exc)
        return result

    now = now or datetime.now(timezone.utc)
    for index, der in enumerate(ders):
        try:
            result.chain.append(parse_der(der, now))
        except CertParseError as exc:
            result.error = f"certificate {index} could not be parsed: {exc}"
            break

    try:
        _handshake(target, verify_ctx, sni, timeout)
        result.trusted = True
    except ssl.SSLCertVerificationError as exc:
        result.trusted = False
        result.verify_error = exc.verify_message or str(exc)
    except _Failure as exc:
        result.verify_error = str(exc)
    return result


def collect(
    targets: Sequence[Target],
    workers: int = DEFAULT_WORKERS,
    timeout: float = DEFAULT_TIMEOUT,
    sni: str | None = None,
    cafile: str | None = None,
) -> list[TargetResult]:
    """Inspect ``targets`` concurrently; results come back in input order.

    Raises :class:`ContextError` up front if ``cafile`` cannot be loaded.
    """
    if not targets:
        return []
    contexts = _contexts(cafile)  # built once, on this thread, and shared by the workers
    now = datetime.now(timezone.utc)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        return list(
            pool.map(lambda t: inspect(t, timeout, sni, now=now, contexts=contexts), targets)
        )
