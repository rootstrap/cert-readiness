"""Read certificates from PEM/DER files and directories (``scan --cert-file``).

Only ``CERTIFICATE`` PEM blocks are decoded; private keys and other blocks are never
parsed. PKCS#12 (PFX) containers are reported as unsupported rather than opened, since
that would need their password.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from certready.certinfo import CertInfo, CertParseError, parse_der

#: Extensions picked up when walking a directory. Explicitly listed files are always read.
CERT_SUFFIXES = frozenset({".pem", ".crt", ".cer", ".cert", ".der", ".ca-bundle"})
PKCS12_SUFFIXES = frozenset({".pfx", ".p12"})
#: Files larger than this are skipped: certificates and bundles are far smaller.
MAX_FILE_BYTES = 10 * 1024 * 1024

FileStatus = Literal["ok", "unreadable", "not_certificate", "unsupported"]

_NO_CERT_BLOCK = "no CERTIFICATE block found"
_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)


@dataclass
class FileResult:
    """Certificates read from one file, in file order."""

    path: str
    status: FileStatus
    error: str | None = None
    certs: list[CertInfo] = field(default_factory=list)

    @property
    def leaf(self) -> CertInfo | None:
        return self.certs[0] if self.certs else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status,
            "error": self.error,
            "certs": [cert.to_dict() for cert in self.certs],
        }


def _der_blobs(data: bytes) -> list[bytes]:
    """Return the DER certificates in ``data``: PEM blocks if any, else ``data`` itself."""
    if b"-----BEGIN" not in data:
        return [data]
    blobs = []
    for match in _PEM_RE.finditer(data):
        try:
            blobs.append(base64.b64decode(b"".join(match.group(1).split()), validate=True))
        except binascii.Error as exc:
            raise CertParseError(f"bad base64 in PEM block: {exc}") from exc
    return blobs


def read_cert_file(path: str | Path, now: datetime | None = None) -> FileResult:
    """Read every certificate in one PEM or DER file. Never raises for bad files."""
    path = Path(path)
    if path.suffix.lower() in PKCS12_SUFFIXES:
        return FileResult(str(path), "unsupported", "PKCS#12/PFX files are not read")
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return FileResult(str(path), "unsupported", "file too large for a certificate")
        data = path.read_bytes()
    except OSError as exc:
        return FileResult(str(path), "unreadable", exc.strerror or str(exc))
    now = now or datetime.now(timezone.utc)
    try:
        certs = [parse_der(blob, now) for blob in _der_blobs(data)]
    except CertParseError as exc:
        return FileResult(str(path), "not_certificate", str(exc))
    if not certs:
        return FileResult(str(path), "not_certificate", _NO_CERT_BLOCK)
    return FileResult(str(path), "ok", certs=certs)


def _walk(path: Path) -> Iterator[tuple[Path, bool]]:
    """Yield ``(file, explicit)``: ``path`` itself, or the certificate-like files under it."""
    if not path.is_dir():
        yield path, True
        return
    suffixes = CERT_SUFFIXES | PKCS12_SUFFIXES
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for name in sorted(files):
            if Path(name).suffix.lower() in suffixes:
                yield Path(root, name), False


def read_cert_paths(paths: Iterable[str | Path]) -> list[FileResult]:
    """Read files and (recursively) directories, skipping duplicates.

    In directories, PEM files without a certificate (e.g. ``privkey.pem``) are skipped
    silently; explicitly listed files always get a result.
    """
    now = datetime.now(timezone.utc)
    seen: dict[str, FileResult | None] = {}
    for path in paths:
        for file, explicit in _walk(Path(path)):
            key = os.path.normcase(os.path.abspath(file))
            if seen.get(key) is None and (explicit or key not in seen):
                result = read_cert_file(file, now)
                is_key_file = result.status == "not_certificate" and result.error == _NO_CERT_BLOCK
                seen[key] = None if is_key_file and not explicit else result
    return [result for result in seen.values() if result is not None]
