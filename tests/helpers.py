"""Test helpers: generate certificates locally and run loopback TLS (and non-TLS) servers."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import TracebackType
from typing import Union

import pytest

pytest.importorskip("cryptography")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID  # noqa: E402

PrivateKey = Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey]
NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def make_key(kind: str = "ec") -> PrivateKey:
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


@dataclass
class Issued:
    cert: x509.Certificate
    key: PrivateKey

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def make_cert(
    cn: str,
    issuer: Issued | None = None,
    *,
    key: PrivateKey | None = None,
    org: str | None = None,
    ca: bool = False,
    sans: Sequence[str] = (),
    not_before: datetime | None = None,
    days: float = 90,
    serial: int | None = None,
    ocsp: str | None = None,
    ca_issuers: str | None = None,
    crl: str | None = None,
) -> Issued:
    """Issue a certificate (self-signed when ``issuer`` is None) valid for ``days``."""
    key = key or make_key()
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    name = x509.Name(attrs)
    signer = issuer.key if issuer else key
    start = not_before or datetime.now(timezone.utc) - timedelta(days=1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.cert.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days) - timedelta(seconds=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not ca and isinstance(key, rsa.RSAPrivateKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
    if sans:
        names: list[x509.GeneralName] = []
        for san in sans:
            try:
                names.append(x509.IPAddress(ipaddress.ip_address(san)))
            except ValueError:
                names.append(x509.DNSName(san))
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    access = []
    if ocsp:
        access.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp)
            )
        )
    if ca_issuers:
        access.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(ca_issuers),
            )
        )
    if access:
        builder = builder.add_extension(x509.AuthorityInformationAccess(access), False)
    if crl:
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(crl)], None, None, None)
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), False)
    algorithm = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return Issued(builder.sign(signer, algorithm), key)


@dataclass
class PKI:
    root: Issued
    intermediate: Issued
    leaf: Issued
    root_file: Path
    chain_file: Path
    key_file: Path


def make_pki(tmp_path: Path, cn: str = "localhost", org: str = "Test CA") -> PKI:
    root = make_cert(f"{org} Root", org=org, ca=True, days=3650)
    intermediate = make_cert(f"{org} Issuing", root, org=org, ca=True, days=1825)
    leaf = make_cert(cn, intermediate, sans=[cn, "127.0.0.1"])
    tag = cn.replace(".", "_")
    root_file = tmp_path / f"{tag}-root.pem"
    chain_file = tmp_path / f"{tag}-chain.pem"
    key_file = tmp_path / f"{tag}-key.pem"
    root_file.write_bytes(root.pem)
    chain_file.write_bytes(leaf.pem + intermediate.pem)
    key_file.write_bytes(leaf.key_pem)
    return PKI(root, intermediate, leaf, root_file, chain_file, key_file)


def server_context(pki: PKI, max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki.chain_file, pki.key_file)
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


SSH_BANNER = b"SSH-2.0-OpenSSH_9.6\r\n"
#: A TLS record carrying a fatal handshake_failure alert.
FATAL_ALERT = bytes.fromhex("15030300020228")


class Server:
    """A loopback server on 127.0.0.1. Modes:

    ``tls``: complete a TLS handshake with ``context``; ``plain``: send an SSH banner;
    ``alert``: answer the ClientHello with a fatal alert; ``silent``: never accept.
    """

    def __init__(self, mode: str = "tls", context: ssl.SSLContext | None = None) -> None:
        self.mode = mode
        self.context = context
        self.sni_names: list[str | None] = []
        if context is not None:
            context.sni_callback = self._on_sni
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port: int = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _on_sni(self, sslobj: ssl.SSLObject, name: str | None, ctx: ssl.SSLContext) -> int | None:
        self.sni_names.append(name)
        return None

    def __enter__(self) -> Server:
        if self.mode != "silent":
            self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        self.sock.close()
        if self._thread.is_alive():
            self._thread.join(timeout=5)

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _drain(self, conn: socket.socket) -> None:
        try:
            while conn.recv(4096):
                pass
        except OSError:
            pass

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        with conn:
            try:
                if self.mode == "plain":
                    conn.sendall(SSH_BANNER)
                    self._drain(conn)
                elif self.mode == "alert":
                    conn.recv(4096)
                    conn.sendall(FATAL_ALERT)
                    self._drain(conn)
                elif self.context is not None:
                    with self.context.wrap_socket(conn, server_side=True) as tls:
                        self._drain(tls)
            except (OSError, ssl.SSLError):
                pass
