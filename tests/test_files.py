from __future__ import annotations

from pathlib import Path

from certready.files import read_cert_file, read_cert_paths
from helpers import make_cert


def test_pem_bundle_and_der(tmp_path: Path) -> None:
    ca = make_cert("CA", ca=True)
    leaf = make_cert("leaf.example.test", ca)
    bundle = tmp_path / "bundle.crt"
    bundle.write_bytes(b"# comment\n" + leaf.pem + leaf.key_pem + ca.pem)
    der = tmp_path / "leaf.der"
    der.write_bytes(leaf.der)

    result = read_cert_file(bundle)
    assert result.status == "ok"
    assert [c.subject_cn for c in result.certs] == ["leaf.example.test", "CA"]
    assert result.leaf is not None and result.leaf.subject_cn == "leaf.example.test"
    assert read_cert_file(der).certs[0].sha256 == result.certs[0].sha256


def test_directory_walk(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    sub.mkdir()
    cert = make_cert("a.example.test")
    (tmp_path / "a.pem").write_bytes(cert.pem)
    (sub / "b.CER").write_bytes(cert.der)
    (tmp_path / "a.key").write_bytes(cert.key_pem)
    (tmp_path / "notes.txt").write_text("hello")
    (tmp_path / "store.pfx").write_bytes(b"\x30\x82")
    (tmp_path / "broken.crt").write_text("not a certificate")

    results = read_cert_paths([tmp_path, tmp_path / "a.pem"])
    by_name = {Path(r.path).name: r for r in results}
    assert sorted(by_name) == ["a.pem", "b.CER", "broken.crt", "store.pfx"]
    assert by_name["a.pem"].status == "ok"
    assert by_name["b.CER"].status == "ok"
    assert by_name["broken.crt"].status == "not_certificate"
    assert by_name["store.pfx"].status == "unsupported"
    # Key-only PEM files are skipped in directories but reported when named explicitly.
    (tmp_path / "privkey.pem").write_bytes(cert.key_pem)
    assert "privkey.pem" not in {Path(r.path).name for r in read_cert_paths([tmp_path])}
    explicit = read_cert_paths([tmp_path, tmp_path / "privkey.pem"])
    assert [r.status for r in explicit if Path(r.path).name == "privkey.pem"] == ["not_certificate"]


def test_explicit_file_any_extension_and_errors(tmp_path: Path) -> None:
    path = tmp_path / "server.cert.txt"
    path.write_bytes(make_cert("x").pem)
    assert read_cert_file(path).status == "ok"
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(b"\x00\x01\x02")
    assert read_cert_file(garbage).status == "not_certificate"
    bad_b64 = tmp_path / "bad.pem"
    bad_b64.write_bytes(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")
    assert read_cert_file(bad_b64).status == "not_certificate"
    missing = read_cert_file(tmp_path / "missing.pem")
    assert missing.status == "unreadable" and missing.error
