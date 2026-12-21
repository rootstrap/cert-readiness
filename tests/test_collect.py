from __future__ import annotations

import json
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

import pytest

import certready.certinfo
from certready.analyze import GRADES
from certready.cli import main
from certready.collect import collect, inspect
from certready.report import TABLE_COLUMNS
from certready.targets import Target
from helpers import PKI, Server, make_pki, server_context

#: Generous: a refused loopback connect takes about 2s on Windows.
TIMEOUT = 10.0
FULL_CHAIN = sys.version_info >= (3, 10)


@pytest.fixture
def pki(tmp_path: Path) -> PKI:
    return make_pki(tmp_path)


def local(port: int, host: str = "127.0.0.1") -> Target:
    return Target(host, port)


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def test_ok_reads_chain_version_and_trust(pki: PKI) -> None:
    with Server(context=server_context(pki)) as server:
        result = inspect(local(server.port), TIMEOUT, sni="localhost", cafile=str(pki.root_file))
    assert result.status == "ok", result.error
    assert result.error is None
    assert result.tls_version == "TLSv1.3"
    assert result.trusted is True and result.verify_error is None
    assert result.leaf is not None
    assert result.leaf.subject_cn == "localhost"
    assert result.leaf.sans == ["localhost", "127.0.0.1"]
    assert result.leaf.issuer_cn == "Test CA Issuing"
    assert result.chain_complete is FULL_CHAIN
    expected = ["localhost", "Test CA Issuing"] if FULL_CHAIN else ["localhost"]
    assert [c.subject_cn for c in result.chain] == expected
    assert server.sni_names[:2] == ["localhost", "localhost"]


def test_untrusted_by_system_store(pki: PKI) -> None:
    with Server(context=server_context(pki)) as server:
        result = inspect(local(server.port), TIMEOUT)
    assert result.status == "ok"
    assert result.trusted is False
    assert result.verify_error


def test_untrusted_by_other_ca(pki: PKI, tmp_path: Path) -> None:
    other = make_pki(tmp_path, cn="other.test", org="Other CA")
    with Server(context=server_context(pki)) as server:
        result = inspect(local(server.port), TIMEOUT, cafile=str(other.root_file))
    assert (result.status, result.trusted) == ("ok", False)
    assert "issuer" in (result.verify_error or "")


def test_ip_target_sends_no_sni(pki: PKI) -> None:
    with Server(context=server_context(pki)) as server:
        result = inspect(local(server.port), TIMEOUT)
    assert result.sni is None
    assert all(name is None for name in server.sni_names)


def test_hostname_target_sends_sni(pki: PKI, monkeypatch: pytest.MonkeyPatch) -> None:
    real = socket.create_connection

    def loopback(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        assert address[0] == "web.example.test"
        return real(("127.0.0.1", address[1]), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", loopback)
    with Server(context=server_context(pki)) as server:
        result = inspect(Target("web.example.test", server.port), TIMEOUT)
    assert result.status == "ok"
    assert result.sni == "web.example.test"
    assert server.sni_names[0] == "web.example.test"


def test_sni_selects_certificate(pki: PKI, tmp_path: Path) -> None:
    other_ctx = server_context(make_pki(tmp_path, cn="b.test", org="B CA"))
    ctx = server_context(pki)

    def pick(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
        if name == "b.test":
            sslobj.context = other_ctx

    with Server(context=ctx) as server:
        ctx.sni_callback = pick
        a = inspect(local(server.port), TIMEOUT, sni="a.test")
        b = inspect(local(server.port), TIMEOUT, sni="b.test")
    assert a.leaf is not None and a.leaf.subject_cn == "localhost"
    assert b.leaf is not None and b.leaf.subject_cn == "b.test"


def test_tls_version_reported(pki: PKI) -> None:
    with Server(context=server_context(pki, max_version=ssl.TLSVersion.TLSv1_2)) as server:
        result = inspect(local(server.port), TIMEOUT)
    assert (result.status, result.tls_version) == ("ok", "TLSv1.2")


def test_timeout() -> None:
    with Server("silent") as server:
        result = inspect(local(server.port), timeout=0.5)
    assert result.status == "timeout"
    assert result.error and "timed out" in result.error
    assert result.chain == [] and result.trusted is None


def test_refused() -> None:
    result = inspect(local(closed_port()), TIMEOUT)
    assert result.status == "refused"


def test_no_tls() -> None:
    with Server("plain") as server:
        result = inspect(local(server.port), TIMEOUT)
    assert result.status == "no_tls", result.error


def test_handshake_error() -> None:
    with Server("alert") as server:
        result = inspect(local(server.port), TIMEOUT)
    assert result.status == "handshake_error", result.error


def test_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> socket.socket:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "create_connection", fail)
    result = inspect(Target("nowhere.invalid", 443), TIMEOUT)
    assert result.status == "unreachable"
    assert result.error and "nowhere.invalid" in result.error


def test_collect_concurrent_keeps_order(pki: PKI) -> None:
    with Server(context=server_context(pki)) as tls, Server("plain") as plain:
        again = Target("127.0.0.1", tls.port, "again")
        targets = [local(tls.port), local(plain.port), local(closed_port()), again]
        results = collect(targets, workers=4, timeout=TIMEOUT)
    assert [r.target for r in results] == targets
    assert [r.status for r in results] == ["ok", "no_tls", "refused", "ok"]
    assert collect([]) == []
    json.dumps([r.to_dict() for r in results])


# --- CLI -------------------------------------------------------------------


def test_cli_scan(pki: PKI, capsys: pytest.CaptureFixture[str]) -> None:
    with Server(context=server_context(pki)) as server:
        argv = ["scan", f"web=127.0.0.1:{server.port}", "--ca-file", str(pki.root_file)]
        rc = main([*argv, "--sni", "localhost", "-w", "2", "-t", str(TIMEOUT)])
    out = capsys.readouterr().out
    assert rc == 0
    header, row = out.splitlines()[:2]
    assert header.split() == list(TABLE_COLUMNS)
    cells = row.split()
    assert cells[:3] == [f"web=127.0.0.1:{server.port}", "ok", "ATTENTION"]
    assert cells[5:] == ["90d", "EC256", "TLSv1.3", "trusted", "localhost", "Test", "CA", "Issuing"]


def test_cli_scan_json_with_cert_files(
    pki: PKI, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    port = closed_port()
    assert main(["scan", f"127.0.0.1:{port}", "--cert-file", str(pki.chain_file), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["targets"][0]["status"] == "refused"
    assert data["files"][0]["status"] == "ok"
    assert [c["subject_cn"] for c in data["files"][0]["certs"]] == ["localhost", "Test CA Issuing"]


def test_cli_cert_file_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pki = make_pki(tmp_path)
    assert main(["scan", "--cert-file", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    rows = {
        line.split()[0]: line.split()[1:]
        for line in out.splitlines()
        if line.startswith(str(tmp_path))
    }
    # chain + root; the key PEM in the directory is skipped.
    assert set(rows) == {str(pki.chain_file), str(pki.root_file)}
    # The leaf is graded; the root CA file is listed but not graded.
    assert rows[str(pki.chain_file)][0] == "ok"
    assert rows[str(pki.chain_file)][1] in GRADES
    assert rows[str(pki.chain_file)][6:9] == ["-", "-", "localhost"]  # no TLS, no trust
    assert rows[str(pki.root_file)][:2] == ["ok", "-"]
    assert "summary: 1 graded" in out


def test_cli_bad_ca_file(pki: PKI, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with Server(context=server_context(pki)) as server:
        rc = main(["scan", f"127.0.0.1:{server.port}", "--ca-file", str(tmp_path / "nope.pem")])
    assert rc == 2
    assert "cannot load CA file" in capsys.readouterr().err


def test_cli_requires_cryptography(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(certready.certinfo, "have_cryptography", lambda: False)
    assert main(["scan", "--cert-file", "x.pem"]) == 2
    assert 'pip install "certready[crypto]"' in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["-w", "0"], ["-t", "-1"], ["-t", "soon"]])
def test_cli_rejects_bad_numbers(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "127.0.0.1", *argv])
    assert exc.value.code == 2


def test_cli_scan_grades_and_target_lifetime(pki: PKI, capsys: pytest.CaptureFixture[str]) -> None:
    with Server(context=server_context(pki)) as server:
        argv = ["scan", f"127.0.0.1:{server.port}", "--sni", "localhost"]
        argv += ["--ca-file", str(pki.root_file), "-t", str(TIMEOUT)]
        assert main([*argv, "--target-lifetime", "100", "--json"]) == 0
        ready = json.loads(capsys.readouterr().out)["analysis"]
        assert main([*argv, "--target-lifetime", "47"]) == 0
        out = capsys.readouterr().out
    # Grades depend on the date (the cert is generated now); fixed-date grading is covered
    # in test_analyze.py, so only check the wiring here.
    assert ready["target_lifetime"] == 100
    assert ready["hosts"][0]["label"] == f"127.0.0.1:{server.port}"
    assert ready["hosts"][0]["host"] == "localhost"
    lines = out.splitlines()
    assert lines[1].split()[2] == "ATTENTION"
    assert lines[lines.index("findings:") + 1].split() == [f"127.0.0.1:{server.port}", "ATTENTION"]
    assert lines[lines.index("findings:") + 2].startswith(
        "    attention lifetime_too_long: lifetime 90d"
    )
    assert "summary: 1 graded (0 READY, 1 ATTENTION, 0 BLOCKER), 0% ready" in out
    assert "target 47d" in out


def test_cli_as_of(pki: PKI, capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["scan", "--cert-file", str(pki.chain_file), "--as-of", "2099-01-01", "--json"]
    assert main(argv) == 0
    analysis = json.loads(capsys.readouterr().out)["analysis"]
    assert analysis["as_of"] == "2099-01-01T00:00:00+00:00"
    assert analysis["max_validity_now"] == 47 and analysis["next_reduction"] is None
    assert analysis["hosts"][0]["grade"] == "BLOCKER"
    assert analysis["hosts"][0]["findings"][0]["code"] == "expired"


@pytest.mark.parametrize("argv", [["--as-of", "tomorrow"], ["--target-lifetime", "90"]])
def test_cli_rejects_bad_analysis_options(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "127.0.0.1", *argv])
    assert exc.value.code == 2
