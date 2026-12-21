from __future__ import annotations

from pathlib import Path

import pytest

from certready.cli import main
from certready.targets import (
    COMMON_PORTS,
    Target,
    TargetError,
    expand_targets,
    parse_ports,
    parse_target,
    read_target_file,
)


def addrs(targets: list[Target]) -> list[str]:
    return [t.address for t in targets]


# --- ports -----------------------------------------------------------------


def test_parse_ports_default_is_443() -> None:
    assert parse_ports(None) == (443,)
    assert parse_ports("") == (443,)


def test_parse_ports_adds_to_443_and_dedupes() -> None:
    assert parse_ports("8443, 636,443,8443") == (443, 8443, 636)


def test_parse_ports_common() -> None:
    assert parse_ports("common") == (443, *COMMON_PORTS)
    assert set(COMMON_PORTS) == {8443, 636, 993, 995, 465, 3389}


@pytest.mark.parametrize("bad", ["0", "65536", "abc", "-1", "443x", "1.5", "²", "١٢٣", "000443"])
def test_parse_ports_rejects_invalid(bad: str) -> None:
    with pytest.raises(TargetError, match="invalid port"):
        parse_ports(bad)


# --- single targets --------------------------------------------------------


def test_host_expands_over_ports() -> None:
    assert addrs(parse_target("Example.COM.", (443, 8443))) == [
        "example.com:443",
        "example.com:8443",
    ]


def test_host_port_uses_only_explicit_port() -> None:
    assert addrs(parse_target("mail.example.com:993", (443, 8443))) == ["mail.example.com:993"]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("192.0.2.10", ["192.0.2.10:443"]),
        ("192.0.2.10:636", ["192.0.2.10:636"]),
        ("2001:DB8::1", ["[2001:db8::1]:443"]),
        ("[2001:db8:0::1]:8443", ["[2001:db8::1]:8443"]),
        ("[::1]", ["[::1]:443"]),
        ("localhost", ["localhost:443"]),
        ("my_host-01.corp.local", ["my_host-01.corp.local:443"]),
    ],
)
def test_accepted_forms(spec: str, expected: list[str]) -> None:
    assert addrs(parse_target(spec)) == expected


def test_named_target() -> None:
    (target,) = parse_target(" web01 = 10.0.0.5:8443 ")
    assert target == Target("10.0.0.5", 8443, "web01")
    assert str(target) == "web01=10.0.0.5:8443"


def test_idn_hostname_is_punycoded() -> None:
    assert parse_target("bücher.example")[0].host == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("", "empty target"),
        ("name=", "empty target"),
        ("https://example.com/", "not a URL"),
        ("10.0.0.300", "invalid IP address"),
        ("1.2.3", "invalid IP address"),
        ("host:0", "invalid port"),
        ("host:", "invalid port"),
        ("host:https", "invalid port"),
        ("bad host", "invalid hostname"),
        ("-bad.example", "invalid hostname"),
        ("a..b", "invalid hostname"),
        ("2001:db8::zz", "invalid IP address"),
        ("[2001:db8::1", "invalid bracketed"),
        ("[2001:db8::1]x", "invalid bracketed"),
        ("[example.com]:443", "invalid IPv6"),
        ("bad name=host", "invalid name"),
        ("10.0.0.0/33", "invalid network"),
        ("example.com/24", "invalid network"),
        ("web=10.0.0.0/30", "name cannot be given"),
    ],
)
def test_invalid_targets(spec: str, message: str) -> None:
    with pytest.raises(TargetError, match=message):
        parse_target(spec)


# --- CIDR ------------------------------------------------------------------


def test_ipv4_cidr_skips_network_and_broadcast() -> None:
    assert addrs(parse_target("192.0.2.0/30")) == ["192.0.2.1:443", "192.0.2.2:443"]


def test_cidr_non_strict_and_ports() -> None:
    targets = parse_target("192.0.2.5/30", (443, 636))
    assert addrs(targets) == [
        "192.0.2.5:443",
        "192.0.2.5:636",
        "192.0.2.6:443",
        "192.0.2.6:636",
    ]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("192.0.2.7/32", ["192.0.2.7:443"]),
        ("192.0.2.6/31", ["192.0.2.6:443", "192.0.2.7:443"]),
        ("2001:db8::5/128", ["[2001:db8::5]:443"]),
        ("2001:db8::4/127", ["[2001:db8::4]:443", "[2001:db8::5]:443"]),
    ],
)
def test_tiny_networks_include_every_address(spec: str, expected: list[str]) -> None:
    assert addrs(parse_target(spec)) == expected


def test_ipv6_cidr() -> None:
    targets = parse_target("2001:db8::/124")
    assert len(targets) >= 14
    assert targets[0].address.startswith("[2001:db8::")


def test_slash_24_allowed_without_flag() -> None:
    assert len(parse_target("10.1.2.0/24")) == 254


@pytest.mark.parametrize("spec", ["10.1.0.0/23", "8.8.0.0/16", "2001:db8::/119", "2001:db8::/64"])
def test_large_networks_refused_without_allow_large(spec: str) -> None:
    with pytest.raises(TargetError, match="--allow-large"):
        parse_target(spec)


def test_allow_large() -> None:
    assert len(parse_target("10.1.0.0/23", allow_large=True)) == 510


@pytest.mark.parametrize("spec", ["10.0.0.0/15", "2001:db8::/64"])
def test_hard_ceiling_even_with_allow_large(spec: str) -> None:
    with pytest.raises(TargetError, match="even with --allow-large"):
        parse_target(spec, allow_large=True)


# --- files and expansion ---------------------------------------------------


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "targets.txt"
    path.write_text(text, encoding="utf-8")
    return path


def test_read_target_file_comments_and_blank_lines(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "# fleet\n\nweb01=web01.corp:8443   # IIS\n  10.0.0.0/30\n\t# indented comment\nldap\n",
    )
    assert read_target_file(path) == [
        ("web01=web01.corp:8443", f"{path}:3"),
        ("10.0.0.0/30", f"{path}:4"),
        ("ldap", f"{path}:6"),
    ]


def test_read_target_file_handles_bom_and_crlf(tmp_path: Path) -> None:
    path = tmp_path / "t.txt"
    path.write_bytes("﻿a.example\r\nb.example\r\n".encode())
    assert [spec for spec, _ in read_target_file(path)] == ["a.example", "b.example"]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be"])
def test_read_target_file_utf16_with_bom(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "t.txt"
    bom = {"utf-16-le": "\ufeff", "utf-16-be": "\ufeff"}.get(encoding, "")
    path.write_bytes((bom + "a.example\r\nweb=b.example:8443\r\n").encode(encoding))
    assert [spec for spec, _ in read_target_file(path)] == ["a.example", "web=b.example:8443"]


def test_read_target_file_rejects_undecodable_bytes(tmp_path: Path) -> None:
    path = tmp_path / "t.txt"
    path.write_bytes(b"a.example\n\xff\xffbad\n")
    with pytest.raises(TargetError, match="not valid UTF-8 or UTF-16"):
        read_target_file(path)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(TargetError, match="cannot read targets file"):
        read_target_file(tmp_path / "nope.txt")


def test_file_error_points_at_line(tmp_path: Path) -> None:
    path = write(tmp_path, "ok.example\n\nbad host\n")
    with pytest.raises(TargetError, match=r"targets\.txt:3: invalid hostname"):
        expand_targets(files=[path])


def test_expand_dedupes_and_keeps_order(tmp_path: Path) -> None:
    path = write(tmp_path, "web=a.example:443\n10.0.0.1\nb.example:8443\n")
    targets = expand_targets(
        ["A.example", "10.0.0.0/30", "b.example"], files=[path], ports=(443, 8443)
    )
    assert [str(t) for t in targets] == [
        "a.example:443",
        "a.example:8443",
        "10.0.0.1:443",
        "10.0.0.1:8443",
        "10.0.0.2:443",
        "10.0.0.2:8443",
        "b.example:443",
        "b.example:8443",
    ]


def test_expand_dedupes_ipv6_spellings() -> None:
    targets = expand_targets(["2001:db8::1", "[2001:DB8:0:0::1]:443", "2001:db8::1/128"])
    assert addrs(targets) == ["[2001:db8::1]:443"]


# --- CLI -------------------------------------------------------------------


def test_cli_scan_lists_targets(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "db=db.corp:636\n")
    rc = main(["scan", "a.example", "[::1]:8443", "-f", str(path), "-p", "993", "--list-targets"])
    out, err = capsys.readouterr()
    assert rc == 0
    assert out.splitlines() == [
        "a.example:443",
        "a.example:993",
        "[::1]:8443",
        "db=db.corp:636",
    ]
    assert err == ""


def test_cli_scan_without_list_flag_reports_pending(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "a.example"]) == 0
    out, err = capsys.readouterr()
    assert out.splitlines() == ["a.example:443"]
    assert "1 target(s) parsed" in err


def test_cli_scan_requires_targets(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan"]) == 2
    assert "no targets given" in capsys.readouterr().err


def test_cli_scan_refuses_large_network(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "8.8.0.0/16", "--list-targets"]) == 2
    assert "--allow-large" in capsys.readouterr().err


def test_cli_scan_allow_large(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "10.0.0.0/23", "--allow-large", "--list-targets"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 510


def test_cli_scan_undecodable_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "t.txt"
    path.write_bytes(b"\x80\x81\n")
    assert main(["scan", "-f", str(path)]) == 2
    assert "certready: error: cannot read targets file" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["a.example", "-p", "²"], ["host:²"]])
def test_cli_scan_non_ascii_port(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", *argv]) == 2
    assert "invalid port" in capsys.readouterr().err


def test_cli_scan_bad_port(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "a.example", "-p", "99999"]) == 2
    assert "invalid port '99999'" in capsys.readouterr().err
