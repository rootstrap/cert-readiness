from __future__ import annotations

import subprocess
import sys

import pytest

import certready
from certready.cli import main


def test_version() -> None:
    assert certready.__version__ == "0.0.1"


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "certready 0.0.1"


def test_cli_no_args_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: certready" in capsys.readouterr().out


def test_python_dash_m() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "certready", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "certready 0.0.1" in result.stdout


def test_cryptography_available_for_tests() -> None:
    x509 = pytest.importorskip("cryptography.x509")
    assert hasattr(x509, "load_pem_x509_certificate")
