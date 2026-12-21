"""The README, examples and committed sample reports stay in sync with the code."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

import certready
from certready.cli import build_parser
from certready.targets import expand_targets
from sample_fleet import DOCS, render_samples

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
ATTRIBUTION = (
    "Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com)."
)


def test_readme_keeps_title_and_attribution() -> None:
    lines = README.splitlines()
    assert lines[0] == "# cert-readiness"
    assert lines[1:3] == ["", ATTRIBUTION]


@pytest.mark.parametrize("name", sorted(render_samples()))
def test_sample_reports_are_up_to_date(name: str) -> None:
    # read_text uses universal newlines, so a CRLF checkout on Windows still matches.
    committed = (DOCS / name).read_text(encoding="utf-8")
    assert committed == render_samples()[name], "run: python tests/sample_fleet.py"


def readme_commands() -> list[list[str]]:
    """Every ``certready ...`` command line in the README's sh code blocks."""
    commands = []
    for block in re.findall(r"```sh\n(.*?)```", README, re.DOTALL):
        for line in block.splitlines():
            line = line.split(" #", 1)[0].strip()
            if line.startswith("certready "):
                commands.append(shlex.split(line)[1:])
    return commands


def test_readme_has_examples() -> None:
    assert len(readme_commands()) >= 10


@pytest.mark.parametrize("argv", readme_commands(), ids=" ".join)
def test_readme_commands_parse(argv: list[str]) -> None:
    build_parser().parse_args(argv)


def test_example_targets_file_expands() -> None:
    targets = expand_targets(files=[ROOT / "examples" / "targets.txt"])
    labels = {str(t) for t in targets}
    assert "intranet=intranet.corp.example:443" in labels
    assert "ldap.corp.example:636" in labels
    assert len(targets) > 10


def test_versions_agree() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
    assert match and match.group(1) == certready.__version__
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{certready.__version__}]" in changelog
