"""Shared fixtures. The scanner modules live in ../scripts, the fixture builders next to this file."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for entry in (ROOT / "scripts", ROOT / "tests"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

import other_fixtures  # noqa: E402
import pdf_fixtures  # noqa: E402


@pytest.fixture(scope="session")
def pdf_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("pdfs")
    for name, build in {**pdf_fixtures.CASES, **pdf_fixtures.BROKEN}.items():
        (directory / f"{name}.pdf").write_bytes(build())
    return directory


@pytest.fixture(scope="session")
def other_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("other")
    for key, (name, data) in other_fixtures.CASES.items():
        (directory / f"{key}__{name}").write_bytes(data)
    return directory


def signature(findings) -> frozenset[str]:  # noqa: ANN001
    return frozenset(f"{f.channel}:{f.severity}" for f in findings)
