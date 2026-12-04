"""Exit codes of scan.py with and without --strict."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from conftest import ROOT

SCAN = ROOT / "scripts" / "scan.py"


def run(pdf: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCAN), *flags, str(pdf)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_strict_exits_2_on_unscannable_file(pdf_dir: Path) -> None:
    result = run(pdf_dir / "broken_not_a_pdf.pdf", "--strict")
    assert result.returncode == 2
    assert "[ERROR] Failed to scan" in result.stderr


def test_unscannable_file_without_strict_keeps_exit_0(pdf_dir: Path) -> None:
    result = run(pdf_dir / "broken_not_a_pdf.pdf")
    assert result.returncode == 0
    assert "[ERROR] Failed to scan" in result.stderr


def test_strict_exits_0_on_clean_file(pdf_dir: Path) -> None:
    result = run(pdf_dir / "clean_plain.pdf", "--strict")
    assert result.returncode == 0
    assert "[CLEAN]" in result.stdout


def test_strict_exits_2_on_white_text(pdf_dir: Path) -> None:
    result = run(pdf_dir / "white_text_prose.pdf", "--strict")
    assert result.returncode == 2
    assert "[HIGH]" in result.stdout
