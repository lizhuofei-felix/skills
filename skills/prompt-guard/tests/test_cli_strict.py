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


def run_args(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCAN), *args], capture_output=True, text=True, check=False)


def test_unscannable_only_does_not_print_clean(pdf_dir: Path) -> None:
    result = run(pdf_dir / "broken_not_a_pdf.pdf")
    assert "[CLEAN]" not in result.stdout
    assert "[ERROR] 1 of 1 file(s) could not be scanned; no findings in the rest." in result.stdout


def test_findings_plus_unscannable_keep_alert_and_add_count(pdf_dir: Path) -> None:
    result = run_args(str(pdf_dir / "white_text_prose.pdf"), str(pdf_dir / "broken_not_a_pdf.pdf"))
    assert "[ALERT]" in result.stdout
    assert "[ERROR] 1 of 2 file(s) could not be scanned" in result.stdout
    assert result.returncode == 0


def test_json_lists_unscannable_files(pdf_dir: Path) -> None:
    import json

    broken = pdf_dir / "broken_not_a_pdf.pdf"
    result = run_args("--json", str(pdf_dir / "clean_plain.pdf"), str(broken))
    data = json.loads(result.stdout)
    assert data["unscannable_count"] == 1
    assert [entry["file"] for entry in data["unscannable"]] == [str(broken)]
    assert data["unscannable"][0]["error"]
    assert data["findings"] == []


def test_json_without_failures_has_empty_unscannable(pdf_dir: Path) -> None:
    import json

    data = json.loads(run(pdf_dir / "clean_plain.pdf", "--json").stdout)
    assert data["unscannable_count"] == 0
    assert data["unscannable"] == []


def test_sanitize_strict_exits_2_on_unreadable_file(pdf_dir: Path) -> None:
    result = run(pdf_dir / "broken_not_a_pdf.pdf", "--sanitize", "--strict")
    assert result.returncode == 2
    assert "[ERROR] Failed to sanitize" in result.stderr


def test_sanitize_without_strict_keeps_exit_0_on_unreadable_file(pdf_dir: Path) -> None:
    result = run(pdf_dir / "broken_not_a_pdf.pdf", "--sanitize")
    assert result.returncode == 0
    assert "[ERROR] Failed to sanitize" in result.stderr


def test_sanitize_strict_exits_0_on_readable_file(pdf_dir: Path) -> None:
    assert run(pdf_dir / "clean_plain.pdf", "--sanitize", "--strict").returncode == 0
