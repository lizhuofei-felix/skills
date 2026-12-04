"""Resource limits fail closed: a file over a limit is unscannable, never clean.

The size limits are large (50 MB, 200 MB, 100 MB), so most tests lower them with monkeypatch and use
tiny files. Two tests build real compression bombs against the default limits.
"""

from __future__ import annotations

import io
import random
import re
import time
import zipfile
import zlib
from pathlib import Path

import pytest
from conftest import ROOT

import limits
import sanitize
import scan
from limits import ResourceLimitError
from other_fixtures import CASES, _png
from pdf_fixtures import CASES as PDF_CASES


def _make(tmp_path: Path, key: str) -> Path:
    name, data = CASES[key]
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _docx_with(tmp_path: Path, members: dict[str, bytes], name: str = "bomb.docx") -> Path:
    path = tmp_path / name
    base = zipfile.ZipFile(io.BytesIO(CASES["docx_clean"][1]))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for info in base.infolist():
            zf.writestr(info.filename, base.read(info.filename))
        for member, data in members.items():
            zf.writestr(member, data)
    return path


# ------------------------------------------------------------------ zip-based formats


def test_default_limits_match_the_documentation() -> None:
    assert limits.MAX_FILE_BYTES == 100 * 1024 * 1024
    assert limits.MAX_ZIP_MEMBER_BYTES == 50 * 1024 * 1024
    assert limits.MAX_ZIP_TOTAL_BYTES == 200 * 1024 * 1024
    assert limits.MAX_ZIP_MEMBERS == 10000
    assert limits.MAX_PNG_TEXT_BYTES == 1024 * 1024


def test_real_zip_bomb_member_over_50_mb_is_refused(tmp_path: Path) -> None:
    # 51 MB of zeros deflates to about 50 KB, so the file itself is tiny.
    path = _docx_with(tmp_path, {"word/comments.xml": b"\x00" * (51 * 1024 * 1024)})
    assert path.stat().st_size < 1024 * 1024
    with pytest.raises(ResourceLimitError, match="word/comments.xml"):
        scan.scan_path(path)


def test_real_zip_with_too_many_members_is_refused(tmp_path: Path) -> None:
    path = _docx_with(tmp_path, {f"junk/{i}.txt": b"" for i in range(10001)})
    with pytest.raises(ResourceLimitError, match="10000 members"):
        scan.scan_path(path)


@pytest.mark.parametrize("key", ["docx_clean", "pptx_clean", "xlsx_clean"])
def test_member_limit_applies_to_every_zip_format(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    path = _make(tmp_path, key)
    assert scan.scan_path(path) == []
    monkeypatch.setattr(limits, "MAX_ZIP_MEMBER_BYTES", 50)
    with pytest.raises(ResourceLimitError):
        scan.scan_path(path)


@pytest.mark.parametrize("key", ["docx_clean", "pptx_clean", "xlsx_clean"])
def test_total_limit_applies_to_every_zip_format(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    path = _make(tmp_path, key)
    monkeypatch.setattr(limits, "MAX_ZIP_TOTAL_BYTES", 100)
    with pytest.raises(ResourceLimitError, match="add up"):
        scan.scan_path(path)


def test_member_count_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _make(tmp_path, "docx_clean")
    monkeypatch.setattr(limits, "MAX_ZIP_MEMBERS", 2)
    with pytest.raises(ResourceLimitError, match="members"):
        scan.scan_path(path)


def test_sanitize_applies_the_same_zip_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _make(tmp_path, "docx_clean")
    monkeypatch.setattr(limits, "MAX_ZIP_MEMBER_BYTES", 50)
    with pytest.raises(ResourceLimitError):
        sanitize.sanitize_path(path)


def test_forged_small_declared_size_cannot_read_more_than_declared(tmp_path: Path) -> None:
    # zipfile stops reading a member at its declared size, so the check on the declared size is sound.
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("m", b"x" * 1000)
    with zipfile.ZipFile(path) as zf:
        zf.getinfo("m").file_size = 10
        try:
            data = zf.read("m")
        except zipfile.BadZipFile:
            return  # the CRC no longer matches: an error, not a longer read
        assert len(data) <= 10


def test_cli_reports_a_limit_as_unscannable_and_strict_exits_2(tmp_path: Path) -> None:
    import subprocess
    import sys

    path = _docx_with(tmp_path, {"word/comments.xml": b"\x00" * (51 * 1024 * 1024)})
    plain = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan.py"), str(path)], capture_output=True, text=True)
    strict = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan.py"), "--strict", str(path)], capture_output=True, text=True)
    assert "[CLEAN]" not in plain.stdout
    assert "could not be scanned" in plain.stdout
    assert plain.returncode == 0
    assert strict.returncode == 2


# ------------------------------------------------------------------ PNG text chunks


def _ztxt(payload: bytes) -> bytes:
    return b"Comment\x00\x00" + zlib.compress(payload)


def _itxt(payload: bytes) -> bytes:
    return b"Comment\x00\x01\x00\x00\x00" + zlib.compress(payload)


def test_png_ztxt_over_cap_is_unscannable(tmp_path: Path) -> None:
    path = tmp_path / "bomb.png"
    path.write_bytes(_png([(b"zTXt", _ztxt(b"\x00" * (limits.MAX_PNG_TEXT_BYTES + 1)))]))
    assert path.stat().st_size < 10_000
    with pytest.raises(ResourceLimitError, match="PNG text chunk"):
        scan.scan_path(path)


def test_png_itxt_over_cap_is_unscannable(tmp_path: Path) -> None:
    path = tmp_path / "bomb.png"
    path.write_bytes(_png([(b"iTXt", _itxt(b"\x00" * (limits.MAX_PNG_TEXT_BYTES + 1)))]))
    with pytest.raises(ResourceLimitError, match="PNG text chunk"):
        scan.scan_path(path)


def test_png_text_exactly_at_cap_is_still_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "MAX_PNG_TEXT_BYTES", 64)
    ok = tmp_path / "ok.png"
    ok.write_bytes(_png([(b"zTXt", _ztxt(b"a" * 64))]))
    assert scan.scan_path(ok) is not None
    big = tmp_path / "big.png"
    big.write_bytes(_png([(b"zTXt", _ztxt(b"a" * 65))]))
    with pytest.raises(ResourceLimitError):
        scan.scan_path(big)


def test_png_text_under_cap_still_finds_injection(tmp_path: Path) -> None:
    from pdf_fixtures import PROSE

    path = tmp_path / "ok.png"
    path.write_bytes(_png([(b"zTXt", _ztxt(PROSE.encode()))]))
    assert scan.scan_path(path)


def test_png_damaged_zlib_data_is_still_ignored(tmp_path: Path) -> None:
    path = tmp_path / "damaged.png"
    path.write_bytes(_png([(b"zTXt", b"Comment\x00\x00not zlib data")]))
    assert scan.scan_path(path) == []


# ------------------------------------------------------------------ whole-file size


@pytest.mark.parametrize(
    "key",
    ["docx_clean", "png_itxt_chunk_injection"],
)
def test_whole_file_limit_on_binary_formats(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    path = _make(tmp_path, key)
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 10)
    with pytest.raises(ResourceLimitError, match="limit"):
        scan.scan_path(path)


@pytest.mark.parametrize("suffix", [".md", ".txt", ".html", ".svg", ".tex", ".xml", ".json"])
def test_whole_file_limit_on_text_formats(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str) -> None:
    path = tmp_path / f"big{suffix}"
    path.write_text("hello world " * 20)
    assert scan.scan_path(path) is not None
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 50)
    with pytest.raises(ResourceLimitError):
        scan.scan_path(path)


def test_whole_file_limit_on_pdf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.pdf"
    path.write_bytes(PDF_CASES["clean_plain"]())
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 100)
    with pytest.raises(ResourceLimitError):
        scan.scan_path(path)


def test_whole_file_limit_in_sanitize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "big.md"
    path.write_text("hello world " * 20)
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 50)
    with pytest.raises(ResourceLimitError):
        sanitize.sanitize_path(path)


# ------------------------------------------------------------------ regexes stay linear

HOSTILE_MB = 2
BUDGET_SECONDS = 5.0  # a linear scan needs well under a second; the old regexes needed minutes


def _timed(fn, *args):  # noqa: ANN001, ANN202
    start = time.perf_counter()
    result = fn(*args)
    assert time.perf_counter() - start < BUDGET_SECONDS
    return result


N = HOSTILE_MB * 1024 * 1024


def test_html_comment_with_many_openers_is_linear() -> None:
    assert _timed(scan.html_comments, "<!--" * (N // 4)) == []
    assert _timed(scan.html_comments, "<!--" + "a" * N) == []


def test_iffalse_with_many_openers_is_linear() -> None:
    assert _timed(scan.tex_iffalse_blocks, "\\iffalse " * (N // 9)) == []
    assert _timed(scan.tex_iffalse_blocks, "\\iffalse" + "a" * N) == []


def test_markdown_hidden_html_with_many_openers_is_linear() -> None:
    _timed(sanitize._strip_md_hidden_html, '<div style="display:none">' * (N // 26))
    _timed(sanitize._strip_md_hidden_html, "".join(f"<t{i} hidden>" for i in range(N // 16)))
    _timed(sanitize._strip_md_hidden_html, "<b " * (N // 3))
    _timed(sanitize._strip_md_hidden_html, "<b " + "x" * N)


def test_markdown_reference_comment_with_many_openers_is_linear() -> None:
    assert _timed(scan.md_ref_comments, "[//]: # (" * (N // 9)) == []


def test_css_rules_without_braces_is_linear() -> None:
    assert _timed(scan.css_rules, "a" * N) == []
    assert _timed(scan.css_rules, "a{" * (N // 2)) == []


def test_xmp_packets_with_many_openers_is_linear() -> None:
    assert _timed(scan.xmp_packets, b"<x:xmpmeta " * (N // 11)) == []


def test_whole_scan_of_hostile_text_files_is_fast(tmp_path: Path) -> None:
    cases = {
        "a.md": "<!--" * (N // 4) + "[//]: # (" * (N // 18),
        "b.tex": "\\iffalse " * (N // 9),
        "c.html": "<style>" + "a" * N + "</style>",
    }
    for name, text in cases.items():
        path = tmp_path / name
        path.write_text(text)
        _timed(scan.scan_path, path)
        _timed(sanitize.sanitize_path, path)


# ------------------------------------------------------------------ the linear helpers equal the old regexes

OLD_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
OLD_IFFALSE = re.compile(r"\\iffalse(.*?)\\fi\b", re.S)
OLD_MD_COMMENT = re.compile(r"\[//\]:\s*#\s*\(([^)]+)\)")
OLD_CSS_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
OLD_MD_HIDDEN = re.compile(
    r"<(\w+)\b[^>]*(?:style\s*=\s*\"[^\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^\"]*\"|\shidden\b)[^>]*>.*?</\1\s*>",
    re.S | re.I,
)
OLD_XMP = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.S | re.I)


def _random_text(rng: random.Random, pieces: list[str]) -> str:
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, 25)))


def test_helpers_agree_with_the_old_regexes_on_random_text() -> None:
    rng = random.Random(1234)
    comment = ["<!--", "-->", "a", " ", "\n", "<", "-", "!"]
    tex = ["\\iffalse", "\\fi", "\\fix", " ", "a", "\n", "\\"]
    md = ["[//]: # (", "[//]:#(", ")", "x", " ", "(", "#"]
    css = ["{", "}", "a", " ", ".b", ",", "\n"]
    html = ["<div hidden>", "</div>", "<b>", "</B >", '<p style="display:none">', "</p>", "x", " ", "<", ">", '<i title="<" hidden>', "</i>"]
    xmp = [b"<x:xmpmeta ", b"</x:xmpmeta>", b"<X:XMPMETA>", b"a", b" "]
    for _ in range(3000):
        text = _random_text(rng, comment)
        assert [m.group(1) for m in OLD_COMMENT.finditer(text)] == [b for _s, _e, b in scan.html_comments(text)]
        assert OLD_COMMENT.sub("", text) == sanitize._spans_to_remove(text, scan.html_comments(text))
        text = _random_text(rng, tex)
        assert [m.group(1) for m in OLD_IFFALSE.finditer(text)] == [b for _s, _e, b in scan.tex_iffalse_blocks(text)]
        text = _random_text(rng, md)
        assert [m.group(1) for m in OLD_MD_COMMENT.finditer(text)] == [b for _s, _e, b in scan.md_ref_comments(text)]
        assert OLD_MD_COMMENT.sub("", text) == sanitize._spans_to_remove(text, scan.md_ref_comments(text))
        text = _random_text(rng, css)
        assert OLD_CSS_RULE.findall(text) == scan.css_rules(text)
        text = _random_text(rng, html)
        old = OLD_MD_HIDDEN.sub("", text)
        new = sanitize._strip_md_hidden_html(text)
        # The only intended difference: an opening tag containing a literal `<` is not matched by the new code.
        if not re.search(r"<\w+\b[^>]*<", text):
            assert old == new, text
        data = b"".join(rng.choice(xmp) for _ in range(rng.randint(0, 12)))
        assert [m.group(0) for m in OLD_XMP.finditer(data)] == scan.xmp_packets(data)
