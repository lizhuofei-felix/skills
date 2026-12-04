"""Resource limits shared by the scanner. Exceeding a limit raises, so the file is never reported as clean."""

from __future__ import annotations

import zipfile
from pathlib import Path

MAX_FILE_BYTES = 100 * 1024 * 1024  # any file read into memory
MAX_ZIP_MEMBER_BYTES = 50 * 1024 * 1024  # one member of a docx, pptx or xlsx archive
MAX_ZIP_TOTAL_BYTES = 200 * 1024 * 1024  # all members of one archive added up
MAX_ZIP_MEMBERS = 10000
MAX_PNG_TEXT_BYTES = 1024 * 1024  # one decompressed PNG zTXt or iTXt chunk


class ResourceLimitError(Exception):
    """A file is larger or more complex than the scanner is willing to read."""


def _mb(n: int) -> str:
    return f"{n // (1024 * 1024)} MB"


def check_file_size(path: Path) -> None:
    size = Path(path).stat().st_size
    if size > MAX_FILE_BYTES:
        raise ResourceLimitError(f"file is larger than the {_mb(MAX_FILE_BYTES)} limit")


def read_bytes(path: Path) -> bytes:
    check_file_size(path)
    return Path(path).read_bytes()


def read_text(path: Path) -> str:
    check_file_size(path)
    return Path(path).read_text(encoding="utf-8", errors="replace")


def open_zip(path: Path) -> zipfile.ZipFile:
    """Open an OOXML archive after checking the member count and the declared sizes."""
    check_file_size(path)
    zf = zipfile.ZipFile(path)
    try:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise ResourceLimitError(f"archive has more than {MAX_ZIP_MEMBERS} members")
        if sum(i.file_size for i in infos) > MAX_ZIP_TOTAL_BYTES:
            raise ResourceLimitError(f"archive members add up to more than {_mb(MAX_ZIP_TOTAL_BYTES)}")
    except BaseException:
        zf.close()
        raise
    return zf


def zread(zf: zipfile.ZipFile, name: str) -> bytes:
    """`ZipFile.read` that refuses a member whose declared size is over the limit."""
    if zf.getinfo(name).file_size > MAX_ZIP_MEMBER_BYTES:
        raise ResourceLimitError(f"archive member {name} is larger than {_mb(MAX_ZIP_MEMBER_BYTES)}")
    return zf.read(name)
