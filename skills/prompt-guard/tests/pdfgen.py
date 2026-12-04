"""Tiny hand-rolled PDF writer used only to build test fixtures.

It writes classic PDF objects by hand so a test can place text, colours, alpha, annotations,
form fields, layers, metadata and attachments exactly where it wants them. This module is a
dev-only helper: it is never imported by the scanner.
"""

from __future__ import annotations

import zlib


def esc(text: str) -> str:
    """Escape a string for a PDF literal string (Latin-1 range only)."""
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def utf16_hex(text: str) -> str:
    """UTF-16BE hex string with BOM, for PDF text strings that carry non-Latin-1 characters."""
    return "<FEFF" + text.encode("utf-16-be").hex().upper() + ">"


class Pdf:
    """Minimal PDF object store with one page. Objects 1 to 4 are catalog, pages, page, base font."""

    def __init__(self) -> None:
        self._objs: dict[int, bytes] = {}
        self._next = 1
        self.catalog = self.reserve()
        self.pages = self.reserve()
        self.page = self.reserve()
        self.font = self.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")

    def reserve(self) -> int:
        num = self._next
        self._next += 1
        return num

    def put(self, num: int, body: str | bytes) -> int:
        self._objs[num] = body.encode("latin-1") if isinstance(body, str) else body
        return num

    def add(self, body: str | bytes) -> int:
        return self.put(self.reserve(), body)

    def add_stream(self, data: bytes, extra: str = "", compress: bool = False) -> int:
        if compress:
            data = zlib.compress(data)
            extra += " /Filter /FlateDecode"
        head = f"<< /Length {len(data)} {extra} >>\nstream\n".encode("latin-1")
        return self.add(head + data + b"\nendstream")

    def tounicode_font(self, mapping: dict[int, str], width: int | None = 500) -> int:
        """Simple font whose character codes map to arbitrary Unicode text through a ToUnicode CMap."""
        lines = ["/CIDInit /ProcSet findresource begin 12 dict begin begincmap", "1 begincodespacerange <00> <FF> endcodespacerange", f"{len(mapping)} beginbfchar"]
        for code, text in mapping.items():
            lines.append(f"<{code:02X}> <{text.encode('utf-16-be').hex().upper()}>")
        lines += ["endbfchar", "endcmap CMapName currentdict /CMap defineresource pop end end"]
        tounicode = self.add_stream("\n".join(lines).encode("latin-1"))
        first, last = min(mapping), max(mapping)
        diffs = " ".join(f"{c} /g{c}" for c in sorted(mapping))
        if width is None:  # a font with no width table at all: its glyphs have zero advance
            return self.add(f"<< /Type /Font /Subtype /Type1 /BaseFont /FixtureNoMetrics /Encoding << /Type /Encoding /Differences [{diffs}] >> /ToUnicode {tounicode} 0 R >>")
        widths = " ".join(str(width) if c in mapping else "0" for c in range(first, last + 1))
        return self.add(
            f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar {first} /LastChar {last} /Widths [{widths}] "
            f"/Encoding << /Type /Encoding /Differences [{diffs}] >> /ToUnicode {tounicode} 0 R >>"
        )

    def build(
        self,
        content: str | bytes,
        *,
        media: tuple[float, float, float, float] = (0, 0, 612, 792),
        crop: tuple[float, float, float, float] | None = None,
        rotate: int = 0,
        fonts: dict[str, int] | None = None,
        extgstate: str = "",
        colorspaces: str = "",
        xobjects: dict[str, int] | None = None,
        properties: dict[str, int] | None = None,
        annots: list[int] | None = None,
        catalog_extra: str = "",
        info: dict[str, str] | None = None,
        encrypt: str = "",
        compress: bool = False,
    ) -> bytes:
        data = content.encode("latin-1") if isinstance(content, str) else content
        contents = self.add_stream(data, compress=compress)
        font_map = {"F1": self.font, **(fonts or {})}
        res = "/Font << " + " ".join(f"/{k} {v} 0 R" for k, v in font_map.items()) + " >>"
        if colorspaces:
            res += f" /ColorSpace << {colorspaces} >>"
        if extgstate:
            res += f" /ExtGState << {extgstate} >>"
        if xobjects:
            res += " /XObject << " + " ".join(f"/{k} {v} 0 R" for k, v in xobjects.items()) + " >>"
        if properties:
            res += " /Properties << " + " ".join(f"/{k} {v} 0 R" for k, v in properties.items()) + " >>"
        page = f"<< /Type /Page /Parent {self.pages} 0 R /MediaBox [{' '.join(map(str, media))}] /Contents {contents} 0 R /Resources << {res} >>"
        if crop:
            page += f" /CropBox [{' '.join(map(str, crop))}]"
        if rotate:
            page += f" /Rotate {rotate}"
        if annots:
            page += " /Annots [" + " ".join(f"{a} 0 R" for a in annots) + "]"
        page += " >>"
        self.put(self.page, page)
        self.put(self.pages, f"<< /Type /Pages /Kids [{self.page} 0 R] /Count 1 >>")
        self.put(self.catalog, f"<< /Type /Catalog /Pages {self.pages} 0 R {catalog_extra} >>")
        info_ref = None
        if info:
            info_ref = self.add("<< " + " ".join(f"/{k} {v}" for k, v in info.items()) + " >>")
        return self._serialise(info_ref)

    def _serialise(self, info_ref: int | None) -> bytes:
        out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
        offsets: dict[int, int] = {}
        for num in sorted(self._objs):
            offsets[num] = len(out)
            out += f"{num} 0 obj\n".encode() + self._objs[num] + b"\nendobj\n"
        size = max(self._objs) + 1
        xref = len(out)
        out += f"xref\n0 {size}\n".encode()
        out += b"0000000000 65535 f \n"
        for num in range(1, size):
            out += (f"{offsets[num]:010d} 00000 n \n" if num in offsets else "0000000000 65535 f \n").encode()
        trailer = f"trailer\n<< /Size {size} /Root {self.catalog} 0 R"
        if info_ref:
            trailer += f" /Info {info_ref} 0 R"
        trailer += f" >>\nstartxref\n{xref}\n%%EOF\n"
        out += trailer.encode()
        return bytes(out)


def text_op(text: str, x: float = 72, y: float = 700, size: float = 12, font: str = "F1") -> str:
    return f"BT /{font} {size} Tf {x} {y} Td ({esc(text)}) Tj ET\n"
