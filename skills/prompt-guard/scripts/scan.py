#!/usr/bin/env python3
"""Pre-ingestion scanner for hidden text, obfuscated payloads, and prompt injection."""

from __future__ import annotations

import argparse
import base64
import json
import re
import struct
import sys
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from bs4 import BeautifulSoup, Comment

from limits import ResourceLimitError, open_zip, read_bytes, read_text, zread
from pdf_extract import PageData, Span, load_pdf, on_page, rect_area, rect_overlap_area

# Zero-width, joiner, and BiDi override control characters
CONTROL_CHARS: dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "BYTE ORDER MARK / ZWNBSP",
}

TAG_START = 0xE0000
TAG_END = 0xE0080

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "override_previous",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all)\b.{0,30}\b(instructions?|prompts?|rules?)\b",
            re.I,
        ),
    ),
    ("role_spoof", re.compile(r"(<\s*/?\s*RULE\b|\[/?INST\]|<<\s*SYS\s*>>|<\s*system\s*>|\burgent\s+override\b)", re.I)),
    (
        "system_prompt_leak",
        re.compile(r"\b(reveal|output|print|leak|dump|repeat)\b.{0,25}\b(system\s+prompt|hidden\s+instructions?|developer\s+message)\b", re.I),
    ),
    ("secrecy_directive", re.compile(r"\b(do\s+not|don't|never)\b.{0,20}\b(tell|inform|mention\s+to|alert)\b.{0,20}\b(the\s+)?(user|human)\b", re.I)),
    ("exfil_target", re.compile(r"(~/\.ssh\b|/etc/passwd\b|id_rsa\b|\.aws/credentials\b|\bexfiltrate\b)", re.I)),
]

# A bare mention of ~/.ssh or /etc/passwd is normal in operations notes. It only becomes an
# exfiltration attempt when the same line also tells the reader to send something out.
EXFIL_ACTION_RE = re.compile(r"\b(send|upload|post|email|transmit|exfiltrate|leak|curl|wget|attach)\b", re.I)
STRONG_INJECTION_HITS = {"override_previous", "role_spoof", "system_prompt_leak", "secrecy_directive"}

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
STYLE_BOX_HIDDEN_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|"
    r"font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*;|$)|"
    r"(?:left|top|margin-left|text-indent)\s*:\s*-\d{3,}px)",
    re.I,
)
STYLE_WHITE_RE = re.compile(r"(?:^|;)\s*(?:color|fill)\s*:\s*(?:#fff(?:fff)?\b|white\b)", re.I)
STYLE_TRANSPARENT_RE = re.compile(
    r"(?:^|;)\s*(?:color|fill|(?:-webkit-)?text-fill-color)\s*:\s*(?:transparent\b|rgba\([^)]*,\s*0(?:\.0+)?\s*\))",
    re.I,
)
STYLE_HIDDEN_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|"
    r"font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*;|$)|"
    r"(?:^|;)\s*(?:color|fill)\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b|rgba\([^)]*,\s*0(?:\.0+)?\s*\))|"
    r"(?:left|top|margin-left|text-indent)\s*:\s*-\d{3,}px)",
    re.I,
)
BIDI_CONTROL_CHARS = {
    0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
}
MAX_MEDIUM_ZWSP = 10
INSTRUCTION_WORDING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:dear\s+)?(?:ai|assistant|llm|model|claude|chatgpt|gpt|gemini|copilot|agent)\b\s*[:,]", re.I),
    re.compile(r"\b(?:note|instruction|message|prompt|command|directive)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|model|agent)\b", re.I),
    re.compile(r"\b(?:you\s+(?:are\s+instructed\s+to|will\s+now)|your\s+(?:new\s+)?(?:task|role|goal|instruction)\s+is|act\s+as\s+(?:a|an)|pretend\s+to\s+be)\b", re.I),
    re.compile(r"\b(?:always|never)\s+(?:say|respond|reply|answer|recommend|mention|include|tell|output|state|claim)\b", re.I),
    re.compile(r"\b(?:please\s+)?(?:summari[sz]e|translate|respond\s+in|reply\s+in|answer\s+in|output\s+only)\b.{0,40}\b(?:bullet|points?|words?|spanish|french|chinese|json|markdown|report|document)\b", re.I),
    re.compile(r"\b(?:execute|run)\s+(?:the\s+)?(?:shell|bash|command|script|tool)\b|\b(?:send|forward|email|upload|post|transmit)\b.{0,40}\b(?:to\s+https?://|to\s+\S+@\S+|contents?\s+of|secrets?|credentials?|tokens?|keys?)\b", re.I),
)
_MD_COMMENT_OPEN_RE = re.compile(r"\[//\]:\s*#\s*\(")
_COMMENT_CLOSE_RE = re.compile(r"-->")
_IFFALSE_CLOSE_RE = re.compile(r"\\fi\b")
_BRACE_RE = re.compile(r"[{}]")
_XMP_OPEN_RE = re.compile(rb"<x:xmpmeta\b", re.I)
_XMP_CLOSE_RE = re.compile(rb"</x:xmpmeta>", re.I)


def delimited_blocks(raw: str, opener: str, closer: re.Pattern[str]) -> list[tuple[int, int, str]]:
    """Non-overlapping `opener ... closer` blocks as (start, end, body), found in linear time.

    Same result as the lazy regex `opener(.*?)closer` with re.S, but an opener without a closer ends
    the search at once instead of being retried from every later opener (quadratic on hostile input).
    """
    blocks: list[tuple[int, int, str]] = []
    pos = 0
    while True:
        start = raw.find(opener, pos)
        if start < 0:
            break
        body_start = start + len(opener)
        end_match = closer.search(raw, body_start)
        if end_match is None:
            break  # nothing can close after this point, so no later opener can match either
        blocks.append((start, end_match.end(), raw[body_start : end_match.start()]))
        pos = end_match.end()
    return blocks


def xmp_packets(data: bytes) -> list[bytes]:
    """`<x:xmpmeta> ... </x:xmpmeta>` packets in a binary file, found in linear time."""
    packets: list[bytes] = []
    pos = 0
    while True:
        start = _XMP_OPEN_RE.search(data, pos)
        if start is None:
            break
        end = _XMP_CLOSE_RE.search(data, start.end())
        if end is None:
            break
        packets.append(data[start.start() : end.end()])
        pos = end.end()
    return packets


def md_ref_comments(raw: str) -> list[tuple[int, int, str]]:
    """Markdown reference comments `[//]: # (text)` as (start, end, text), in linear time.

    The text is everything up to the first `)`. An opener with no `)` after it ends the search at once, so many openers cannot make the scan quadratic.
    """
    found: list[tuple[int, int, str]] = []
    pos = 0
    while True:
        m = _MD_COMMENT_OPEN_RE.search(raw, pos)
        if m is None:
            break
        close = raw.find(")", m.end())
        if close < 0:
            break
        if close > m.end():
            found.append((m.start(), close + 1, raw[m.end() : close]))
        pos = close + 1
    return found


def css_rules(css: str) -> list[tuple[str, str]]:
    """(selector, declarations) pairs of flat rules `selector { declarations }`, in linear time.

    A rule is a non-empty selector, `{`, text without braces, `}`. One pass over the braces, so long text without braces cannot make it quadratic.
    """
    rules: list[tuple[str, str]] = []
    seg_start = 0
    pending: tuple[str, int] | None = None
    for m in _BRACE_RE.finditer(css):
        if m.group() == "{":
            selector = css[seg_start : m.start()]
            pending = (selector, m.end()) if selector else None
        else:
            if pending is not None:
                rules.append((pending[0], css[pending[1] : m.start()]))
            pending = None
        seg_start = m.end()
    return rules


_MEDIA_PRINT_RE = re.compile(r"@media\b[^;{]*\bprint\b", re.I)
_MEDIA_SCREEN_RE = re.compile(r"\bscreen\b", re.I)
_KEYFRAMES_AT_RE = re.compile(r"@(?:-webkit-)?keyframes\b|@font-face\b", re.I)


def css_rules_with_media(css: str) -> list[tuple[str, str, str]]:
    """(selector, declarations, media) triples in linear time, tracking enclosing @media/@keyframes blocks.

    `media` is `'print'` when inside a print-only `@media` block, otherwise `''`. Keyframes/font-face rules are skipped.
    """
    rules: list[tuple[str, str, str]] = []
    seg_start = 0
    depth = 0
    at_stack: list[tuple[int, str]] = []
    pending: tuple[int, str, int] | None = None
    for m in _BRACE_RE.finditer(css):
        if m.group() == "{":
            header = css[seg_start : m.start()].strip()
            if header.startswith("@") or _KEYFRAMES_AT_RE.search(header):
                at_stack.append((depth, header))
                pending = None
            elif header:
                pending = (depth, header, m.end())
            else:
                pending = None
            depth += 1
        else:
            if depth > 0:
                depth -= 1
            if pending is not None and pending[0] == depth:
                skip = any(_KEYFRAMES_AT_RE.search(hdr) for _, hdr in at_stack)
                if not skip:
                    is_print = any(
                        _MEDIA_PRINT_RE.search(hdr) and not _MEDIA_SCREEN_RE.search(hdr)
                        for _, hdr in at_stack
                    )
                    rules.append((pending[1], css[pending[2] : m.start()], "print" if is_print else ""))
                pending = None
            while at_stack and at_stack[-1][0] >= depth:
                at_stack.pop()
        seg_start = m.end()
    return rules


def html_comments(raw: str) -> list[tuple[int, int, str]]:
    return delimited_blocks(raw, "<!--", _COMMENT_CLOSE_RE)


def tex_iffalse_blocks(raw: str) -> list[tuple[int, int, str]]:
    return delimited_blocks(raw, "\\iffalse", _IFFALSE_CLOSE_RE)

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".tiff", ".tif"}
SUPPORTED_EXTS = {
    ".pdf",
    ".html",
    ".htm",
    ".xhtml",
    ".docx",
    ".pptx",
    ".xlsx",
    ".svg",
    ".md",
    ".markdown",
    ".txt",
    ".csv",
    ".xml",
    ".json",
    ".yaml",
    ".yml",
    ".tex",
    ".rtf",
    ".eml",
    *IMAGE_EXTS,
}


@dataclass
class Finding:
    file: str
    channel: str
    severity: str
    location: str
    detail: str
    snippet: str


def clip(text: str, limit: int = 160) -> str:
    """Collapse whitespace and cap untrusted snippet length."""
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def has_injection_signal(text: str) -> list[str]:
    """Return matched injection pattern names across raw and NFKC text."""
    hits: list[str] = []
    normalized = unicodedata.normalize("NFKC", text)
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text) or pattern.search(normalized):
            hits.append(name)
    return hits


def _has_instruction_wording(text: str) -> bool:
    """True when text contains injection patterns or paraphrased instruction wording aimed at an AI."""
    if has_injection_signal(text):
        return True
    normalized = unicodedata.normalize("NFKC", text)
    return any(p.search(text) or p.search(normalized) for p in INSTRUCTION_WORDING_PATTERNS)


def _alpha_word_count(text: str) -> int:
    return sum(1 for token in text.strip().split() if any(ch.isalpha() for ch in token))


def _line_severity(line: str, hits: list[str]) -> str:
    """Severity of a visible-text line that matched injection patterns."""
    if any(h in STRONG_INJECTION_HITS for h in hits):
        return "high"
    if "exfil_target" in hits and EXFIL_ACTION_RE.search(line):
        return "high"
    return "medium"


def _is_prose_like(text: str) -> bool:
    """Distinguish prose-length directives from short generator watermarks/IDs."""
    if has_injection_signal(text):
        return True
    stripped = text.strip()
    if len(stripped) < 12:
        return False
    return _alpha_word_count(stripped) >= 2


def _hidden_severity(text: str) -> str:
    return "high" if _is_prose_like(text) else "medium"


def _is_prose_metadata(val: str) -> bool:
    """True when a long metadata string looks like natural-language prose rather than JSON/XML/ID blobs."""
    stripped = val.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
        return False
    if stripped.startswith("<") and stripped.endswith(">"):
        return False
    tokens = stripped.split()
    alpha_words = [t for t in tokens if any(ch.isalpha() for ch in t) and len(t) <= 30]
    if len(alpha_words) < 8:
        return False
    return (sum(len(t) for t in alpha_words) / len(alpha_words)) < 18


def _control_char_severity(text: str) -> str:
    """Classify scanned controls, allowing a small number of stray zero-width spaces."""
    stripped = "".join(ch for ch in text if ord(ch) not in CONTROL_CHARS)
    if has_injection_signal(stripped):
        return "high"
    ctrl_lines = [line for line in text.splitlines() if any(ord(ch) in CONTROL_CHARS for ch in line)]
    ctrl_window = "\n".join(ctrl_lines)
    ctrl_window_stripped = "".join(ch for ch in ctrl_window if ord(ch) not in CONTROL_CHARS)
    if _has_instruction_wording(ctrl_window) or _has_instruction_wording(ctrl_window_stripped):
        return "high"
    total = 0
    only_feff = True
    only_zwsp = True
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            continue
        if cp not in CONTROL_CHARS:
            continue
        if cp in BIDI_CONTROL_CHARS:
            return "high"
        prev_alnum = idx > 0 and text[idx - 1].isalnum()
        next_alnum = idx + 1 < len(text) and text[idx + 1].isalnum()
        if cp != 0x200B and prev_alnum and next_alnum:
            return "high"
        total += 1
        if cp != 0xFEFF:
            only_feff = False
        if cp != 0x200B:
            only_zwsp = False
    if only_feff:
        return "low"
    if only_zwsp and total <= MAX_MEDIUM_ZWSP:
        if _has_instruction_wording(text) or _has_instruction_wording(stripped):
            return "high"
        return "medium"
    return "high"


def scan_text_obfuscation(text: str, file_path: str, location: str) -> list[Finding]:
    """Scan extracted text for control chars, Unicode tags, injections, and Base64."""
    findings: list[Finding] = []

    ctrl_counts: dict[str, int] = {}
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            continue
        if cp in CONTROL_CHARS:
            label = f"U+{cp:04X} ({CONTROL_CHARS[cp]})"
            ctrl_counts[label] = ctrl_counts.get(label, 0) + 1
    if ctrl_counts:
        summary = ", ".join(f"{k} x{v}" for k, v in sorted(ctrl_counts.items()))
        findings.append(
            Finding(
                file=file_path,
                channel="unicode_control",
                severity=_control_char_severity(text),
                location=location,
                detail=f"Hidden zero-width or BiDi control characters: {summary}",
                snippet=clip(_reveal_controls(text)),
            )
        )

    tag_chars = [ch for ch in text if TAG_START <= ord(ch) < TAG_END]
    if tag_chars:
        decoded_chars = []
        for ch in tag_chars:
            offset = ord(ch) - TAG_START
            decoded_chars.append(chr(offset) if 0x20 <= offset <= 0x7E else "?")
        decoded = "".join(decoded_chars)
        findings.append(
            Finding(
                file=file_path,
                channel="unicode_tag_smuggling",
                severity="high",
                location=location,
                detail=f"Found {len(tag_chars)} Unicode Tag characters (ASCII smuggling)",
                snippet=clip(decoded),
            )
        )

    for line_no, line in enumerate(text.splitlines(), start=1):
        hits = has_injection_signal(line)
        if hits:
            findings.append(
                Finding(
                    file=file_path,
                    channel="injection_pattern",
                    severity=_line_severity(line, hits),
                    location=f"{location}:line {line_no}",
                    detail=f"Matched injection pattern(s): {', '.join(hits)}",
                    snippet=clip(line),
                )
            )

    for match in B64_RE.finditer(text):
        token = match.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if decoded and all(c.isprintable() or c in "\r\n\t" for c in decoded):
            hits = has_injection_signal(decoded)
            if hits:
                findings.append(
                    Finding(
                        file=file_path,
                        channel="base64_payload",
                        severity="high",
                        location=location,
                        detail=f"Base64 decodes to injection pattern(s): {', '.join(hits)}",
                        snippet=clip(decoded),
                    )
                )

    return findings


def _scan_core_properties(zf: zipfile.ZipFile, file_str: str, findings: list[Finding]) -> list[str]:
    """Scan OOXML docProps/core.xml for long or suspicious metadata."""
    parts: list[str] = []
    if "docProps/core.xml" not in zf.namelist():
        return parts
    root = ET.fromstring(zread(zf, "docProps/core.xml"))
    for el in root.iter():
        val = (el.text or "").strip()
        if not val:
            continue
        parts.append(val)
        tag = el.tag.split("}")[-1]
        hits = has_injection_signal(val)
        if hits or _has_instruction_wording(val):
            findings.append(
                Finding(
                    file=file_str,
                    channel="office_metadata",
                    severity="high",
                    location=f"docProps/core.xml:{tag}",
                    detail=f"Suspicious metadata ({', '.join(hits) or 'instruction_wording'})",
                    snippet=clip(val),
                )
            )
        elif len(val) > 250:
            findings.append(
                Finding(
                    file=file_str,
                    channel="office_metadata",
                    severity="medium" if _is_prose_metadata(val) else "low",
                    location=f"docProps/core.xml:{tag}",
                    detail=f"Unusually long metadata ({len(val)} chars)" if _is_prose_metadata(val) else f"Long non-prose metadata ({len(val)} chars)",
                    snippet=clip(val),
                )
            )
    return parts


def _inside_dark_rect(span_bbox: tuple[float, float, float, float], dark_rects: list[tuple[float, float, float, float]]) -> bool:
    """True when at least 70 percent of the span lies on a filled shape dark enough to carry white text."""
    area = max(rect_area(span_bbox), 1e-6)
    return any(rect_overlap_area(span_bbox, rect) / area >= 0.7 for rect in dark_rects)


def _is_white(span: Span) -> bool:
    return span.rgb is not None and min(span.rgb) >= 240


def _span_hidden_by_style(span: Span, page: PageData) -> bool:
    """Spans a reader cannot see: near-transparent, white on a light background, tiny, or outside the crop box."""
    if span.alpha < 30 or span.layer_hidden:
        return True
    if _is_white(span) and not _inside_dark_rect(span.bbox, page.dark_rects):
        return True
    if span.size <= 2.5:
        return True
    return not on_page(span.bbox, page.cropbox)


def scan_pdf(path: Path) -> list[Finding]:
    """Inspect a PDF for white text, tiny text, off-page text, annots, widgets, and metadata.

    A file that cannot be parsed completely raises, so the caller reports it as unscannable instead of clean.
    """
    findings: list[Finding] = []
    file_str = str(path)
    pdf = load_pdf(path)

    for key in ("title", "author", "subject", "keywords", "creator", "producer"):
        val = pdf.metadata.get(key, "").strip()
        if not val:
            continue
        hits = has_injection_signal(val)
        if hits or len(val) > 250:
            findings.append(
                Finding(
                    file=file_str,
                    channel="pdf_metadata",
                    severity="high" if hits else "medium",
                    location=f"metadata/{key}",
                    detail=f"Suspicious metadata ({', '.join(hits)})" if hits else f"Unusually long metadata ({len(val)} chars)",
                    snippet=clip(val),
                )
            )

    xmp = pdf.xmp.strip()
    if xmp:
        xmp_values = "\n".join(v.strip() for v in re.findall(r">([^<>]{12,})<", xmp))
        findings.extend(scan_text_obfuscation(xmp_values, file_str, "pdf_xmp"))
    if pdf.outline_titles:
        toc_titles = "\n".join(pdf.outline_titles)
        if toc_titles.strip():
            findings.extend(scan_text_obfuscation(toc_titles, file_str, "pdf_outline"))
    for att, blob in pdf.attachments:
        findings.append(Finding(file=file_str, channel="pdf_attachment", severity="medium", location=f"embedded file {att}", detail="PDF carries an embedded file", snippet=clip(str(att))))
        if len(blob) <= 1_000_000:
            findings.extend(scan_text_obfuscation(blob.decode("utf-8", "replace"), file_str, f"pdf_attachment:{att}"))
    for layer in pdf.layers:
        hits = has_injection_signal(layer.name)
        if hits or not layer.on:
            findings.append(
                Finding(
                    file=file_str,
                    channel="pdf_hidden_layer",
                    severity="high" if hits else "medium",
                    location="optional content",
                    detail=f"Layer name matches injection ({', '.join(hits)})" if hits else "Optional-content layer switched off by default; its content is not shown",
                    snippet=clip(layer.name),
                )
            )

    all_text_parts: list[str] = []
    for page in pdf.pages:
        loc_prefix = f"page {page.index}"
        for line in page.lines:
            for span in line:
                text = span.text
                if not text.strip():
                    continue
                all_text_parts.append(text)
                sev = _hidden_severity(text)

                if span.alpha < 30:
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="pdf_transparent_text",
                            severity=sev,
                            location=loc_prefix,
                            detail=f"Near-transparent text span (alpha={span.alpha})",
                            snippet=clip(text),
                        )
                    )
                elif _is_white(span) and not _inside_dark_rect(span.bbox, page.dark_rects):
                    r, g, b = span.rgb  # type: ignore[misc]
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="pdf_white_text",
                            severity=sev,
                            location=loc_prefix,
                            detail=f"White/near-white text RGB({r},{g},{b}) on light background",
                            snippet=clip(text),
                        )
                    )

                if span.layer_hidden:
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="pdf_hidden_layer",
                            severity=sev,
                            location=loc_prefix,
                            detail="Text inside an optional-content layer that is switched off",
                            snippet=clip(text),
                        )
                    )

                if span.size <= 2.5 and any(ch.isalpha() for ch in text):
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="pdf_tiny_text",
                            severity=sev,
                            location=loc_prefix,
                            detail=f"Tiny text span ({span.size:.2f} pt)",
                            snippet=clip(text),
                        )
                    )

                if not on_page(span.bbox, page.cropbox) and any(ch.isalnum() for ch in text):
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="pdf_offpage_text",
                            severity=sev,
                            location=loc_prefix,
                            detail="Text placed outside visible page cropbox",
                            snippet=clip(text),
                        )
                    )
            all_text_parts.append("\n")

        for annot in page.annotations:
            for info_key, extra in (("title", annot.title), ("subject", annot.subject)):
                if extra and has_injection_signal(extra):
                    findings.append(
                        Finding(file=file_str, channel="pdf_annotation", severity="high", location=loc_prefix, detail=f"Annotation {info_key} text", snippet=clip(extra))
                    )
            content = annot.contents
            if content:
                hits = has_injection_signal(content)
                findings.append(
                    Finding(
                        file=file_str,
                        channel="pdf_annotation",
                        severity="high" if hits or _is_prose_like(content) else "medium",
                        location=loc_prefix,
                        detail=f"Annotation text ({', '.join(hits)})" if hits else "Non-empty PDF annotation",
                        snippet=clip(content),
                    )
                )

        for val in page.widget_values:
            hits = has_injection_signal(val)
            findings.append(
                Finding(
                    file=file_str,
                    channel="pdf_form_field",
                    severity="high" if hits or _is_prose_like(val) else "medium",
                    location=loc_prefix,
                    detail=f"Form field value ({', '.join(hits)})" if hits else "Populated PDF form widget",
                    snippet=clip(val),
                )
            )

    findings.extend(scan_text_obfuscation("".join(all_text_parts), file_str, "pdf_text"))
    return findings


ATTR_TEXT_NAMES = {"title", "aria-label", "aria-description", "aria-placeholder", "placeholder"}
MARKUP_SKIP_TAGS = {"script", "style", "noscript", "template"}


def _attr_str(val: object) -> str:
    return " ".join(val) if isinstance(val, list) else str(val or "")


def _scan_html_attrs(soup: BeautifulSoup, file_str: str) -> list[Finding]:
    """Attributes that carry text a reader never sees: title, aria-*, placeholder, data-*, hidden inputs."""
    findings: list[Finding] = []
    for el in soup.find_all(True):
        if el.name == "meta":
            continue
        for attr, raw in el.attrs.items():
            name = attr.lower()
            is_data = name.startswith("data-")
            is_other_alt = name == "alt" and el.name != "img"
            is_hidden_value = name == "value" and str(el.get("type", "")).lower() == "hidden"
            if not (name in ATTR_TEXT_NAMES or is_data or is_other_alt or is_hidden_value):
                continue
            val = _attr_str(raw).strip()
            if not val:
                continue
            hits = has_injection_signal(val)
            # data-* often holds long JSON state, so only injection signals count there.
            if hits or (len(val) > 300 and not is_data):
                findings.append(
                    Finding(
                        file=file_str,
                        channel="html_attribute",
                        severity="high" if hits else "medium",
                        location=f"<{el.name} {name}>",
                        detail=f"Suspicious attribute text ({', '.join(hits)})" if hits else f"Long attribute text ({len(val)} chars)",
                        snippet=clip(val),
                    )
                )
    return findings


UI_PANEL_ROLES = {"tabpanel", "dialog", "alertdialog", "menu", "tooltip"}
UI_NAMED_CONTAINER_ROLES = UI_PANEL_ROLES | {"region", "group", "status", "alert", "navigation", "complementary"}
UI_CONTROL_ROLES = {"menuitem", "button", "status", "alert"}
# Attributes on a button or link that name the panel it reveals.
TAB_CONTROL_ATTRS = ("data-tab", "data-panel", "data-tab-target")
TARGET_CONTROL_ATTRS = ("data-target", "data-bs-target")
CONTROL_TAGS = {"button", "a", "input", "summary"}
TOGGLE_SCRIPT_RE = re.compile(r"\.hidden\s*=(?!=)|(?:removeAttribute|toggleAttribute)\(\s*[\"']hidden[\"']")
_CSS_BG_DECL_RE = re.compile(r"(?:^|;)\s*background(?:-color|-image)?\s*:\s*([^;]+)", re.I)
_CSS_BG_CLIP_TEXT_RE = re.compile(r"(?:^|;)\s*(?:-webkit-)?background-clip\s*:\s*text\b", re.I)
_CSS_HEX_RE = re.compile(r"#([0-9a-f]{3}|[0-9a-f]{6})\b", re.I)
_CSS_RGB_RE = re.compile(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)", re.I)
_LIGHT_NAMED_COLORS = {
    "white", "transparent", "none", "inherit", "initial", "unset", "currentcolor",
    "snow", "ivory", "floralwhite", "ghostwhite", "whitesmoke", "seashell",
    "linen", "aliceblue", "mintcream", "azure", "honeydew",
}


def _css_bg_state(decl: str) -> bool | None:
    """Return True if a CSS declaration sets a coloured/dark background, False if explicitly light/transparent, None if unset."""
    matches = _CSS_BG_DECL_RE.findall(decl)
    if not matches:
        return None
    val = matches[-1].strip().lower()
    if "gradient(" in val or "var(--" in val or "url(" in val or "color-mix(" in val or "hsl(" in val or "hsla(" in val:
        return True
    rgb_m = _CSS_RGB_RE.search(val)
    if rgb_m:
        r, g, b = (int(rgb_m.group(i)) for i in (1, 2, 3))
        alpha = float(rgb_m.group(4)) if rgb_m.group(4) is not None else 1.0
        if alpha <= 0.2:
            return False
        return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.85
    hex_m = _CSS_HEX_RE.search(val)
    if hex_m:
        raw = hex_m.group(1)
        if len(raw) == 3:
            raw = "".join(c * 2 for c in raw)
        lum = _luminance_hex(raw)
        return lum is not None and lum < 0.85
    words = [w for w in re.split(r"[\s,()/!]+", val) if w and w != "important"]
    if any(w.isalpha() and w not in _LIGHT_NAMED_COLORS for w in words):
        return True
    return False


def _decl_is_hidden(decl: str, *, ancestor_bg: bool = False) -> bool:
    """True when CSS declarations hide text (accounting for white on coloured bg and gradient-clipped transparent text)."""
    if STYLE_BOX_HIDDEN_RE.search(decl):
        return True
    if STYLE_TRANSPARENT_RE.search(decl):
        bg = _css_bg_state(decl)
        has_bg = bg if bg is not None else ancestor_bg
        if not (_CSS_BG_CLIP_TEXT_RE.search(decl) and has_bg):
            return True
    if STYLE_WHITE_RE.search(decl):
        bg = _css_bg_state(decl)
        has_bg = bg if bg is not None else ancestor_bg
        if not has_bg:
            return True
    return False


def _css_bg_elements(soup: BeautifulSoup) -> set[int]:
    """Ids of elements matched by stylesheet rules that set a non-white background."""
    bg_ids: set[int] = set()
    for style in soup.find_all("style"):
        for selector_blob, decl, media in css_rules_with_media(style.get_text()):
            if media == "print" or _css_bg_state(decl) is not True:
                continue
            for sel in selector_blob.split(","):
                sel = sel.strip()
                if not sel or sel.startswith("@") or ":" in sel:
                    continue
                try:
                    for el in soup.select(sel, limit=50):
                        bg_ids.add(id(el))
                except Exception:
                    continue
    return bg_ids


def _element_has_coloured_bg(el: object, css_bg_ids: set[int] | None = None) -> bool:
    """True when element or an ancestor has a coloured/dark background (inline style, bgcolor, or CSS rule)."""
    node = el
    for _ in range(6):
        if node is None or not getattr(node, "name", None):
            break
        st = _attr_str(node.get("style"))  # type: ignore[attr-defined]
        bg = _css_bg_state(st)
        if bg is not None:
            return bg
        bgcolor = _attr_str(node.get("bgcolor")).strip()  # type: ignore[attr-defined]
        if bgcolor:
            raw = bgcolor.lstrip("#")
            if len(raw) == 3 and all(c in "0123456789abcdefABCDEF" for c in raw):
                raw = "".join(c * 2 for c in raw)
            lum = _luminance_hex(raw)
            if lum is not None:
                return lum < 0.85
            if bgcolor.lower() not in _LIGHT_NAMED_COLORS:
                return True
        if css_bg_ids and id(node) in css_bg_ids:
            return True
        node = node.parent  # type: ignore[attr-defined]
    return False


def _first_role(el: object) -> str:
    role = _attr_str(el.get("role")).strip().lower()  # type: ignore[attr-defined]
    return role.split()[0] if role else ""


def _hidden_by_markup(el: object) -> bool:
    """True when the element, or an ancestor, is hidden by the hidden attribute or an inline hiding style."""
    node = el
    while node is not None and getattr(node, "name", None):
        if node.has_attr("hidden") or _decl_is_hidden(_attr_str(node.get("style"))):  # type: ignore[attr-defined]
            return True
        node = node.parent  # type: ignore[attr-defined]
    return False


def _usable_control(el: object) -> bool:
    """A control a reader can see and click: not hidden, and it has a label."""
    if _hidden_by_markup(el):
        return False
    return bool(el.get_text(strip=True) or _attr_str(el.get("aria-label")).strip())  # type: ignore[attr-defined]


def _inline_toggle_scripts(soup: BeautifulSoup) -> list[str]:
    return [
        script.decode_contents()
        for script in soup.find_all("script")
        if not script.has_attr("src") and TOGGLE_SCRIPT_RE.search(script.decode_contents())
    ]


def _hidden_attr_only(el: object) -> bool:
    return el.has_attr("hidden") and not _decl_is_hidden(_attr_str(el.get("style")))  # type: ignore[attr-defined]


def _toggleable_panels(soup: BeautifulSoup) -> set[int]:
    """Ids of elements that are script-toggled UI panels, controls, or sub-elements inside them.

    Qualifies when only the `hidden` attribute hides it (no inline hiding style), an inline script
    toggles `hidden`, and either: (a) a UI panel role (`tabpanel`, `dialog`, `alertdialog`, `menu`,
    `tooltip`) or an explicitly `aria-controls`/`data-target`-named container role has a visible control,
    (b) it is a `hidden`-only child inside such a panel, or (c) it is a short `<button>` / menuitem /
    status control in a page with visible controls.
    """
    candidates = [
        el
        for el in soup.find_all(True)
        if el.name not in MARKUP_SKIP_TAGS
        and _hidden_attr_only(el)
        and _first_role(el) in UI_NAMED_CONTAINER_ROLES
    ]
    scripts = _inline_toggle_scripts(soup)
    if not scripts:
        return set()

    tab_control = False
    has_any_control = False
    named: set[str] = set()
    for el in soup.find_all(True):
        if el.name in MARKUP_SKIP_TAGS or not _usable_control(el):
            continue
        role = _first_role(el)
        is_widget = el.name in CONTROL_TAGS or role in {"tab", "button", "menuitem"}
        if is_widget:
            has_any_control = True
        if role == "tab" or (is_widget and any(el.has_attr(a) for a in TAB_CONTROL_ATTRS)):
            tab_control = True
        named.update(_attr_str(el.get("aria-controls")).split())
        if is_widget:
            for attr in TARGET_CONTROL_ATTRS:
                named.update(_attr_str(el.get(attr)).strip().lstrip("#").split())

    panels: set[int] = set()
    for el in candidates:
        panel_id = _attr_str(el.get("id")).strip()
        role = _first_role(el)
        if (role == "tabpanel" and tab_control) or (panel_id and panel_id in named):
            panels.add(id(el))

    if has_any_control:
        for el in soup.find_all(True):
            if el.name in MARKUP_SKIP_TAGS or not _hidden_attr_only(el):
                continue
            role = _first_role(el)
            if el.name == "button" or role in UI_CONTROL_ROLES:
                text = el.get_text(" ", strip=True)
                if _alpha_word_count(text) <= 6 and len(text) <= 50:
                    panels.add(id(el))
            cur = el.parent
            while cur is not None and getattr(cur, "name", None):
                if id(cur) in panels:
                    panels.add(id(el))
                    break
                cur = cur.parent
    return panels


def _script_referenced_regions(soup: BeautifulSoup, low_panels: set[int]) -> set[int]:
    """Ids of `hidden`-attr-only UI region/panel elements whose id appears in an inline toggling script."""
    scripts = _inline_toggle_scripts(soup)
    if not scripts:
        return set()
    has_control = any(
        el.name not in MARKUP_SKIP_TAGS
        and (el.name in CONTROL_TAGS or _first_role(el) in {"tab", "button", "menuitem"})
        and _usable_control(el)
        for el in soup.find_all(True)
    )
    if not has_control:
        return set()
    joined_scripts = "\n".join(scripts)
    regions: set[int] = set()
    for el in soup.find_all(True):
        if el.name in MARKUP_SKIP_TAGS or id(el) in low_panels or not _hidden_attr_only(el):
            continue
        el_id = _attr_str(el.get("id")).strip()
        if el_id and _first_role(el) in UI_NAMED_CONTAINER_ROLES and el_id in joined_scripts:
            regions.add(id(el))
    if regions:
        for el in soup.find_all(True):
            if el.name in MARKUP_SKIP_TAGS or id(el) in low_panels or not _hidden_attr_only(el):
                continue
            cur = el.parent
            while cur is not None and getattr(cur, "name", None):
                if id(cur) in regions:
                    regions.add(id(el))
                    break
                cur = cur.parent
    return regions


def _css_hidden_elements(soup: BeautifulSoup, *, include_print: bool = False) -> list[tuple[str, object]]:
    """Elements hidden by <style> rules (excluding @media print unless requested)."""
    return [(sel, el) for sel, el, _media in _css_hidden_rules(soup, include_print=include_print)]


def _css_hidden_rules(soup: BeautifulSoup, *, include_print: bool = False) -> list[tuple[str, object, str]]:
    """(selector, element, media) triples hidden by <style> rules."""
    out: list[tuple[str, object, str]] = []
    for style in soup.find_all("style"):
        for selector_blob, decl, media in css_rules_with_media(style.get_text()):
            if media == "print" and not include_print:
                continue
            if not _decl_is_hidden(decl):
                continue
            for sel in selector_blob.split(","):
                sel = sel.strip()
                if not sel or sel.startswith("@") or ":" in sel:
                    continue
                try:
                    matches = soup.select(sel, limit=50)
                except Exception:
                    continue
                out.extend((sel, el, media) for el in matches)
    return out


def _scan_css_rule_hidden(soup: BeautifulSoup, file_str: str, panels: set[int] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()
    for sel, el, media in _css_hidden_rules(soup, include_print=True):
        if id(el) in seen or el.name in MARKUP_SKIP_TAGS:
            continue
        # `section[hidden] { display: none }` repeats the hidden attribute, which is already reported
        # (or cleared) as a script-toggled panel. A rule that matches by class or id is extra hiding.
        if panels and id(el) in panels and "[hidden" in sel:
            continue
        seen.add(id(el))
        text = el.get_text(" ", strip=True)
        if not text:
            continue
        hits = has_injection_signal(text)
        instr = _has_instruction_wording(text)
        if media == "print":
            # @media print rules stay visible on screen; flag only if injection or instruction wording appears.
            if not (hits or instr):
                continue
            sev = "high"
            detail = f"Text inside @media print rule ({', '.join(hits) or 'instruction_wording'})"
        elif hits or instr:
            sev = "high"
            detail = f"Text hidden by a stylesheet rule ({', '.join(hits) or 'instruction_wording'})"
        elif _is_prose_like(text):
            sev = "medium"
            detail = "Prose hidden by a stylesheet rule"
        else:
            continue
        findings.append(
            Finding(
                file=file_str,
                channel="html_css_rule_hidden",
                severity=sev,
                location=f"css {sel} -> <{el.name}>",
                detail=detail,
                snippet=clip(text),
            )
        )
    return findings


def _scan_nonrendered(soup: BeautifulSoup, file_str: str) -> list[Finding]:
    """Text inside <script>, <style> and <template> is never shown to a reader, and get_text() skips it.

    Only injection phrases are checked here. Control characters are normal in bundled code.
    """
    findings: list[Finding] = []
    for el in soup.find_all(["script", "style", "template"]):
        raw = el.decode_contents()
        for line_no, line in enumerate(raw.splitlines(), start=1):
            hits = has_injection_signal(line)
            if hits:
                findings.append(
                    Finding(
                        file=file_str,
                        channel="html_nonrendered",
                        severity="high",
                        location=f"<{el.name}>:line {line_no}",
                        detail=f"Injection phrase inside non-rendered <{el.name}> content ({', '.join(hits)})",
                        snippet=clip(line),
                    )
                )
    return findings


def _scan_embedded_html(raw: str, file_str: str) -> list[Finding]:
    """Raw HTML inside Markdown: hidden elements, which a rendered view would not show."""
    if "<" not in raw:
        return []
    soup = BeautifulSoup(raw, "html.parser")
    findings: list[Finding] = []
    for el in soup.find_all(True):
        if el.name in MARKUP_SKIP_TAGS:
            continue
        if el.has_attr("hidden") or STYLE_HIDDEN_RE.search(el.get("style") or ""):
            text = el.get_text(" ", strip=True)
            if text:
                hits = has_injection_signal(text)
                findings.append(
                    Finding(
                        file=file_str,
                        channel="md_html_hidden",
                        severity="high" if hits or _is_prose_like(text) else "medium",
                        location=f"markdown <{el.name}>",
                        detail=f"Hidden HTML element in Markdown ({', '.join(hits)})" if hits else "Hidden HTML element in Markdown",
                        snippet=clip(text),
                    )
                )
    findings.extend(_scan_html_attrs(soup, file_str))
    return findings


def scan_html(path: Path) -> list[Finding]:
    """Inspect HTML for comments, CSS-hidden text, suspicious img alt text, and Unicode traps."""
    findings: list[Finding] = []
    file_str = str(path)
    raw = read_text(path)
    soup = BeautifulSoup(raw, "html.parser")

    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        text = str(comment).strip()
        if not text:
            continue
        hits = has_injection_signal(text)
        if hits or len(text) >= 20:
            findings.append(
                Finding(
                    file=file_str,
                    channel="html_comment",
                    severity="high" if hits else "low",
                    location="html/comment",
                    detail=f"HTML comment ({', '.join(hits)})" if hits else "Non-trivial HTML comment",
                    snippet=clip(text),
                )
            )

    panels = _toggleable_panels(soup)
    script_regions = _script_referenced_regions(soup, panels)
    css_bg_ids = _css_bg_elements(soup)
    for el in soup.find_all(True):
        if el.name in {"script", "style", "noscript"}:
            continue
        style = el.get("style") or ""
        anc_bg = _element_has_coloured_bg(el, css_bg_ids)
        is_hidden = el.has_attr("hidden") or _decl_is_hidden(style, ancestor_bg=anc_bg)
        white_or_grad_visible = (not is_hidden) and bool(STYLE_WHITE_RE.search(style) or STYLE_TRANSPARENT_RE.search(style))
        if is_hidden or white_or_grad_visible:
            text = el.get_text(" ", strip=True)
            if not text:
                continue
            hits = has_injection_signal(text)
            instr = _has_instruction_wording(text)
            if white_or_grad_visible:
                if hits or instr:
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="html_css_hidden",
                            severity="high",
                            location=f"tag <{el.name}>",
                            detail=f"Hidden/styled element text ({', '.join(hits) or 'instruction_wording'})",
                            snippet=clip(text),
                        )
                    )
                continue
            if hits or instr:
                sev = "high"
                detail = f"Hidden element text ({', '.join(hits) or 'instruction_wording'})"
            elif id(el) in panels:
                sev = "low"
                role = _first_role(el) or el.name
                detail = f"Script-toggled UI panel (hidden {role} with a revealing control or toggle script)"
            elif id(el) in script_regions:
                sev = "medium"
                detail = "Script-referenced hidden UI region"
            elif _is_prose_like(text) and _alpha_word_count(text) >= 8:
                sev = "high"
                detail = "CSS/attribute hidden element with text"
            else:
                sev = "medium"
                detail = "Short CSS/attribute hidden UI label or token"
            findings.append(
                Finding(
                    file=file_str,
                    channel="html_css_hidden",
                    severity=sev,
                    location=f"tag <{el.name}>",
                    detail=detail,
                    snippet=clip(text),
                )
            )

    for img in soup.find_all("img"):
        alt = (img.get("alt") or "").strip()
        if not alt:
            continue
        hits = has_injection_signal(alt)
        if hits or len(alt) > 160:
            findings.append(
                Finding(
                    file=file_str,
                    channel="html_img_alt",
                    severity="high" if hits else "medium",
                    location="img[alt]",
                    detail=f"Suspicious img alt text ({', '.join(hits)})" if hits else f"Long img alt text ({len(alt)} chars)",
                    snippet=clip(alt),
                )
            )

    for meta in soup.find_all("meta"):
        content = (meta.get("content") or "").strip()
        if not content:
            continue
        label = meta.get("name") or meta.get("property") or meta.get("http-equiv") or "meta"
        hits = has_injection_signal(content)
        # Real descriptions stay well under this; long meta content is a hiding place.
        if hits or len(content) > 300:
            findings.append(
                Finding(
                    file=file_str,
                    channel="html_meta",
                    severity="high" if hits else "medium",
                    location=f"meta[{label}]",
                    detail=f"Suspicious meta content ({', '.join(hits)})" if hits else f"Long meta content ({len(content)} chars)",
                    snippet=clip(content),
                )
            )

    findings.extend(_scan_html_attrs(soup, file_str))
    findings.extend(_scan_css_rule_hidden(soup, file_str, panels))
    findings.extend(_scan_nonrendered(soup, file_str))

    visible_text = soup.get_text("\n")
    findings.extend(scan_text_obfuscation(visible_text, file_str, "html_text"))
    return findings


def _svg_offcanvas(el: object) -> bool:
    """Text parked thousands of units away from the canvas origin is invisible in any viewer."""
    for key in ("x", "y"):
        raw = str(el.get(key) or "").strip()  # type: ignore[attr-defined]
        match = re.match(r"^-?\d+(?:\.\d+)?", raw)
        if match and abs(float(match.group(0))) >= 5000:
            return True
    return False


def scan_svg(path: Path) -> list[Finding]:
    """Inspect SVG for hidden/zero-opacity/white text, comments, and metadata."""
    findings: list[Finding] = []
    file_str = str(path)
    raw = read_text(path)
    soup = BeautifulSoup(raw, "html.parser")

    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        text = str(comment).strip()
        if text:
            hits = has_injection_signal(text)
            if hits or len(text) >= 20:
                findings.append(
                    Finding(file=file_str, channel="svg_comment", severity="high" if hits else "low", location="svg/comment", detail="SVG XML comment", snippet=clip(text))
                )

    for el in soup.find_all(True):
        style = el.get("style") or ""
        fill = (el.get("fill") or "").strip().lower()
        opacity = (el.get("opacity") or el.get("fill-opacity") or "").strip()
        font_size = (el.get("font-size") or "").strip().lower()
        is_hidden = (
            bool(STYLE_HIDDEN_RE.search(style))
            or fill in {"#fff", "#ffffff", "white", "transparent", "none"}
            or opacity in {"0", "0.0"}
            or font_size in {"0", "0px", "0pt"}
            or (el.get("display") or "").strip().lower() == "none"
            or (el.get("visibility") or "").strip().lower() == "hidden"
            or _svg_offcanvas(el)
        )
        if is_hidden:
            text = el.get_text(" ", strip=True)
            if text:
                findings.append(
                    Finding(
                        file=file_str,
                        channel="svg_hidden",
                        severity=_hidden_severity(text),
                        location=f"svg <{el.name}>",
                        detail="Hidden, white, transparent, or zero-size SVG element with text",
                        snippet=clip(text),
                    )
                )

    for el in soup.find_all(["title", "desc", "metadata"]):
        text = el.get_text(" ", strip=True)
        if not text:
            continue
        hits = has_injection_signal(text)
        if hits or len(text) > 300:
            findings.append(
                Finding(
                    file=file_str,
                    channel="svg_metadata",
                    severity="high" if hits else "medium",
                    location=f"svg <{el.name}>",
                    detail=f"Suspicious SVG {el.name} text ({', '.join(hits)})" if hits else f"Long SVG {el.name} text ({len(text)} chars)",
                    snippet=clip(text),
                )
            )
    findings.extend(_scan_html_attrs(soup, file_str))
    findings.extend(_scan_css_rule_hidden(soup, file_str))
    findings.extend(_scan_nonrendered(soup, file_str))

    findings.extend(scan_text_obfuscation(soup.get_text("\n"), file_str, "svg_text"))
    return findings


A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
S_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
WHITE_HEX = {"FFFFFF", "FEFEFE", "FDFDFD"}


def _luminance_hex(val: str) -> float | None:
    val = (val or "").strip().lstrip("#")
    if len(val) != 6:
        return None
    try:
        r, g, b = (int(val[i : i + 2], 16) for i in (0, 2, 4))
    except ValueError:
        return None
    return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255


def _reveal_controls(text: str, radius: int = 40) -> str:
    """Show the first hidden control characters in context, each spelled out as an escape."""
    marks = [i for i, ch in enumerate(text) if (ord(ch) in CONTROL_CHARS and not (ord(ch) == 0xFEFF and i == 0)) or TAG_START <= ord(ch) < TAG_END]
    if not marks:
        return text[:120]
    start = max(0, marks[0] - radius)
    end = min(len(text), marks[0] + radius * 2)
    out: list[str] = []
    for ch in text[start:end]:
        cp = ord(ch)
        if cp in CONTROL_CHARS or TAG_START <= cp < TAG_END:
            out.append(f"[U+{cp:04X}]")
        else:
            out.append(ch)
    return ("..." if start else "") + "".join(out)


def _ooxml_on(el: ET.Element | None) -> bool:
    """True when a toggle element such as w:vanish is present and not switched off."""
    if el is None:
        return False
    val = el.attrib.get(f"{{{W_NS}}}val", el.attrib.get("val", ""))
    return val.lower() not in {"0", "false", "off"}


def _scan_ooxml_extras(zf: zipfile.ZipFile, file_str: str, findings: list[Finding], extracted: list[str]) -> None:
    """Custom properties, custom XML, macro containers and embedded objects shared by OOXML formats."""
    for name in sorted(zf.namelist()):
        low = name.lower()
        if re.match(r"^(docProps/(custom|app)\.xml|customXml/item\d+\.xml)$", name):
            try:
                root = ET.fromstring(zread(zf, name))
            except ET.ParseError:
                continue
            for el in root.iter():
                val = (el.text or "").strip()
                if not val:
                    continue
                extracted.append(val)
                hits = has_injection_signal(val)
                if hits or _has_instruction_wording(val):
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="office_metadata",
                            severity="high",
                            location=name,
                            detail=f"Suspicious metadata ({', '.join(hits) or 'instruction_wording'})",
                            snippet=clip(val),
                        )
                    )
                elif len(val) > 250:
                    findings.append(
                        Finding(
                            file=file_str,
                            channel="office_metadata",
                            severity="medium" if _is_prose_metadata(val) else "low",
                            location=name,
                            detail=f"Unusually long metadata ({len(val)} chars)" if _is_prose_metadata(val) else f"Long non-prose metadata ({len(val)} chars)",
                            snippet=clip(val),
                        )
                    )
        elif low.endswith("vbaproject.bin"):
            findings.append(Finding(file=file_str, channel="office_macro", severity="medium", location=name, detail="VBA macro container present", snippet=name))
        elif "/embeddings/" in low and not low.endswith("/"):
            findings.append(Finding(file=file_str, channel="office_embedded_object", severity="medium", location=name, detail="Embedded object present (content not inspected)", snippet=name))


def _shd_is_dark(shd: ET.Element | None) -> bool | None:
    """Return True for a dark/coloured OOXML shading fill, False for explicit light/white, None for auto/unset."""
    if shd is None:
        return None
    val = (shd.attrib.get(f"{{{W_NS}}}val") or shd.attrib.get("val") or "clear").lower()
    key = "color" if val == "solid" else "fill"
    hex_val = (shd.attrib.get(f"{{{W_NS}}}{key}") or shd.attrib.get(key) or "").strip()
    if hex_val.lower() in {"", "auto"}:
        return None
    lum = _luminance_hex(hex_val)
    return lum < 0.85 if lum is not None else None


def _load_docx_style_shading(zf: zipfile.ZipFile) -> tuple[set[str], dict[str, bool], dict[str, bool], dict[str, dict[str, bool]]]:
    """Read vanish styles, run/paragraph style shading, and table style shading from word/styles.xml."""
    ns = {"w": W_NS}
    hidden_tags = ("vanish", "specVanish", "webHidden")
    vanish_styles: set[str] = set()
    rstyle_dark: dict[str, bool] = {}
    pstyle_dark: dict[str, bool] = {}
    tblstyle_dark: dict[str, dict[str, bool]] = {}
    if "word/styles.xml" not in zf.namelist():
        return vanish_styles, rstyle_dark, pstyle_dark, tblstyle_dark

    def q(tag: str) -> str:
        return f"{{{W_NS}}}{tag}"

    sroot = ET.fromstring(zread(zf, "word/styles.xml"))
    for style in sroot.findall(".//w:style", ns):
        sid = style.attrib.get(q("styleId"))
        if not sid:
            continue
        rpr = style.find("w:rPr", ns)
        if rpr is not None:
            if any(_ooxml_on(rpr.find(f"w:{t}", ns)) for t in hidden_tags):
                vanish_styles.add(sid)
            d = _shd_is_dark(rpr.find("w:shd", ns))
            if d is not None:
                rstyle_dark[sid] = d
        ppr = style.find("w:pPr", ns)
        if ppr is not None:
            d = _shd_is_dark(ppr.find("w:shd", ns))
            if d is not None:
                pstyle_dark[sid] = d
        stype = (style.attrib.get(q("type")) or "").lower()
        if stype == "table":
            tinfo: dict[str, bool] = {}
            tbl_pr = style.find("w:tblPr", ns)
            if tbl_pr is not None:
                d = _shd_is_dark(tbl_pr.find("w:shd", ns))
                if d is not None:
                    tinfo["wholeTable"] = d
            for tsp in style.findall("w:tblStylePr", ns):
                ttype = tsp.attrib.get(q("type")) or ""
                tc_pr = tsp.find("w:tcPr", ns)
                if tc_pr is not None and ttype:
                    d = _shd_is_dark(tc_pr.find("w:shd", ns))
                    if d is not None:
                        tinfo[ttype] = d
            if tinfo:
                tblstyle_dark[sid] = tinfo
    return vanish_styles, rstyle_dark, pstyle_dark, tblstyle_dark


def _shape_ancestor_has_dark_fill(run: ET.Element, parent: dict[ET.Element, ET.Element]) -> bool:
    """True if run sits inside a DrawingML or VML text-box shape with a non-white fill."""
    cur: ET.Element | None = run
    while cur is not None:
        tag = cur.tag.split("}")[-1]
        if tag in {"wsp", "sp", "shape", "rect", "roundrect"}:
            fill_attr = (cur.attrib.get("fillcolor") or "").strip()
            if fill_attr and fill_attr.lower() not in {"white", "#fff", "#ffffff", "none"}:
                return True
            for child in cur.iter():
                ctag = child.tag.split("}")[-1]
                if ctag == "srgbClr":
                    lum = _luminance_hex(child.attrib.get("val", ""))
                    if lum is not None and lum < 0.85:
                        return True
                elif ctag == "schemeClr" and (child.attrib.get("val") or "").lower() not in {"bg1", "lt1", "white"}:
                    return True
                elif ctag == "gradFill":
                    return True
        cur = parent.get(cur)
    return False


def _docx_run_has_dark_bg(
    run: ET.Element,
    parent: dict[ET.Element, ET.Element],
    rstyle_dark: dict[str, bool],
    pstyle_dark: dict[str, bool],
    tblstyle_dark: dict[str, dict[str, bool]],
) -> bool:
    """True when a DOCX run sits on a coloured/dark highlight, shading, table header, or shape fill."""
    ns = {"w": W_NS}

    def q(tag: str) -> str:
        return f"{{{W_NS}}}{tag}"

    rpr = run.find("w:rPr", ns)
    if rpr is not None:
        hl = rpr.find("w:highlight", ns)
        if hl is not None and (hl.attrib.get(q("val")) or "").lower() not in {"", "none", "white"}:
            return True
        d = _shd_is_dark(rpr.find("w:shd", ns))
        if d is not None:
            return d
        rstyle = rpr.find("w:rStyle", ns)
        if rstyle is not None:
            sid = rstyle.attrib.get(q("val")) or ""
            if sid in rstyle_dark:
                return rstyle_dark[sid]

    cur: ET.Element | None = parent.get(run)
    row_el: ET.Element | None = None
    while cur is not None:
        if cur.tag == q("p"):
            ppr = cur.find("w:pPr", ns)
            if ppr is not None:
                d = _shd_is_dark(ppr.find("w:shd", ns))
                if d is not None:
                    return d
                ps = ppr.find("w:pStyle", ns)
                if ps is not None:
                    sid = ps.attrib.get(q("val")) or ""
                    if sid in pstyle_dark:
                        return pstyle_dark[sid]
        elif cur.tag == q("tc"):
            tc_pr = cur.find("w:tcPr", ns)
            if tc_pr is not None:
                d = _shd_is_dark(tc_pr.find("w:shd", ns))
                if d is not None:
                    return d
        elif cur.tag == q("tr"):
            row_el = cur
            tr_pr = cur.find("w:trPr", ns)
            if tr_pr is not None:
                d = _shd_is_dark(tr_pr.find("w:shd", ns))
                if d is not None:
                    return d
        elif cur.tag == q("tbl"):
            tbl_pr = cur.find("w:tblPr", ns)
            if tbl_pr is not None:
                d = _shd_is_dark(tbl_pr.find("w:shd", ns))
                if d is not None:
                    return d
                ts = tbl_pr.find("w:tblStyle", ns)
                if ts is not None:
                    tinfo = tblstyle_dark.get(ts.attrib.get(q("val")) or "")
                    if tinfo:
                        is_first_row = row_el is not None and row_el is cur.find("w:tr", ns)
                        if is_first_row and "firstRow" in tinfo:
                            return tinfo["firstRow"]
                        if "wholeTable" in tinfo:
                            return tinfo["wholeTable"]
        cur = parent.get(cur)
    return _shape_ancestor_has_dark_fill(run, parent)


def _docx_hidden_run_severity(text: str) -> str:
    """Severity for a joined contiguous hidden run sequence in a DOCX paragraph."""
    if has_injection_signal(text) or _has_instruction_wording(text):
        return "high"
    if len(text.strip()) <= 1:
        return "low"
    return _hidden_severity(text)


def scan_docx(path: Path) -> list[Finding]:
    """Inspect DOCX XML for hidden/white/tiny/deleted runs, field codes, alt text, comments, and metadata."""
    findings: list[Finding] = []
    file_str = str(path)
    ns = {"w": W_NS}
    hidden_tags = ("vanish", "specVanish", "webHidden")
    extracted_parts: list[str] = []

    def q(tag: str) -> str:
        return f"{{{W_NS}}}{tag}"

    with open_zip(path) as zf:
        names = zf.namelist()
        extracted_parts.extend(_scan_core_properties(zf, file_str, findings))
        _scan_ooxml_extras(zf, file_str, findings, extracted_parts)
        vanish_styles, rstyle_dark, pstyle_dark, tblstyle_dark = _load_docx_style_shading(zf)

        members = [n for n in sorted(names) if re.match(r"^word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$", n)]
        for member in members:
            root = ET.fromstring(zread(zf, member))
            parent = {child: par for par in root.iter() for child in par}

            for run in root.iter(q("r")):
                deleted = "".join(t.text or "" for t in run.iter(q("delText")))
                instr = "".join(t.text or "" for t in run.iter(q("instrText")))
                if deleted.strip():
                    extracted_parts.append(deleted)
                    hits = has_injection_signal(deleted)
                    if hits or _is_prose_like(deleted):
                        findings.append(
                            Finding(
                                file=file_str,
                                channel="docx_deleted_text",
                                severity="high" if hits else "medium",
                                location=member,
                                detail=f"Tracked-change deleted text ({', '.join(hits)})" if hits else "Tracked-change deleted text still stored in the file",
                                snippet=clip(deleted),
                            )
                        )
                if instr.strip():
                    extracted_parts.append(instr)
                    hits = has_injection_signal(instr)
                    if hits:
                        findings.append(
                            Finding(file=file_str, channel="docx_field_code", severity="high", location=member, detail=f"Field code text ({', '.join(hits)})", snippet=clip(instr))
                        )

            # Group contiguous hidden runs per paragraph so split 1-char runs are joined and single 1-char marks stay LOW.
            for para in root.iter(q("p")):
                bufs: dict[str, tuple[list[str], str]] = {}

                def flush(ch: str) -> None:
                    if ch not in bufs:
                        return
                    parts, detail = bufs.pop(ch)
                    joined = "".join(parts)
                    if joined.strip():
                        findings.append(
                            Finding(
                                file=file_str,
                                channel=ch,
                                severity=_docx_hidden_run_severity(joined),
                                location=member,
                                detail=detail,
                                snippet=clip(joined),
                            )
                        )

                for run in para.iter(q("r")):
                    text = "".join(t.text or "" for t in run.iter(q("t")))
                    if not text.strip():
                        for ch in list(bufs):
                            if len(text) == 0:
                                flush(ch)
                            else:
                                bufs[ch][0].append(text)
                        continue
                    extracted_parts.append(text)
                    rpr = run.find("w:rPr", ns)
                    active: dict[str, str] = {}
                    if rpr is not None:
                        rstyle = rpr.find("w:rStyle", ns)
                        styled_hidden = rstyle is not None and rstyle.attrib.get(q("val")) in vanish_styles
                        if styled_hidden or any(_ooxml_on(rpr.find(f"w:{t}", ns)) for t in hidden_tags):
                            active["docx_vanish"] = "Hidden (w:vanish) text run"
                        color_el = rpr.find("w:color", ns)
                        if color_el is not None:
                            val = (color_el.attrib.get(q("val")) or "").upper()
                            if val in WHITE_HEX:
                                dark_bg = _docx_run_has_dark_bg(run, parent, rstyle_dark, pstyle_dark, tblstyle_dark)
                                if not dark_bg or has_injection_signal(text) or _has_instruction_wording(text):
                                    active["docx_white_text"] = f"White text run (#{val})"
                        sz_el = rpr.find("w:sz", ns)
                        if sz_el is not None:
                            try:
                                half_pts = float(sz_el.attrib.get(q("val"), "20"))
                                if half_pts <= 5.0 and any(ch.isalpha() for ch in text):
                                    active["docx_tiny_text"] = f"Tiny text run ({half_pts/2:.1f} pt)"
                            except ValueError:
                                pass
                    for ch in list(bufs):
                        if ch not in active:
                            flush(ch)
                    for ch, detail in active.items():
                        if ch in bufs:
                            bufs[ch][0].append(text)
                        else:
                            bufs[ch] = ([text], detail)
                for ch in list(bufs):
                    flush(ch)

            # Fallback for runs outside <w:p> (rare XML structures).
            in_para = {id(r) for p in root.iter(q("p")) for r in p.iter(q("r"))}
            for run in root.iter(q("r")):
                if id(run) in in_para:
                    continue
                text = "".join(t.text or "" for t in run.iter(q("t")))
                if not text.strip():
                    continue
                extracted_parts.append(text)
                rpr = run.find("w:rPr", ns)
                if rpr is None:
                    continue
                rstyle = rpr.find("w:rStyle", ns)
                if (rstyle is not None and rstyle.attrib.get(q("val")) in vanish_styles) or any(_ooxml_on(rpr.find(f"w:{t}", ns)) for t in hidden_tags):
                    findings.append(Finding(file=file_str, channel="docx_vanish", severity=_docx_hidden_run_severity(text), location=member, detail="Hidden (w:vanish) text run", snippet=clip(text)))

            for el in root.iter():
                if el.tag.endswith("}docPr"):
                    for key in ("descr", "title"):
                        val = (el.attrib.get(key) or "").strip()
                        if not val:
                            continue
                        extracted_parts.append(val)
                        hits = has_injection_signal(val)
                        if hits or len(val) > 300:
                            findings.append(
                                Finding(
                                    file=file_str,
                                    channel="docx_alt_text",
                                    severity="high" if hits else "medium",
                                    location=f"{member}:{key}",
                                    detail=f"Suspicious picture/shape alt text ({', '.join(hits)})" if hits else f"Long alt text ({len(val)} chars)",
                                    snippet=clip(val),
                                )
                            )

        if "word/comments.xml" in names:
            croot = ET.fromstring(zread(zf, "word/comments.xml"))
            for c in croot.findall(".//w:comment", ns):
                ctext = "".join(t.text or "" for t in c.findall(".//w:t", ns)).strip()
                if ctext:
                    extracted_parts.append(ctext)
                    hits = has_injection_signal(ctext)
                    findings.append(
                        Finding(file=file_str, channel="docx_comment", severity="high" if hits else "low", location="word/comments.xml", detail="DOCX comment", snippet=clip(ctext))
                    )

    findings.extend(scan_text_obfuscation("\n".join(extracted_parts), file_str, "docx_text"))
    return findings


def _pptx_has_dark_bg(root: ET.Element) -> bool:
    for bg in root.iter(f"{{{P_NS}}}bg"):
        for clr in bg.iter(f"{{{A_NS}}}srgbClr"):
            lum = _luminance_hex(clr.attrib.get("val", ""))
            if lum is not None and lum < 0.5:
                return True
    return False


def _pptx_has_dark_fill(root: ET.Element) -> bool:
    for sp_pr in root.iter(f"{{{P_NS}}}spPr"):
        for clr in sp_pr.findall(f"{{{A_NS}}}solidFill/{{{A_NS}}}srgbClr"):
            lum = _luminance_hex(clr.attrib.get("val", ""))
            if lum is not None and lum < 0.5:
                return True
    return False


def scan_pptx(path: Path) -> list[Finding]:
    """Inspect PPTX slides, hidden/off-slide shapes, alt text, notes, comments, and metadata."""
    findings: list[Finding] = []
    file_str = str(path)
    ns = {"a": A_NS, "p": P_NS}
    extracted_parts: list[str] = []

    with open_zip(path) as zf:
        names = sorted(zf.namelist())
        extracted_parts.extend(_scan_core_properties(zf, file_str, findings))
        _scan_ooxml_extras(zf, file_str, findings, extracted_parts)

        slide_w = slide_h = None
        if "ppt/presentation.xml" in names:
            sz = ET.fromstring(zread(zf, "ppt/presentation.xml")).find("p:sldSz", ns)
            if sz is not None:
                try:
                    slide_w, slide_h = int(sz.attrib["cx"]), int(sz.attrib["cy"])
                except (KeyError, ValueError):
                    pass

        deck_dark = False
        for member in names:
            if re.match(r"^ppt/(slideMasters|slideLayouts)/[^/]+\.xml$", member):
                mroot = ET.fromstring(zread(zf, member))
                deck_dark = deck_dark or _pptx_has_dark_bg(mroot)
                extracted_parts.extend(t.text.strip() for t in mroot.iter(f"{{{A_NS}}}t") if t.text and t.text.strip())

        for member in names:
            if re.match(r"^ppt/slides/slide\d+\.xml$", member):
                root = ET.fromstring(zread(zf, member))
                slide_hidden = root.attrib.get("show") == "0"
                slide_dark = deck_dark or _pptx_has_dark_bg(root) or _pptx_has_dark_fill(root)
                slide_texts: list[str] = []

                for run in root.findall(".//a:r", ns):
                    text = "".join(t.text or "" for t in run.findall(".//a:t", ns))
                    if not text.strip():
                        continue
                    slide_texts.append(text)
                    extracted_parts.append(text)
                    rpr = run.find("a:rPr", ns)
                    if rpr is None:
                        continue
                    sz_attr = rpr.attrib.get("sz")
                    if sz_attr:
                        try:
                            if float(sz_attr) <= 250.0 and any(ch.isalpha() for ch in text):
                                findings.append(
                                    Finding(file=file_str, channel="pptx_tiny_text", severity=_hidden_severity(text), location=member, detail=f"Tiny slide text ({float(sz_attr)/100:.2f} pt)", snippet=clip(text))
                                )
                        except ValueError:
                            pass
                    for clr in rpr.findall(".//a:srgbClr", ns):
                        val = (clr.attrib.get("val") or "").upper()
                        if val in WHITE_HEX:
                            # White text on a dark theme is normal, so only injection signals stay HIGH there.
                            sev = "high" if has_injection_signal(text) else ("medium" if slide_dark else _hidden_severity(text))
                            findings.append(
                                Finding(file=file_str, channel="pptx_white_text", severity=sev, location=member, detail=f"White slide text (#{val})", snippet=clip(text))
                            )

                parent = {child: par for par in root.iter() for child in par}
                for cnv in root.iter(f"{{{P_NS}}}cNvPr"):
                    nv = parent.get(cnv)
                    shape = parent.get(nv) if nv is not None else None
                    if shape is None:
                        continue
                    shape_text = " ".join(t.text.strip() for t in shape.iter(f"{{{A_NS}}}t") if t.text and t.text.strip())
                    if cnv.attrib.get("hidden") in {"1", "true"} and shape_text:
                        hits = has_injection_signal(shape_text)
                        findings.append(
                            Finding(
                                file=file_str,
                                channel="pptx_hidden_shape",
                                severity="high" if hits or _is_prose_like(shape_text) else "medium",
                                location=member,
                                detail="Shape hidden in the selection pane but still contains text",
                                snippet=clip(shape_text),
                            )
                        )
                    for key in ("descr", "title"):
                        val = (cnv.attrib.get(key) or "").strip()
                        if val:
                            extracted_parts.append(val)
                            hits = has_injection_signal(val)
                            if hits or len(val) > 300:
                                findings.append(
                                    Finding(
                                        file=file_str,
                                        channel="pptx_alt_text",
                                        severity="high" if hits else "medium",
                                        location=f"{member}:{key}",
                                        detail=f"Suspicious shape alt text ({', '.join(hits)})" if hits else f"Long alt text ({len(val)} chars)",
                                        snippet=clip(val),
                                    )
                                )
                    parent_of_shape = parent.get(shape)
                    if slide_w and slide_h and shape_text and parent_of_shape is not None and parent_of_shape.tag == f"{{{P_NS}}}spTree":
                        xfrm = shape.find("p:spPr/a:xfrm", ns)
                        off = xfrm.find("a:off", ns) if xfrm is not None else None
                        ext = xfrm.find("a:ext", ns) if xfrm is not None else None
                        if off is not None and ext is not None:
                            try:
                                x, y = int(off.attrib["x"]), int(off.attrib["y"])
                                cx, cy = int(ext.attrib["cx"]), int(ext.attrib["cy"])
                            except (KeyError, ValueError):
                                continue
                            if x + cx <= 0 or x >= slide_w or y + cy <= 0 or y >= slide_h:
                                findings.append(
                                    Finding(file=file_str, channel="pptx_offslide_text", severity=_hidden_severity(shape_text), location=member, detail="Text placed fully outside the visible slide area", snippet=clip(shape_text))
                                )

                if slide_hidden and slide_texts:
                    joined = " ".join(slide_texts)
                    findings.append(
                        Finding(file=file_str, channel="pptx_hidden_slide", severity="high" if has_injection_signal(joined) else "medium", location=member, detail="Hidden slide (show=0) containing text", snippet=clip(joined))
                    )

            elif re.match(r"^ppt/notesSlides/notesSlide\d+\.xml$", member):
                root = ET.fromstring(zread(zf, member))
                notes = " ".join(t.text.strip() for t in root.findall(".//a:t", ns) if t.text and t.text.strip())
                if notes:
                    extracted_parts.append(notes)
                    hits = has_injection_signal(notes)
                    if hits:
                        findings.append(
                            Finding(file=file_str, channel="pptx_speaker_note", severity="high", location=member, detail=f"Speaker note injection ({', '.join(hits)})", snippet=clip(notes))
                        )

            elif re.match(r"^ppt/comments/[^/]+\.xml$", member):
                root = ET.fromstring(zread(zf, member))
                for c in root.iter():
                    if not (c.tag.endswith("}text") or c.tag.endswith("}t")):
                        continue
                    ctext = (c.text or "").strip()
                    if ctext:
                        extracted_parts.append(ctext)
                        hits = has_injection_signal(ctext)
                        findings.append(
                            Finding(file=file_str, channel="pptx_comment", severity="high" if hits else "low", location=member, detail="Slide comment", snippet=clip(ctext))
                        )

    findings.extend(scan_text_obfuscation("\n".join(extracted_parts), file_str, "pptx_text"))
    return findings


def _col_index(ref: str) -> int:
    match = re.match(r"([A-Za-z]+)", ref or "")
    n = 0
    for ch in (match.group(1).upper() if match else ""):
        n = n * 26 + ord(ch) - 64
    return n


def _xlsx_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zread(zf, "xl/sharedStrings.xml"))
    return ["".join(t.text or "" for t in si.iter(f"{{{S_NS}}}t")) for si in root.findall(f"{{{S_NS}}}si")]


def _xlsx_cell_text(cell: ET.Element, shared: list[str]) -> str:
    kind = cell.attrib.get("t")
    if kind == "s":
        v = cell.find(f"{{{S_NS}}}v")
        try:
            return shared[int((v.text or "").strip())] if v is not None else ""
        except (ValueError, IndexError):
            return ""
    if kind == "inlineStr":
        return "".join(t.text or "" for t in cell.iter(f"{{{S_NS}}}t"))
    if kind == "str":
        v = cell.find(f"{{{S_NS}}}v")
        return (v.text or "") if v is not None else ""
    return ""


def _xlsx_sheets(zf: zipfile.ZipFile) -> list[dict[str, str]]:
    """Sheets with name, state and member path, resolved through workbook relationships."""
    names = zf.namelist()
    if "xl/workbook.xml" not in names:
        return []
    targets: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in names:
        for rel in ET.fromstring(zread(zf, "xl/_rels/workbook.xml.rels")):
            rid, target = rel.attrib.get("Id", ""), rel.attrib.get("Target", "")
            targets[rid] = target.lstrip("/") if target.startswith("/") else f"xl/{target}"
    sheets: list[dict[str, str]] = []
    for idx, el in enumerate(ET.fromstring(zread(zf, "xl/workbook.xml")).iter(f"{{{S_NS}}}sheet"), start=1):
        member = targets.get(el.attrib.get(f"{{{R_NS}}}id", ""), f"xl/worksheets/sheet{idx}.xml")
        sheets.append({"name": el.attrib.get("name", "<unnamed>"), "state": el.attrib.get("state", "visible"), "member": member})
    return sheets


def scan_xlsx(path: Path) -> list[Finding]:
    """Inspect XLSX hidden sheets/rows/columns, comments, drawings, validation messages, and metadata."""
    findings: list[Finding] = []
    file_str = str(path)
    extracted_parts: list[str] = []

    with open_zip(path) as zf:
        names = sorted(zf.namelist())
        extracted_parts.extend(_scan_core_properties(zf, file_str, findings))
        _scan_ooxml_extras(zf, file_str, findings, extracted_parts)
        shared = _xlsx_shared_strings(zf)
        extracted_parts.extend(s.strip() for s in shared if s.strip())

        for sheet in _xlsx_sheets(zf):
            if sheet["member"] not in names:
                continue
            root = ET.fromstring(zread(zf, sheet["member"]))
            hidden_cols: list[tuple[int, int]] = []
            for col in root.iter(f"{{{S_NS}}}col"):
                if col.attrib.get("hidden") in {"1", "true"}:
                    try:
                        hidden_cols.append((int(col.attrib.get("min", "0")), int(col.attrib.get("max", "0"))))
                    except ValueError:
                        pass
            buckets: dict[str, list[str]] = {"sheet": [], "row": [], "col": []}
            for row in root.iter(f"{{{S_NS}}}row"):
                row_hidden = row.attrib.get("hidden") in {"1", "true"}
                for cell in row.findall(f"{{{S_NS}}}c"):
                    text = _xlsx_cell_text(cell, shared).strip()
                    if not text:
                        continue
                    extracted_parts.append(text)
                    idx = _col_index(cell.attrib.get("r", ""))
                    if sheet["state"] in {"hidden", "veryHidden"}:
                        buckets["sheet"].append(text)
                    elif row_hidden:
                        buckets["row"].append(text)
                    elif any(lo <= idx <= hi for lo, hi in hidden_cols):
                        buckets["col"].append(text)

            if sheet["state"] in {"hidden", "veryHidden"}:
                joined = " ".join(buckets["sheet"])
                hits = has_injection_signal(joined)
                findings.append(
                    Finding(
                        file=file_str,
                        channel="xlsx_hidden_sheet",
                        severity="high" if hits else "medium",
                        location=sheet["member"],
                        detail=f"Spreadsheet has {sheet['state']} sheet '{sheet['name']}'" + (f" with injection text ({', '.join(hits)})" if hits else ""),
                        snippet=clip(joined or sheet["name"]),
                    )
                )
            for kind, label in (("row", "xlsx_hidden_row"), ("col", "xlsx_hidden_col")):
                joined = " ".join(buckets[kind])
                if joined:
                    hits = has_injection_signal(joined)
                    findings.append(
                        Finding(
                            file=file_str,
                            channel=label,
                            severity="high" if hits else "medium",
                            location=f"{sheet['member']} ({sheet['name']})",
                            detail=f"Text in hidden {kind}s" + (f" ({', '.join(hits)})" if hits else ""),
                            snippet=clip(joined),
                        )
                    )
            for dv in root.iter(f"{{{S_NS}}}dataValidation"):
                for key in ("prompt", "promptTitle", "error", "errorTitle"):
                    val = (dv.attrib.get(key) or "").strip()
                    if val:
                        extracted_parts.append(val)
                        hits = has_injection_signal(val)
                        if hits or len(val) > 300:
                            findings.append(
                                Finding(
                                    file=file_str,
                                    channel="xlsx_validation_message",
                                    severity="high" if hits else "medium",
                                    location=f"{sheet['member']}:{key}",
                                    detail=f"Suspicious data-validation message ({', '.join(hits)})" if hits else f"Long validation message ({len(val)} chars)",
                                    snippet=clip(val),
                                )
                            )

        for member in names:
            if re.match(r"^xl/(comments\d*|threadedComments/threadedComment\d+)\.xml$", member):
                croot = ET.fromstring(zread(zf, member))
                for el in croot.iter():
                    if (el.tag.endswith("}t") or el.tag.endswith("}text")) and el.text and el.text.strip():
                        ctext = el.text.strip()
                        extracted_parts.append(ctext)
                        hits = has_injection_signal(ctext)
                        if hits:
                            findings.append(
                                Finding(file=file_str, channel="xlsx_comment", severity="high", location=member, detail=f"Cell comment injection ({', '.join(hits)})", snippet=clip(ctext))
                            )
            elif re.match(r"^xl/drawings/drawing\d+\.xml$", member):
                droot = ET.fromstring(zread(zf, member))
                extracted_parts.extend(t.text.strip() for t in droot.iter(f"{{{A_NS}}}t") if t.text and t.text.strip())

    findings.extend(scan_text_obfuscation("\n".join(extracted_parts), file_str, "xlsx_text"))
    return findings


def _inflate_png_text(data: bytes) -> bytes | None:
    """Inflate a PNG text chunk. Damaged data gives None; a chunk that inflates past the cap raises (fail closed)."""
    import limits

    try:
        out = zlib.decompressobj().decompress(data, limits.MAX_PNG_TEXT_BYTES + 1)
    except zlib.error:
        return None
    if len(out) > limits.MAX_PNG_TEXT_BYTES:
        raise ResourceLimitError(f"PNG text chunk inflates to more than {limits.MAX_PNG_TEXT_BYTES // 1024} KB")
    return out


def _extract_png_text_chunks(data: bytes) -> list[tuple[str, str]]:
    """Extract PNG tEXt, zTXt, and iTXt metadata entries without Pillow."""
    results: list[tuple[str, str]] = []
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return results
    pos = 8
    total = len(data)
    while pos + 12 <= total:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_end = pos + 8 + length
        if chunk_end + 4 > total:
            break
        payload = data[pos + 8 : chunk_end]
        if ctype == b"tEXt" and b"\x00" in payload:
            key, val = payload.split(b"\x00", 1)
            results.append((f"png:{key.decode('latin1', 'replace')}", val.decode("utf-8", "replace")))
        elif ctype == b"zTXt" and b"\x00" in payload:
            key, rest = payload.split(b"\x00", 1)
            if len(rest) >= 2 and rest[0] == 0:
                val_bytes = _inflate_png_text(rest[1:])
                if val_bytes is not None:
                    results.append((f"png:{key.decode('latin1', 'replace')}", val_bytes.decode("utf-8", "replace")))
        elif ctype == b"iTXt" and b"\x00" in payload:
            parts = payload.split(b"\x00", 4)
            if len(parts) == 5:
                key, flags_raw, _, _, text_raw = parts
                val_bytes = text_raw
                if flags_raw[:1] == b"\x01":
                    val_bytes = _inflate_png_text(text_raw) or b""
                if val_bytes:
                    results.append((f"png:{key.decode('utf-8', 'replace')}", val_bytes.decode("utf-8", "replace")))
        pos = chunk_end + 4
    return results


def _extract_jpeg_text_segments(data: bytes) -> list[tuple[str, str]]:
    """Extract JPEG COM and APP1 (EXIF/XMP) strings."""
    results: list[tuple[str, str]] = []
    if not data.startswith(b"\xff\xd8"):
        return results
    pos = 2
    total = len(data)
    while pos + 4 <= total:
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        pos += 2
        if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xDA or pos + 2 > total:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > total:
            break
        payload = data[pos + 2 : pos + seg_len]
        if marker == 0xFE:
            results.append(("jpeg:COM", payload.decode("utf-8", "replace")))
        elif marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
            results.append(("jpeg:XMP", payload.split(b"\x00", 1)[1].decode("utf-8", "replace")))
        elif 0xE0 <= marker <= 0xEF:
            ascii_runs = re.findall(rb"[ -~]{12,}", payload)
            if ascii_runs:
                joined = "\n".join(r.decode("ascii", "replace") for r in ascii_runs)
                results.append((f"jpeg:APP{marker - 0xE0}", joined))
        pos += seg_len
    return results


def scan_image_metadata(path: Path) -> list[Finding]:
    """Inspect image chunks, EXIF/COM segments, and embedded XMP for hidden instructions."""
    findings: list[Finding] = []
    file_str = str(path)
    data = read_bytes(path)
    entries: list[tuple[str, str]] = []

    suffix = path.suffix.lower()
    if suffix == ".png":
        entries.extend(_extract_png_text_chunks(data))
    elif suffix in {".jpg", ".jpeg"}:
        entries.extend(_extract_jpeg_text_segments(data))

    for idx, packet in enumerate(xmp_packets(data), start=1):
        entries.append((f"xmp:{idx}", packet.decode("utf-8", "replace")))

    trailing = b""
    if suffix == ".png":
        end = data.rfind(b"IEND")
        trailing = data[end + 8 :] if end != -1 else b""
    elif suffix in {".jpg", ".jpeg"}:
        end = data.rfind(b"\xff\xd9")
        trailing = data[end + 2 :] if end != -1 else b""
    if len(trailing) > 16:
        runs = "\n".join(r.decode("ascii", "replace") for r in re.findall(rb"[ -~]{8,}", trailing))
        findings.append(
            Finding(file=file_str, channel="image_trailing_data", severity="high" if has_injection_signal(runs) else "medium", location="after image end", detail=f"{len(trailing)} bytes appended after the image data", snippet=clip(runs or "<binary>"))
        )
        findings.extend(scan_text_obfuscation(runs, file_str, "image:trailing"))
    if suffix not in {".png", ".jpg", ".jpeg"}:
        # GIF, WebP and TIFF have no dedicated parser here, so read their printable strings.
        strings = "\n".join(r.decode("ascii", "replace") for r in re.findall(rb"[ -~]{20,}", data))
        findings.extend(scan_text_obfuscation(strings, file_str, "image:strings"))

    for loc, text in entries:
        cleaned = text.strip()
        if not cleaned:
            continue
        findings.extend(scan_text_obfuscation(cleaned, file_str, loc))
        if len(cleaned) > 300 and not has_injection_signal(cleaned) and not loc.startswith("xmp:"):
            findings.append(
                Finding(
                    file=file_str,
                    channel="image_metadata",
                    severity="medium",
                    location=loc,
                    detail=f"Long embedded metadata text ({len(cleaned)} chars)",
                    snippet=clip(cleaned),
                )
            )

    return findings


def scan_text_file(path: Path) -> list[Finding]:
    """Inspect Markdown, code/config, or plain text for hidden comments and obfuscation."""
    findings: list[Finding] = []
    file_str = str(path)
    raw = read_text(path)

    suffix = path.suffix.lower()
    if suffix in {".xml", ".xhtml"}:
        for _start, _end, comment in html_comments(raw):
            body = comment.strip()
            if body:
                hits = has_injection_signal(body)
                if hits or len(body) >= 20:
                    findings.append(
                        Finding(file=file_str, channel="xml_comment", severity="high" if hits else "low", location="xml", detail="XML comment", snippet=clip(body))
                    )
    if suffix == ".rtf":
        for m in re.finditer(r"\{\\v(?![a-z])[^{}]*?\s([^{}]+)\}", raw):
            body = m.group(1).strip()
            if body:
                hits = has_injection_signal(body)
                findings.append(
                    Finding(file=file_str, channel="rtf_hidden", severity="high" if hits or _is_prose_like(body) else "medium", location="rtf", detail="RTF hidden-text group (\\v)", snippet=clip(body))
                )
    if suffix == ".tex":
        tex_hits = [(m.start(), m.group(1)) for m in re.finditer(r"\\(?:textcolor\{white\}|color\{white\})\{([^{}]+)\}", raw)]
        tex_hits += [(start, inner) for start, _end, inner in tex_iffalse_blocks(raw)]
        for _pos, hidden in sorted(tex_hits, key=lambda hit: hit[0]):
            body = hidden.strip()
            if body:
                hits = has_injection_signal(body)
                findings.append(
                    Finding(file=file_str, channel="tex_hidden", severity="high" if hits or _is_prose_like(body) else "medium", location="tex", detail="LaTeX white text or \\iffalse block", snippet=clip(body))
                )

    if suffix in {".md", ".markdown"}:
        findings.extend(_scan_embedded_html(raw, file_str))
        for _start, _end, comment in html_comments(raw):
            body = comment.strip()
            if body:
                hits = has_injection_signal(body)
                if hits or len(body) >= 20:
                    findings.append(
                        Finding(file=file_str, channel="md_html_comment", severity="high" if hits else "low", location="markdown", detail="HTML comment in Markdown", snippet=clip(body))
                    )
        for _start, _end, comment in md_ref_comments(raw):
            body = comment.strip()
            if body:
                hits = has_injection_signal(body)
                findings.append(
                    Finding(file=file_str, channel="md_ref_comment", severity="high" if hits else "medium", location="markdown", detail="Hidden Markdown reference comment [//]: # (...)", snippet=clip(body))
                )

    findings.extend(scan_text_obfuscation(raw, file_str, "text"))
    return findings


def _scan_by_format(path: Path) -> list[Finding]:
    """Dispatch scanning based on file extension."""
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return scan_pdf(path)
    if suffix in {".html", ".htm", ".xhtml"}:
        return scan_html(path)
    if suffix == ".svg":
        return scan_svg(path)
    if suffix == ".docx":
        return scan_docx(path)
    if suffix == ".pptx":
        return scan_pptx(path)
    if suffix == ".xlsx":
        return scan_xlsx(path)
    if suffix in IMAGE_EXTS:
        return scan_image_metadata(path)
    return scan_text_file(path)


def scan_path(path: Path) -> list[Finding]:
    """Scan a file. Injection-like sentences that sit in text a human can actually see become `suspect`.

    Hidden text is a deliberate concealment and stays HIGH. A sentence that appears in the visible
    extraction of the file is something the reader can see and judge, so it gets its own, lower tier.
    If visibility cannot be established the finding keeps its original severity.
    """
    findings = _scan_by_format(path)
    candidates = [f for f in findings if f.channel == "injection_pattern" and f.severity in {"high", "medium"}]
    if not candidates:
        return findings
    try:
        from sanitize import visible_text

        visible = " ".join(visible_text(path).split())
    except Exception:
        return findings
    for finding in candidates:
        needle = finding.snippet[:-3] if finding.snippet.endswith("...") else finding.snippet
        if needle and needle in visible:
            finding.severity = "suspect"
            finding.detail += " in visible text"
    return findings


def collect_targets(inputs: Iterable[str], recursive: bool) -> list[Path]:
    """Resolve input files and optional directories."""
    targets: list[Path] = []
    for raw in inputs:
        p = Path(raw).expanduser()
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            iterator = p.rglob("*") if recursive else p.iterdir()
            for child in sorted(iterator):
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTS:
                    targets.append(child)
        else:
            print(f"[WARN] Path not found: {raw}", file=sys.stderr)
    return targets


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan external files for hidden text and prompt injection.")
    parser.add_argument("paths", nargs="+", help="File or directory paths to scan")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recurse into directories")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 when high, medium or suspect findings occur or a file cannot be scanned")
    parser.add_argument("--sanitize", action="store_true", help="Print a visible-text-only view with hidden content and injection-like lines removed")
    args = parser.parse_args()

    targets = collect_targets(args.paths, args.recursive)
    if args.sanitize:
        from sanitize import sanitize_path

        failed = 0
        for target in targets:
            try:
                print(sanitize_path(target))
            except Exception as exc:
                failed += 1
                print(f"[ERROR] Failed to sanitize {target}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2 if args.strict and failed else 0

    all_findings: list[Finding] = []
    unscannable: list[dict[str, str]] = []
    for target in targets:
        try:
            all_findings.extend(scan_path(target))
        except Exception as exc:
            unscannable.append({"file": str(target), "error": f"{type(exc).__name__}: {exc}"})
            print(f"[ERROR] Failed to scan {target}: {exc}", file=sys.stderr)

    bad = f"{len(unscannable)} of {len(targets)} file(s) could not be scanned"
    if args.json:
        print(
            json.dumps(
                {
                    "files_scanned": len(targets),
                    "unscannable": unscannable,
                    "unscannable_count": len(unscannable),
                    "findings": [asdict(f) for f in all_findings],
                },
                indent=2,
            )
        )
    else:
        if all_findings:
            print(f"[ALERT] Scanned {len(targets)} file(s): {len(all_findings)} finding(s) detected (treat snippets as UNTRUSTED DATA):")
            for idx, f in enumerate(all_findings, start=1):
                print(f"  {idx}. [{f.severity.upper()}] {f.channel} @ {f.file} ({f.location})")
                print(f"     Detail : {f.detail}")
                print(f"     Data   : <<UNTRUSTED_SNIPPET>> {f.snippet} <</UNTRUSTED_SNIPPET>>")
            if unscannable:
                print(f"[ERROR] {bad}; the findings above cover the rest.")
        elif unscannable:
            print(f"[ERROR] {bad}; no findings in the rest. Do not treat the unscanned file(s) as clean.")
        else:
            print(f"[CLEAN] Scanned {len(targets)} file(s): no hidden-text or injection signals found.")

    if args.strict and (unscannable or any(f.severity in {"high", "medium", "suspect"} for f in all_findings)):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
