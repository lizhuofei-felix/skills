#!/usr/bin/env python3
"""PDF extraction for prompt-guard, built on pdfminer.six (MIT) and pypdf (BSD-3-Clause).

The scanner needs two kinds of facts about a PDF:

* what is drawn on each page: text with its size, colour, transparency and position, and the
  filled shapes that can sit behind text (pdfminer.six reads the content streams), and
* what the file carries outside the page content: Info and XMP metadata, outline titles,
  attachments, optional-content layers, annotations and form fields (pypdf reads the objects).

`load_pdf` returns both as plain dataclasses so `scan.py` and `sanitize.py` do not depend on
either library. Coordinates are page space after rotation, with the origin at the lower left
corner of the media box (this is how pdfminer reports them). Every rectangle in this module
uses the same space, so rectangles can be compared directly.
"""

from __future__ import annotations

import copy
import io
import logging
import math
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from limits import check_file_size
from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LAParams, LTAnno, LTChar, LTContainer, LTTextLine
from pdfminer.pdfinterp import PDFGraphicState, PDFPageInterpreter, PDFResourceManager
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfcolor import PDFColorSpace
from pdfminer.pdftypes import PDFObjRef, PDFStream, dict_value, list_value, resolve1
from pdfminer.psparser import literal_name
from pdfminer.utils import apply_matrix_pt, mult_matrix
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject

for _name in ("pdfminer", "pypdf"):
    logging.getLogger(_name).setLevel(logging.ERROR)  # the parsers log every repair they make; the scan result is what matters

Rect = tuple[float, float, float, float]

MATRIX_IDENTITY = (1, 0, 0, 1, 0, 0)
# Annotation flag bits (PDF 32000-1, table 165): Hidden and NoView mean the annotation is not drawn.
ANNOT_HIDDEN = 1 << 1
ANNOT_NO_VIEW = 1 << 5
# Text rendering modes that paint nothing: 3 = invisible, 7 = clip only.
INVISIBLE_RENDER_MODES = {3, 7}
STROKE_ONLY_RENDER_MODES = {1, 5}


class PdfUnreadable(Exception):
    """The file cannot be read completely, so nothing it shows or hides can be vouched for."""


# ----------------------------------------------------------------------------- data model


@dataclass
class Span:
    """A run of characters that share size, colour, transparency and font."""

    text: str
    size: float
    rgb: tuple[int, int, int] | None  # None when the colour space cannot be converted (patterns, Lab, indexed)
    alpha: int  # 0 to 255; 0 also stands for text that is never painted (render mode 3 or 7)
    bbox: Rect
    layer_hidden: bool = False  # drawn inside an optional-content layer that is switched off


@dataclass
class Annotation:
    subtype: str
    title: str
    subject: str
    contents: str


@dataclass
class PageData:
    index: int
    cropbox: Rect
    lines: list[list[Span]] = field(default_factory=list)
    dark_rects: list[Rect] = field(default_factory=list)
    annotations: list[Annotation] = field(default_factory=list)
    widget_values: list[str] = field(default_factory=list)


@dataclass
class Layer:
    name: str
    on: bool
    idnum: int | None = None


@dataclass
class PdfData:
    metadata: dict[str, str] = field(default_factory=dict)
    xmp: str = ""
    outline_titles: list[str] = field(default_factory=list)
    attachments: list[tuple[str, bytes]] = field(default_factory=list)
    layers: list[Layer] = field(default_factory=list)
    pages: list[PageData] = field(default_factory=list)


# ---------------------------------------------------------------------------- rectangles


def rects_intersect(a: Rect, b: Rect) -> bool:
    """True when the two rectangles overlap or touch. A rectangle with no extent never intersects."""
    if a[2] <= a[0] or a[3] <= a[1] or b[2] <= b[0] or b[3] <= b[1]:
        return False
    return a[0] <= b[2] and b[0] <= a[2] and a[1] <= b[3] and b[1] <= a[3]


def on_page(box: Rect, crop: Rect) -> bool:
    """True when a drawn box lies inside the visible area. A box with no extent (a zero-width glyph) is judged by its point."""
    if box[2] > box[0] and box[3] > box[1]:
        return rects_intersect(box, crop)
    return crop[0] <= box[0] <= crop[2] and crop[1] <= box[1] <= crop[3]


def rect_area(r: Rect) -> float:
    return max(r[2] - r[0], 0.0) * max(r[3] - r[1], 0.0)


def rect_overlap_area(a: Rect, b: Rect) -> float:
    return rect_area((max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])))


def _normalise(r: tuple[float, float, float, float]) -> Rect:
    return (min(r[0], r[2]), min(r[1], r[3]), max(r[0], r[2]), max(r[1], r[3]))


# ------------------------------------------------------------------------------- colours


def _byte(v: float) -> int:
    return int(round(min(max(v, 0.0), 1.0) * 255))


def _values_of(color: object) -> list[float] | None:
    if color is None or isinstance(color, str):
        return None
    if isinstance(color, tuple) and len(color) == 2 and isinstance(color[1], str):
        return None  # uncoloured pattern: (base colour, pattern name)
    try:
        return [float(v) for v in color] if isinstance(color, (tuple, list)) else [float(color)]
    except (TypeError, ValueError):
        return None


def _space_name(spec: object) -> str:
    spec = resolve1(spec)
    if isinstance(spec, list) and spec:
        spec = resolve1(spec[0])
    try:
        return literal_name(spec)
    except Exception:
        return str(spec) if isinstance(spec, str) else ""


def _lab_to_rgb(spec: list, values: list[float]) -> tuple[int, int, int] | None:
    """CIE Lab to sRGB relative to the space's own white point (enough to tell white from the rest)."""
    if len(values) != 3:
        return None
    params = resolve1(spec[1]) if len(spec) > 1 else {}
    white = [float(v) for v in resolve1(params.get("WhitePoint", [0.9505, 1.0, 1.089]))]
    lightness, a, b = values
    m = (lightness + 16.0) / 116.0

    def inverse(t: float) -> float:
        return t**3 if t >= 6 / 29 else (108 / 841) * (t - 4 / 29)

    x, y, z = white[0] * inverse(m + a / 500.0), white[1] * inverse(m), white[2] * inverse(m - b / 200.0)
    x, y, z = x / white[0] * 0.9505, y / white[1], z / white[2] * 1.089  # re-express relative to D65
    linear = (3.2406 * x - 1.5372 * y - 0.4986 * z, -0.9689 * x + 1.8758 * y + 0.0415 * z, 0.0557 * x - 0.2040 * y + 1.0570 * z)

    def gamma(c: float) -> float:
        c = min(max(c, 0.0), 1.0)
        return 12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055

    return tuple(_byte(gamma(c)) for c in linear)  # type: ignore[return-value]


def _tint_to_alternate(function: object, tint: list[float]) -> list[float] | None:
    """Evaluate the tint transform of a Separation or DeviceN space. Only exponential functions (type 2) are supported."""
    function = resolve1(function)
    attrs = function.attrs if isinstance(function, PDFStream) else function
    if not isinstance(attrs, dict) or resolve1(attrs.get("FunctionType")) != 2 or len(tint) != 1:
        return None
    c0 = [float(v) for v in resolve1(attrs.get("C0", [0.0]))]
    c1 = [float(v) for v in resolve1(attrs.get("C1", [1.0]))]
    exponent = float(resolve1(attrs.get("N", 1)))
    x = min(max(tint[0], 0.0), 1.0)
    return [a + (x**exponent) * (b - a) for a, b in zip(c0, c1, strict=False)]


def convert_color(spec: object, color: object, depth: int = 0) -> tuple[int, int, int] | None:
    """Best-effort sRGB for a colour given its colour-space description (a name or a PDF array). None means unknown.

    Gray, RGB and CMYK (device, Cal and ICC-based), Lab, Indexed palettes and Separation or DeviceN colours
    with an exponential tint transform are converted. CMYK uses the plain (1-c)(1-k) formula; on near-white
    colours it stays within a few levels of a colour-managed conversion, the only range the white-text check
    cares about. A Separation or DeviceN colour with no ink on every channel is paper white even when its
    transform cannot be evaluated. Patterns are not converted.
    """
    values = _values_of(color)
    if values is None or depth > 3:
        return None
    spec = resolve1(spec)
    name = _space_name(spec)
    values = [min(max(v, 0.0), 1.0) if name != "Lab" else v for v in values]

    if name in {"DeviceGray", "CalGray"}:
        return (_byte(values[0]),) * 3 if len(values) == 1 else None
    if name in {"DeviceRGB", "CalRGB"}:
        return (_byte(values[0]), _byte(values[1]), _byte(values[2])) if len(values) == 3 else None
    if name == "DeviceCMYK":
        if len(values) != 4:
            return None
        c, m, y, k = values
        return (_byte((1 - c) * (1 - k)), _byte((1 - m) * (1 - k)), _byte((1 - y) * (1 - k)))
    if name == "ICCBased" and isinstance(spec, list) and len(spec) > 1:
        try:
            components = int(resolve1(stream_attrs(spec[1]).get("N")))
        except Exception:
            return None
        return convert_color({1: "DeviceGray", 3: "DeviceRGB", 4: "DeviceCMYK"}.get(components, ""), values, depth + 1)
    if name == "Lab" and isinstance(spec, list):
        return _lab_to_rgb(spec, values)
    if name == "Indexed" and isinstance(spec, list) and len(spec) >= 4 and len(values) == 1:
        base = resolve1(spec[1])
        base_name = _space_name(base)
        width = {"DeviceGray": 1, "CalGray": 1, "DeviceRGB": 3, "CalRGB": 3, "DeviceCMYK": 4}.get(base_name)
        if base_name == "ICCBased" and isinstance(base, list) and len(base) > 1:
            width = int(resolve1(stream_attrs(base[1]).get("N")))
        table = resolve1(spec[3])
        table = table.get_data() if isinstance(table, PDFStream) else table
        if width is None or not isinstance(table, (bytes, bytearray)):
            return None
        index = int(color[0] if isinstance(color, (tuple, list)) else color)  # type: ignore[index]
        entry = table[index * width : (index + 1) * width]
        if len(entry) != width:
            return None
        return convert_color(base, tuple(b / 255 for b in entry), depth + 1)
    if name in {"Separation", "DeviceN"} and isinstance(spec, list) and len(spec) >= 4:
        alternate = _tint_to_alternate(spec[3], values)
        if alternate is not None:
            return convert_color(spec[2], tuple(alternate), depth + 1)
        return (255, 255, 255) if values and all(v == 0.0 for v in values) else None
    if name in {"Separation", "DeviceN"}:
        return (255, 255, 255) if values and all(v == 0.0 for v in values) else None
    return None


def stream_attrs(obj: object) -> dict:
    obj = resolve1(obj)
    return obj.attrs if isinstance(obj, PDFStream) else dict_value(obj)


def to_rgb(space, color: object) -> tuple[int, int, int] | None:  # type: ignore[no-untyped-def]
    """sRGB for a pdfminer colour-space object and colour value, or None when it cannot be told."""
    spec = getattr(space, "spec", None)
    return convert_color(space.name if spec is None else spec, color)


class _Space(PDFColorSpace):
    """A colour space that remembers the array it was defined with, so its colours can be converted."""

    def __init__(self, name: str, ncomponents: int, spec: object) -> None:
        super().__init__(name, ncomponents)
        self.spec = spec


# ------------------------------------------------------------- pdfminer interpreter hooks


class _GraphicState(PDFGraphicState):
    """pdfminer's graphic state plus the fill alpha (`ca`) that pdfminer ignores."""

    def __init__(self) -> None:
        super().__init__()
        self.ca = 1.0  # fill alpha
        self.CA = 1.0  # stroke alpha

    def copy(self) -> _GraphicState:
        obj = _GraphicState()
        for name in ("linewidth", "linecap", "linejoin", "miterlimit", "dash", "intent", "flatness", "scolor", "scs", "ncolor", "ncs", "ca", "CA"):
            setattr(obj, name, getattr(self, name))
        return obj


class _Interpreter(PDFPageInterpreter):
    """Adds what the stock interpreter skips: ExtGState alpha, state inherited by form XObjects,
    the device matrix after a form XObject, and the appearance streams of annotations."""

    _inherited: _GraphicState | None = None
    _inherited_hidden: bool = False

    def _marked(self) -> list[bool]:
        if not hasattr(self, "_marked_stack"):
            self._marked_stack: list[bool] = []
        return self._marked_stack

    def _sync_layer(self) -> None:
        self.device.layer_hidden = self._inherited_hidden or any(self._marked())

    def _oc_hidden(self, ref: object) -> bool:
        """True when an /OC entry (a layer or a layer membership dictionary) is switched off."""
        states: dict[int, bool] = self.device.ocg_on
        obj = resolve1(ref)
        if not isinstance(obj, dict):
            return False
        if "OCGs" in obj:  # membership dictionary: shown while any member layer is on (default policy)
            members = resolve1(obj.get("OCGs"))
            members = members if isinstance(members, list) else [obj.get("OCGs")]
            flags = [states.get(m.objid, True) for m in members if isinstance(m, PDFObjRef)]
            return bool(flags) and not any(flags)
        return isinstance(ref, PDFObjRef) and not states.get(ref.objid, True)

    def render_contents(self, resources, streams, ctm=MATRIX_IDENTITY):  # type: ignore[no-untyped-def]
        self._marked().clear()
        self._sync_layer()
        super().render_contents(resources, streams, ctm=ctm)

    def do_BMC(self, tag):  # type: ignore[no-untyped-def]
        self._marked().append(False)

    def do_BDC(self, tag, props):  # type: ignore[no-untyped-def]
        hidden = False
        try:
            if literal_name(tag) == "OC":
                entry = props
                if not isinstance(props, (dict, PDFObjRef)):
                    entry = dict_value(self.resources.get("Properties", {})).get(literal_name(props))
                hidden = self._oc_hidden(entry)
        except Exception:
            hidden = False
        self._marked().append(hidden)
        self._sync_layer()

    def do_EMC(self):  # type: ignore[no-untyped-def]
        if self._marked():
            self._marked().pop()
        self._sync_layer()

    def init_resources(self, resources):  # type: ignore[no-untyped-def]
        super().init_resources(resources)
        try:
            for csid, spec in dict_value(resources.get("ColorSpace", {})).items():
                space = self.csmap.get(csid)
                if space is not None and not isinstance(space, _Space):
                    self.csmap[csid] = _Space(space.name, space.ncomponents, resolve1(spec))
        except Exception:
            pass  # an unreadable colour-space entry only means its colours cannot be converted

    def init_state(self, ctm):  # type: ignore[no-untyped-def]
        super().init_state(ctm)
        state = _GraphicState()
        if self._inherited is not None:
            for name in ("scolor", "scs", "ncolor", "ncs", "ca", "CA"):
                setattr(state, name, getattr(self._inherited, name))
        self.graphicstate = state

    def subinterp(self):  # type: ignore[no-untyped-def]
        interp = super().subinterp()
        interp._inherited = self.graphicstate.copy() if isinstance(self.graphicstate, _GraphicState) else None
        interp._inherited_hidden = self.device.layer_hidden
        return interp

    def do_gs(self, name):  # type: ignore[no-untyped-def]
        try:
            states = dict_value(self.resources.get("ExtGState", {}))
            params = dict_value(states.get(literal_name(name), {}))
            for key, attribute in (("ca", "ca"), ("CA", "CA")):
                alpha = resolve1(params.get(key))
                if isinstance(alpha, (int, float)):
                    setattr(self.graphicstate, attribute, min(max(float(alpha), 0.0), 1.0))
        except Exception:
            pass  # an unreadable ExtGState entry leaves the alpha unchanged

    def do_Do(self, xobjid_arg):  # type: ignore[no-untyped-def]
        outer = self.device.layer_hidden
        try:
            xobj = resolve1(self.xobjmap.get(literal_name(xobjid_arg)))
            attrs = xobj.attrs if isinstance(xobj, PDFStream) else xobj
            if isinstance(attrs, dict) and "OC" in attrs and self._oc_hidden(attrs["OC"]):
                self.device.layer_hidden = True  # a form that belongs to a switched-off layer is not drawn
        except Exception:
            pass
        super().do_Do(xobjid_arg)
        self.device.layer_hidden = outer
        self.device.set_ctm(self.ctm)  # pdfminer leaves the form's matrix on the device

    def process_page(self, page):  # type: ignore[no-untyped-def]
        ctm = _page_ctm(page)
        self.device.begin_page(page, ctm)
        self.render_contents(page.resources, page.contents, ctm=ctm)
        self._render_annotation_appearances(page, ctm)
        self.device.end_page(page)

    def _render_annotation_appearances(self, page, page_ctm) -> None:  # type: ignore[no-untyped-def]
        """Draw the normal appearance stream of every visible annotation, as a viewer would."""
        for index, raw in enumerate(resolve1(page.annots) or []):
            try:
                annot = dict_value(raw)
                flags = resolve1(annot.get("F"))
                if isinstance(flags, int) and flags & (ANNOT_HIDDEN | ANNOT_NO_VIEW):
                    continue
                if literal_name(annot.get("Subtype")) == "Popup":
                    continue
                appearance = resolve1(annot.get("AP"))
                normal = resolve1(appearance.get("N")) if isinstance(appearance, dict) else None
                if isinstance(normal, dict) and not isinstance(normal, PDFStream):
                    state = resolve1(annot.get("AS"))
                    normal = resolve1(normal.get(literal_name(state))) if state is not None else None
                if not isinstance(normal, PDFStream) or "BBox" not in normal:
                    continue
                self._draw_appearance(annot, normal, page, page_ctm, f"annot{index}")
            except Exception:
                continue  # a broken appearance stream must not hide the rest of the page

    def _draw_appearance(self, annot, stream, page, page_ctm, name) -> None:  # type: ignore[no-untyped-def]
        bbox = [float(v) for v in list_value(stream["BBox"])]
        matrix = tuple(float(v) for v in list_value(stream.get("Matrix", MATRIX_IDENTITY)))
        corners = [apply_matrix_pt(matrix, p) for p in ((bbox[0], bbox[1]), (bbox[2], bbox[1]), (bbox[2], bbox[3]), (bbox[0], bbox[3]))]
        tx0, ty0 = min(p[0] for p in corners), min(p[1] for p in corners)
        tx1, ty1 = max(p[0] for p in corners), max(p[1] for p in corners)
        rx0, ry0, rx1, ry1 = _normalise(tuple(float(v) for v in list_value(annot["Rect"])))  # type: ignore[arg-type]
        sx = (rx1 - rx0) / (tx1 - tx0) if tx1 > tx0 else 1.0
        sy = (ry1 - ry0) / (ty1 - ty0) if ty1 > ty0 else 1.0
        place = (sx, 0, 0, sy, rx0 - tx0 * sx, ry0 - ty0 * sy)
        resources = dict_value(stream.get("Resources")) if stream.get("Resources") else page.resources.copy()
        sub = self.subinterp()
        sub._inherited = None
        sub._inherited_hidden = "OC" in annot and self._oc_hidden(annot["OC"])
        self.device.begin_figure(name, tuple(bbox), matrix)
        sub.render_contents(resources, [stream], ctm=mult_matrix(matrix, mult_matrix(place, page_ctm)))
        self.device.end_figure(name)
        self.device.set_ctm(self.ctm)


def _page_ctm(page: PDFPage) -> tuple[float, float, float, float, float, float]:
    """The matrix pdfminer applies to a page: media box origin to (0,0), then page rotation."""
    x0, y0, x1, y1 = page.mediabox
    if page.rotate == 90:
        return (0, -1, 1, 0, -y0, x1)
    if page.rotate == 180:
        return (-1, 0, 0, -1, x1, y1)
    if page.rotate == 270:
        return (0, 1, -1, 0, y1, -x0)
    return (1, 0, 0, 1, -x0, -y0)


class _Device(PDFPageAggregator):
    """Collects characters (with graphic state) and filled shapes while the interpreter runs."""

    def __init__(self, rsrcmgr: PDFResourceManager, laparams: LAParams) -> None:
        super().__init__(rsrcmgr, laparams=laparams)
        self.filled: list[tuple[Rect, tuple[int, int, int] | None]] = []
        self.ocg_on: dict[int, bool] = {}
        self.layer_hidden = False

    def begin_page(self, page, ctm) -> None:  # type: ignore[no-untyped-def]
        self.filled = []
        super().begin_page(page, ctm)

    def paint_path(self, gstate, stroke, fill, evenodd, path) -> None:  # type: ignore[no-untyped-def]
        """Record the bounding box and colour of every filled path. No layout objects are built."""
        if not fill or not path:
            return
        xs: list[float] = []
        ys: list[float] = []
        for segment in path:
            for ox, oy in zip(segment[1::2], segment[2::2], strict=False):
                px, py = apply_matrix_pt(self.ctm, (float(ox), float(oy)))
                xs.append(px)
                ys.append(py)
        if xs:
            self.filled.append(((min(xs), min(ys), max(xs), max(ys)), to_rgb(gstate.ncs, gstate.ncolor)))

    def render_string(self, textstate, seq, ncs, graphicstate) -> None:  # type: ignore[no-untyped-def]
        """Attach the render mode and the effective size (font size times the matrix scale) to the state."""
        state = copy.copy(graphicstate)
        matrix = mult_matrix(textstate.matrix, self.ctm)
        state.render_mode = textstate.render
        state.layer_hidden = self.layer_hidden
        state.effective_size = abs(textstate.fontsize) * math.hypot(matrix[2], matrix[3])
        super().render_string(textstate, seq, ncs, state)


# ------------------------------------------------------------------------ page extraction


def _span_of(chars: list[LTChar]) -> Span | None:
    first = chars[0]
    state = first.graphicstate
    mode = getattr(state, "render_mode", 0)
    if mode in STROKE_ONLY_RENDER_MODES:
        rgb = to_rgb(state.scs, state.scolor)
    else:
        rgb = to_rgb(first.ncs, state.ncolor)
    painted_alpha = getattr(state, "CA", 1.0) if mode in STROKE_ONLY_RENDER_MODES else getattr(state, "ca", 1.0)
    alpha = 0 if mode in INVISIBLE_RENDER_MODES else int(round(255 * painted_alpha))
    bbox = (min(c.x0 for c in chars), min(c.y0 for c in chars), max(c.x1 for c in chars), max(c.y1 for c in chars))
    return Span(text="", size=float(getattr(state, "effective_size", first.size)), rgb=rgb, alpha=alpha, bbox=bbox, layer_hidden=bool(getattr(state, "layer_hidden", False)))


def _style_key(char: LTChar) -> tuple[object, ...]:
    state = char.graphicstate
    return (
        round(float(getattr(state, "effective_size", char.size)), 2),
        getattr(state, "render_mode", 0),
        repr(state.ncolor),
        repr(state.scolor) if getattr(state, "render_mode", 0) in STROKE_ONLY_RENDER_MODES else None,
        char.ncs.name,
        round(float(getattr(state, "ca", 1.0)), 3),
        round(float(getattr(state, "CA", 1.0)), 3),
        bool(getattr(state, "layer_hidden", False)),
        char.fontname,
    )


def _char_on_page(char: LTChar, crop: Rect) -> bool:
    return on_page((char.x0, char.y0, char.x1, char.y1), crop)


def _line_spans(line: LTTextLine, crop: Rect) -> list[Span]:
    """Split one text line into spans of identical style. Inserted spaces and breaks stay with the open span."""
    spans: list[Span] = []
    current: list[LTChar] = []
    current_key: tuple[object, ...] | None = None
    text_parts: list[str] = []

    def flush() -> None:
        if current:
            span = _span_of(current)
            if span is not None:
                span.text = "".join(text_parts)
                spans.append(span)

    for item in line:
        if isinstance(item, LTChar):
            key = (*_style_key(item), _char_on_page(item, crop))
            if key != current_key:
                flush()
                current, text_parts, current_key = [], [], key
            current.append(item)
            text_parts.append(item.get_text())
        elif isinstance(item, LTAnno) and current and item.get_text() != "\n":
            if not (text_parts and text_parts[-1].endswith(" ")):  # the font already drew a space here
                text_parts.append(item.get_text())
    flush()
    return spans


def _walk_lines(container: object, out: list[list[Span]], crop: Rect) -> None:
    for item in container:  # type: ignore[attr-defined]
        if isinstance(item, LTTextLine):
            spans = _line_spans(item, crop)
            if spans:
                out.append(spans)
        elif isinstance(item, LTChar):
            span = _span_of([item])
            if span is not None:
                span.text = item.get_text()
                out.append([span])
        elif isinstance(item, LTContainer):
            _walk_lines(item, out, crop)


def _visible_box(page: PDFPage, ctm: tuple[float, float, float, float, float, float]) -> Rect:
    """Crop box (clipped to the media box) in page space."""
    media = _normalise(tuple(float(v) for v in page.mediabox))  # type: ignore[arg-type]
    crop = _normalise(tuple(float(v) for v in page.cropbox))  # type: ignore[arg-type]
    clipped = (max(media[0], crop[0]), max(media[1], crop[1]), min(media[2], crop[2]), min(media[3], crop[3]))
    if clipped[2] <= clipped[0] or clipped[3] <= clipped[1]:
        clipped = media
    corners = [apply_matrix_pt(ctm, p) for p in ((clipped[0], clipped[1]), (clipped[2], clipped[1]), (clipped[2], clipped[3]), (clipped[0], clipped[3]))]
    return (min(p[0] for p in corners), min(p[1] for p in corners), max(p[0] for p in corners), max(p[1] for p in corners))


def _extract_pages(data: bytes, ocg_on: dict[int, bool]) -> list[PageData]:
    rsrcmgr = PDFResourceManager()
    # all_texts keeps the text inside form XObjects; boxes_flow=None skips the slow box-ordering pass.
    laparams = LAParams(all_texts=True, boxes_flow=None, detect_vertical=True)
    device = _Device(rsrcmgr, laparams)
    device.ocg_on = ocg_on
    interpreter = _Interpreter(rsrcmgr, device)
    pages: list[PageData] = []
    for index, page in enumerate(PDFPage.get_pages(io.BytesIO(data), check_extractable=False), start=1):
        interpreter.process_page(page)
        layout = device.get_result()
        crop = _visible_box(page, _page_ctm(page))
        lines: list[list[Span]] = []
        _walk_lines(layout, lines, crop)
        dark = [rect for rect, rgb in device.filled if rgb is not None and _luminance(rgb) < 0.85]
        pages.append(PageData(index=index, cropbox=crop, lines=lines, dark_rects=dark))
    return pages


def _luminance(rgb: tuple[int, int, int]) -> float:
    r, g, b = (v / 255 for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


# ---------------------------------------------------------------- pypdf side: objects


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, NameObject):
        return str(value).lstrip("/")
    if isinstance(value, (list, ArrayObject)):
        return ", ".join(t for t in (_text(v) for v in value) if t)
    return str(value)


def _get(obj: object, key: str) -> object:
    """Dictionary lookup that resolves indirect references and never raises."""
    try:
        value = obj.get(key)  # type: ignore[attr-defined]
        return value.get_object() if isinstance(value, IndirectObject) else value
    except Exception:
        return None


def _inherited_value(widget: DictionaryObject, key: str) -> object:
    """Form field values live on the field and may be inherited from a parent field."""
    node: object = widget
    for _ in range(32):
        value = _get(node, key)
        if value is not None:
            return value
        node = _get(node, "/Parent")
        if node is None:
            return None
    return None


def _collect_annotations(page_obj: DictionaryObject, page: PageData) -> None:
    annots = _get(page_obj, "/Annots")
    if not isinstance(annots, (list, ArrayObject)):
        return
    for ref in annots:
        try:
            annot = ref.get_object() if isinstance(ref, IndirectObject) else ref
            subtype = _text(_get(annot, "/Subtype")).lstrip("/")
        except Exception:
            continue
        if subtype == "Widget":
            value = _text(_inherited_value(annot, "/V")).strip()
            if value:
                page.widget_values.append(value)
        elif subtype not in {"Link", "Popup"}:
            page.annotations.append(
                Annotation(
                    subtype=subtype,
                    title=_text(_get(annot, "/T")).strip(),
                    subject=_text(_get(annot, "/Subj")).strip(),
                    contents=_text(_get(annot, "/Contents")).strip(),
                )
            )


def _collect_outline(items: object, out: list[str]) -> None:
    if isinstance(items, list):
        for item in items:
            _collect_outline(item, out)
    else:
        title = getattr(items, "title", None)
        if title:
            out.append(str(title))


def _collect_layers(root: DictionaryObject) -> list[Layer]:
    props = _get(root, "/OCProperties")
    if props is None:
        return []
    groups = _get(props, "/OCGs") or []
    config = _get(props, "/D") or {}
    base_on = _text(_get(config, "/BaseState")) != "OFF"

    def ids(key: str) -> set[int]:
        values = _get(config, key) or []
        return {v.idnum for v in values if isinstance(v, IndirectObject)}

    forced_on, forced_off = ids("/ON"), ids("/OFF")
    layers: list[Layer] = []
    for ref in groups:
        group = ref.get_object() if isinstance(ref, IndirectObject) else ref
        idnum = ref.idnum if isinstance(ref, IndirectObject) else None
        on = base_on
        if idnum is not None and idnum in forced_off:
            on = False
        elif idnum is not None and idnum in forced_on:
            on = True
        layers.append(Layer(name=_text(_get(group, "/Name")), on=on, idnum=idnum))
    return layers


def _collect_attachments(reader: PdfReader) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    try:
        for name, blobs in reader.attachments.items():
            for blob in blobs:
                out.append((str(name), bytes(blob)))
    except Exception:
        # The attachment tree is damaged. The file still carries something we cannot list, so say so.
        out.append(("<unreadable attachment list>", b""))
    return out


MAX_GUNZIPPED_BYTES = 256 * 1024 * 1024


def _read_bytes(path: Path) -> bytes:
    """File content; a gzip-wrapped PDF (some tools save `.pdf` this way) is unpacked within a size limit."""
    check_file_size(path)
    raw = Path(path).read_bytes()
    if raw[:2] == b"\x1f\x8b":
        unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            raw = unpacker.decompress(raw, MAX_GUNZIPPED_BYTES + 1)
        except zlib.error as exc:
            raise PdfUnreadable(f"gzip data is damaged: {exc}") from exc
        if len(raw) > MAX_GUNZIPPED_BYTES:
            raise PdfUnreadable("gzip-wrapped PDF is larger than the unpack limit")
    return raw


def load_pdf(path: Path) -> PdfData:
    """Read a PDF completely or raise. A file that cannot be read is never reported as empty."""
    raw = _read_bytes(path)
    try:
        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted and not reader.decrypt(""):
            raise PdfUnreadable("PDF needs a password")
        page_count = len(reader.pages)
        layers = _collect_layers(reader.trailer["/Root"])
        pages = _extract_pages(raw, {layer.idnum: layer.on for layer in layers if layer.idnum is not None})
    except PdfUnreadable:
        raise
    except Exception as exc:
        raise PdfUnreadable(f"{type(exc).__name__}: {exc}") from exc
    if len(pages) != page_count:
        raise PdfUnreadable(f"page count differs between parsers ({len(pages)} vs {page_count})")

    data = PdfData(pages=pages)
    info = reader.metadata
    for key in ("title", "author", "subject", "keywords", "creator", "producer"):
        value = getattr(info, key, None) if info else None
        data.metadata[key] = str(value) if value else ""
    root = reader.trailer["/Root"]
    try:
        xmp_ref = root.get("/Metadata")
        if xmp_ref is not None:
            data.xmp = xmp_ref.get_object().get_data().decode("utf-8", "replace")
    except Exception:
        data.xmp = ""
    try:
        _collect_outline(reader.outline, data.outline_titles)
    except Exception:
        pass
    data.layers = layers
    data.attachments = _collect_attachments(reader)
    for page, page_obj in zip(data.pages, reader.pages, strict=True):
        _collect_annotations(page_obj, page)
    return data
