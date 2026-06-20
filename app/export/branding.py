"""Identidad visual 'Midden' para los PDF: registro de fuentes de marca, fondo
aurora estático (PNG), dial del puntaje de exposición y divisor con motivo radar.

SOLO ESTILO: no toca contenido, estructura ni la lógica de datos/fecha de los reportes.
Las fuentes TTF viven en assets/fonts/ (Clash Display, Satoshi, JetBrains Mono). Si
faltan, se cae con elegancia a Helvetica/Courier (el resto del skin sigue intacto).
"""
from __future__ import annotations

import math
import os
from functools import lru_cache
from io import BytesIO

from reportlab.lib.colors import Color, HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Flowable

_FONTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets", "fonts"))

# ── Paleta CLARA / PREMIUM (off-white, teal profundo, charcoal) ───────────────
# Token de FONDO reutilizable: lo comparten el PDF, el HTML y el grafo (graph_image)
# para que todo el documento combine (premium-claro: aire + restraint + tipografía).
DOC_BG_RGB = (250, 250, 249)        # #FAFAF9 off-white muy sutil
DOC_BG_HEX = "#FAFAF9"
PANEL_RGB = (255, 255, 255)         # #FFFFFF cards
AURORA_BASE = DOC_BG_RGB
ACCENT_RGB = (12, 123, 146)         # #0C7B92 teal profundo (legible sobre blanco)
ACCENT_HEX = "#0C7B92"
ACCENT2_RGB = (37, 99, 235)         # #2563EB azul de apoyo
TEXT_RGB = (26, 29, 36)             # #1A1D24 charcoal suave
MUTED_RGB = (107, 114, 128)         # #6B7280 gris
# Severidad sobre claro: tonos MEDIOS/OSCUROS (no pastel). HEX para CSS.
_LEVEL_RGB = {
    "critical": (179, 38, 30), "high": (217, 84, 59), "medium": (192, 138, 30),
    "low": (37, 99, 235), "minimal": (107, 114, 128),
}
SEV_HEX_SOBER = {"high": "#D9543B", "medium": "#C08A1E", "low": "#2563EB", "info": "#6B7280"}
_LEVEL_LABEL = {"critical": "CRÍTICO", "high": "ALTO", "medium": "MEDIO",
                "low": "BAJO", "minimal": "MÍNIMO"}


# ── Fuentes ───────────────────────────────────────────────────────────────────
_FALLBACK = {
    "display": "Helvetica-Bold", "display_med": "Helvetica-Bold",
    "body": "Helvetica", "body_bold": "Helvetica-Bold", "body_med": "Helvetica",
    "body_italic": "Helvetica-Oblique", "mono": "Courier", "mono_med": "Courier-Bold",
}


def _try_register(name: str, filename: str) -> bool:
    path = os.path.join(_FONTS_DIR, filename)
    if not os.path.exists(path):
        return False
    try:
        pdfmetrics.registerFont(TTFont(name, path))
        return True
    except Exception:
        return False


@lru_cache(maxsize=1)
def register_fonts() -> dict:
    """Registra las TTF de marca (idempotente). Devuelve el mapa rol→nombre de fuente,
    cayendo a Helvetica/Courier en los roles cuyo TTF no esté disponible."""
    fonts = dict(_FALLBACK)
    pairs = [
        ("MiddenDisplay", "ClashDisplay-Semibold.ttf", "display"),
        ("MiddenDisplayMed", "ClashDisplay-Medium.ttf", "display_med"),
        ("MiddenBody", "Satoshi-Regular.ttf", "body"),
        ("MiddenBody-Bold", "Satoshi-Bold.ttf", "body_bold"),
        ("MiddenBody-Med", "Satoshi-Medium.ttf", "body_med"),
        ("MiddenBody-It", "Satoshi-Italic.ttf", "body_italic"),
        ("MiddenMono", "JetBrainsMono-Regular.ttf", "mono"),
        ("MiddenMono-Med", "JetBrainsMono-Medium.ttf", "mono_med"),
    ]
    for name, filename, role in pairs:
        if _try_register(name, filename):
            fonts[role] = name
    # Familias para que <b>/<i> del markup de Paragraph resuelvan a las TTF correctas.
    if fonts["body"] == "MiddenBody":
        pdfmetrics.registerFontFamily(
            "MiddenBody", normal="MiddenBody",
            bold=fonts.get("body_bold", "MiddenBody"),
            italic=fonts.get("body_italic", "MiddenBody"),
            boldItalic=fonts.get("body_bold", "MiddenBody"))
    if fonts["display"] == "MiddenDisplay":
        pdfmetrics.registerFontFamily("MiddenDisplay", normal="MiddenDisplay",
                                      bold="MiddenDisplay", italic="MiddenDisplay",
                                      boldItalic="MiddenDisplay")
    if fonts["mono"] == "MiddenMono":
        pdfmetrics.registerFontFamily("MiddenMono", normal="MiddenMono",
                                      bold=fonts.get("mono_med", "MiddenMono"),
                                      italic="MiddenMono",
                                      boldItalic=fonts.get("mono_med", "MiddenMono"))
    return fonts


_F = register_fonts()
AC_DISPLAY = _F["display"]
AC_DISPLAY_MED = _F["display_med"]
AC_BODY = _F["body"]
AC_BODY_BOLD = _F["body_bold"]
AC_BODY_MED = _F["body_med"]
AC_BODY_IT = _F["body_italic"]
AC_MONO = _F["mono"]
AC_MONO_MED = _F["mono_med"]


# ── Fondo aurora estático (PNG, cacheado por tamaño) ──────────────────────────
@lru_cache(maxsize=4)
def aurora_page_png(w_px: int, h_px: int) -> bytes:
    """Fondo CLARO/PREMIUM: #FAFAF9 con UNA mancha fría clarísima (apenas perceptible),
    sin sombras pesadas. Aire + restraint; el texto charcoal se lee con claridad."""
    from PIL import Image, ImageDraw, ImageFilter

    base = Image.new("RGB", (w_px, h_px), DOC_BG_RGB)
    blob = Image.new("RGB", (w_px, h_px), DOC_BG_RGB)
    d = ImageDraw.Draw(blob)
    cx, cy, r = int(w_px * 0.86), int(h_px * 0.05), int(w_px * 0.52)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(235, 242, 244))   # tinte frío clarísimo
    blob = blob.filter(ImageFilter.GaussianBlur(radius=int(w_px * 0.15)))
    out = Image.blend(base, blob, 0.45)   # muy sutil: casi off-white sólido

    buf = BytesIO()
    out.save(buf, "PNG")
    return buf.getvalue()


# ── Dial del puntaje de exposición (PNG transparente) ─────────────────────────
@lru_cache(maxsize=64)
def score_dial_png(score: float, level: str) -> bytes:
    """Anillo del puntaje (0-10) coloreado por nivel de severidad, con el número y la
    etiqueta en el centro. Fondo transparente (se apoya sobre la aurora)."""
    from PIL import Image, ImageDraw, ImageFont

    S = 4
    size = 520 * S
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cx = cy = size // 2
    r = int(size * 0.40)
    w = int(size * 0.055)
    col = _LEVEL_RGB.get(level or "minimal", _LEVEL_RGB["minimal"])
    box = [cx - r, cy - r, cx + r, cy + r]
    frac = max(0.0, min(float(score) / 10.0, 1.0))
    end = -90 + frac * 360.0

    d.arc(box, 0, 360, fill=(224, 226, 230, 255), width=w)               # track gris claro
    if frac > 0:
        d.arc(box, -90, end, fill=(*col, 255), width=w)                   # progreso (sin glow)
        ex = cx + int(r * math.cos(math.radians(end)))
        ey = cy + int(r * math.sin(math.radians(end)))
        d.ellipse([ex - w * 0.65, ey - w * 0.65, ex + w * 0.65, ey + w * 0.65], fill=(*col, 255))

    def _font(name, px):
        try:
            return ImageFont.truetype(os.path.join(_FONTS_DIR, name), px)
        except Exception:
            return ImageFont.load_default()

    f_num = _font("ClashDisplay-Semibold.ttf", int(size * 0.21))
    f_den = _font("Satoshi-Medium.ttf", int(size * 0.058))
    f_lbl = _font("Satoshi-Bold.ttf", int(size * 0.058))

    num = f"{float(score):.1f}"
    d.text((cx, cy - int(size * 0.045)), num, font=f_num, fill=(20, 22, 28, 255), anchor="mm")
    d.text((cx, cy + int(size * 0.085)), "/ 10", font=f_den, fill=(130, 137, 150, 255), anchor="mm")
    d.text((cx, cy + int(size * 0.165)), _LEVEL_LABEL.get(level or "minimal", ""),
           font=f_lbl, fill=(*col, 255), anchor="mm")

    img = img.resize((size // S, size // S), Image.LANCZOS)
    buf = BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


# ── Divisor con motivo radar + acento cian ────────────────────────────────────
class RadarDivider(Flowable):
    """Línea fina de acento con anillos concéntricos (radar) a la izquierda — firma de
    marca que se repite en los divisores."""

    def __init__(self, width=None, space_before=2, space_after=8):
        super().__init__()
        self._w = width
        self.height = 9
        self.spaceBefore = space_before
        self.spaceAfter = space_after

    def wrap(self, aw, ah):
        self.width = self._w or aw
        return (self.width, self.height)

    def draw(self):
        c = self.canv
        y = 4.5
        r, g, b = ACCENT_RGB
        # Sobrio: un punto de acento + una línea fina muy tenue (sin anillos/neón).
        c.setFillColor(Color(r / 255, g / 255, b / 255, 0.9))
        c.circle(3, y, 1.5, stroke=0, fill=1)
        c.setStrokeColor(Color(0, 0, 0, 0.10))   # hairline gris claro
        c.setLineWidth(0.8)
        c.line(10, y, self.width, y)


def font_report() -> dict:
    """Estado de las fuentes registradas: rol -> (nombre, es_TTF_de_marca). Sirve para
    VERIFICAR que no se cayó a Helvetica (es_TTF_de_marca == True para cada rol)."""
    f = register_fonts()
    return {role: (name, name.startswith("Midden")) for role, name in f.items()}
