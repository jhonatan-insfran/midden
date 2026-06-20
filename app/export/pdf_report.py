"""Generador de PDF server-side (reportlab) para teaser (gratis) e informe completo (pago).

Produce un PDF real y descargable — NO impresion de navegador: sin encabezado de
fecha/hora ni pie con URL localhost. Diseno sobrio (navy/slate + acento), portada,
resumen ejecutivo con conteo ACCIONABLE (no inflado), tarjetas por severidad,
panorama por area y pie real con paginacion.

Consume app.export.report_data.analyze() para que conteos y afirmaciones sean
consistentes, conservadores y verificables.
"""
from __future__ import annotations

from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib.colors import Color, HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    BaseDocTemplate, Frame, HRFlowable, Image, KeepTogether, NextPageTemplate,
    PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle,
)

from app.core.exposure import compute_exposure
from app.export.asset_inventory import build_inventory
from app.export.branding import (
    AC_BODY, AC_BODY_BOLD, AC_BODY_IT, AC_BODY_MED, AC_DISPLAY, AC_MONO,
    RadarDivider, aurora_page_png, score_dial_png,
)
from app.export.remediation import EFFORT_RANK
from app.export.report_data import SEV_LABEL, analyze, fmt_doc_dates, scrub_analysis
from app.export.signature import signature_line, author
from config import settings
from storage.models import Domain, Finding, Scan

_ATTR_HEX = {"objetivo": "#2f8f4e", "proveedor": "#2563eb",
             "compartido": "#e08c00", "verificar": "#e5484d"}

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_CAT_LABEL = {
    "subdomain": "Subdominios", "dns": "DNS", "email": "Correo / Spoofing",
    "exposure": "Exposición", "tech": "Tecnología", "archive": "Histórico (archive)",
    "infra": "Infraestructura / IPs", "brand": "Suplantación / Marca", "contact": "Contacto",
}


def _plan_order(actionable: list) -> list:
    """Quick wins arriba: severidad (desc) y, a igual severidad, menor esfuerzo primero."""
    return sorted(actionable, key=lambda i: (_SEV_RANK.get(i.severity, 9),
                                             EFFORT_RANK.get(i.effort, 1)))

# --- Paleta CLARA / PREMIUM (off-white, teal profundo, charcoal) — aire + restraint.
# Se reusan los nombres históricos para que los helpers adopten el tema:
# NAVY=título fuerte, SLATE=cuerpo charcoal, LIGHT=card blanca, ACCENT=teal profundo.
BG = HexColor("#FAFAF9")            # off-white muy sutil
NAVY = HexColor("#14161B")          # títulos / valores (charcoal fuerte)
SLATE = HexColor("#1A1D24")         # cuerpo charcoal suave
MUTED = HexColor("#6B7280")         # secundario gris
BORDER = HexColor("#E5E7EB")        # hairline gris claro
LIGHT = HexColor("#FFFFFF")         # card/panel blanco
ROW_A = HexColor("#FFFFFF")         # zebra (impar)
ROW_B = HexColor("#F5F5F4")         # zebra (par) off-white
ACCENT = HexColor("#0C7B92")        # teal profundo (legible sobre blanco)
ACCENT2 = HexColor("#2563EB")       # azul de apoyo
TOPGLOW = Color(0, 0, 0, 0.04)
SEV_HEX = {"high": "#D9543B", "medium": "#C08A1E", "low": "#2563EB", "info": "#6B7280"}
SEV_COL = {k: HexColor(v) for k, v in SEV_HEX.items()}
SEV_TEXT = {"high": white, "medium": white, "low": white, "info": white}  # texto sobre badge


def _styles():
    ss = getSampleStyleSheet()
    s = {}
    s["wordmark"] = ParagraphStyle("wm", parent=ss["Normal"], fontName=AC_DISPLAY,
                                   fontSize=12, textColor=ACCENT, spaceAfter=2, leading=14)
    s["wordmark_sub"] = ParagraphStyle("wms", parent=ss["Normal"], fontName=AC_BODY,
                                       fontSize=8, textColor=MUTED, spaceAfter=0)
    s["h1"] = ParagraphStyle("h1", parent=ss["Normal"], fontName=AC_DISPLAY,
                             fontSize=22, textColor=NAVY, leading=26, spaceBefore=6, spaceAfter=4)
    s["sub"] = ParagraphStyle("sub", parent=ss["Normal"], fontName=AC_BODY,
                              fontSize=9.5, textColor=MUTED, leading=14)
    s["section"] = ParagraphStyle("section", parent=ss["Normal"], fontName=AC_DISPLAY,
                                  fontSize=13, textColor=NAVY, spaceBefore=16, spaceAfter=8)
    s["meta_k"] = ParagraphStyle("mk", parent=ss["Normal"], fontName=AC_BODY_MED,
                                 fontSize=8, textColor=ACCENT)
    s["meta_v"] = ParagraphStyle("mv", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                                 fontSize=10, textColor=NAVY)
    s["card_title"] = ParagraphStyle("ct", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                                     fontSize=10.5, textColor=NAVY, leading=13, spaceAfter=3)
    s["card_impact"] = ParagraphStyle("ci", parent=ss["Normal"], fontName=AC_BODY,
                                      fontSize=9.5, textColor=SLATE, leading=13)
    s["locked"] = ParagraphStyle("lk", parent=ss["Normal"], fontName=AC_BODY_IT,
                                 fontSize=8.5, textColor=ACCENT, spaceBefore=4)
    s["hist"] = ParagraphStyle("hist", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                               fontSize=8, textColor=HexColor("#C08A1E"), spaceAfter=2)
    s["badge"] = ParagraphStyle("badge", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                                fontSize=8.5, alignment=TA_CENTER, leading=11)
    s["big"] = ParagraphStyle("big", parent=ss["Normal"], fontName=AC_DISPLAY,
                              fontSize=34, textColor=NAVY, alignment=TA_CENTER, leading=37)
    s["big_lbl"] = ParagraphStyle("bl", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                                  fontSize=7.5, textColor=MUTED, alignment=TA_CENTER)
    s["body"] = ParagraphStyle("body", parent=ss["Normal"], fontName=AC_BODY,
                               fontSize=10, textColor=SLATE, leading=14)
    s["evidence"] = ParagraphStyle("ev", parent=ss["Normal"], fontName=AC_MONO,
                                   fontSize=8, textColor=HexColor("#374151"), leading=11, wordWrap="CJK")
    s["reco"] = ParagraphStyle("reco", parent=ss["Normal"], fontName=AC_BODY,
                               fontSize=9, textColor=SLATE, leading=12, spaceBefore=3)
    s["small"] = ParagraphStyle("small", parent=ss["Normal"], fontName=AC_BODY,
                                fontSize=8.5, textColor=MUTED, leading=12)
    s["sevchip"] = ParagraphStyle("sevchip", parent=ss["Normal"], fontName=AC_BODY_BOLD,
                                  fontSize=8, leading=11, spaceAfter=5)
    s["eyebrow"] = ParagraphStyle("eyebrow", parent=ss["Normal"], fontName=AC_BODY_MED,
                                  fontSize=8, textColor=MUTED, leading=11)
    s["legendchip"] = ParagraphStyle("legendchip", parent=ss["Normal"], fontName=AC_BODY_MED,
                                     fontSize=8, textColor=MUTED, leading=11)
    # "Riesgos principales (en lenguaje de negocio)": más grande, más aire entre ítems.
    s["biz"] = ParagraphStyle("biz", parent=ss["Normal"], fontName=AC_BODY, fontSize=10,
                              textColor=SLATE, leading=15.5, spaceAfter=9, leftIndent=12,
                              bulletIndent=0, firstLineIndent=0)
    s["biz_lead"] = ParagraphStyle("biz_lead", parent=ss["Normal"], fontName=AC_BODY,
                                   fontSize=10, textColor=SLATE, leading=15, spaceBefore=4)
    return s


_ACCENT_LINE = Color(12 / 255, 123 / 255, 146 / 255, 0.55)   # teal profundo, hairline


def _footer(contact: str):
    """Decoración de cada página (solo estilo): fondo aurora + encabezado con el título
    del documento + pie con nº de página y la firma de contacto. La marca va en la
    portada (_header_block), no en el pie."""
    def draw(canvas, doc):
        canvas.saveState()
        pw, ph = canvas._pagesize   # tamaño de la página actual (vertical u horizontal)

        # 1) Fondo aurora estático (debajo de todo el contenido del frame)
        png = aurora_page_png(1754, 1240) if pw > ph else aurora_page_png(1240, 1754)
        canvas.drawImage(ImageReader(BytesIO(png)), 0, 0, width=pw, height=ph)

        # 2) Encabezado neutro (no en la portada) — título del documento, sin herramienta
        if doc.page > 1:
            canvas.setFont(AC_DISPLAY, 8.5)
            canvas.setFillColor(MUTED)
            canvas.drawString(2 * cm, ph - 1.15 * cm, settings.report_doc_title)
            canvas.setFont(AC_BODY, 7.5)
            canvas.setFillColor(MUTED)
            canvas.drawRightString(pw - 2 * cm, ph - 1.15 * cm, "Confidencial")
            canvas.setStrokeColor(_ACCENT_LINE)
            canvas.setLineWidth(0.6)
            canvas.line(2 * cm, ph - 1.32 * cm, pw - 2 * cm, ph - 1.32 * cm)

        # 3) Pie con acento cian
        canvas.setStrokeColor(_ACCENT_LINE)
        canvas.setLineWidth(0.6)
        canvas.line(2 * cm, 1.5 * cm, pw - 2 * cm, 1.5 * cm)
        canvas.setFont(AC_BODY, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(2 * cm, 1.1 * cm, "Confidencial  ·  Reconocimiento externo pasivo")
        canvas.drawRightString(pw - 2 * cm, 1.1 * cm, f"Página {doc.page}")
        # Siempre mostrar contacto del autor en el pie (firma central, no hardcodeada)
        footer_contact = contact or signature_line(" · ")
        canvas.setFillColor(SLATE)
        canvas.setFont(AC_BODY, 7.5)
        canvas.drawCentredString(pw / 2.0, 0.72 * cm, footer_contact)
        canvas.restoreState()
    return draw


def _badge(severity: str, s) -> Paragraph:
    p = ParagraphStyle("b", parent=s["badge"], textColor=SEV_TEXT[severity])
    return Paragraph(SEV_LABEL.get(severity, severity).upper(), p)


def _header_block(brand: str, title: str, subtitle: str, s) -> list:
    elems = [
        Paragraph("RECONOCIMIENTO EXTERNO PASIVO", s["eyebrow"]),
        RadarDivider(space_before=6, space_after=10),
    ]
    if title:
        elems.append(Paragraph(escape(title), s["h1"]))
    elems += [
        Paragraph(escape(subtitle), s["sub"]),
        Spacer(1, 10),
    ]
    return elems


def _meta_table(client_name: str, domain: str, scan: Scan, s, verified_until=None) -> Table:
    code = (scan.id[:8] if scan.id else "").upper()
    # Rango HONESTO de escaneos reales (los DATOS son los activos acumulados del target).
    date = fmt_doc_dates(scan.started_at, verified_until)
    rows = [
        [Paragraph("ORGANIZACIÓN", s["meta_k"]), Paragraph("DOMINIO", s["meta_k"])],
        [Paragraph(escape(client_name or "-"), s["meta_v"]), Paragraph(escape(domain), s["meta_v"])],
        [Paragraph("FECHAS", s["meta_k"]), Paragraph("CÓDIGO DE VERIFICACIÓN", s["meta_k"])],
        [Paragraph(escape(date), s["meta_v"]), Paragraph(code, s["meta_v"])],
    ]
    t = Table(rows, colWidths=[8.3 * cm, 8.3 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
    ]))
    return t


def _exec_summary(a, s, anon=None) -> Table:
    sev = a.sev_counts
    breakdown = (
        f'<font color="{SEV_HEX["high"]}"><b>{sev["high"]}</b></font> alta&nbsp;&nbsp;&nbsp;'
        f'<font color="{SEV_HEX["medium"]}"><b>{sev["medium"]}</b></font> media&nbsp;&nbsp;&nbsp;'
        f'<font color="{SEV_HEX["low"]}"><b>{sev["low"]}</b></font> baja'
    )
    hi = a.highlights[0] if a.highlights else None
    impact = hi.impact if hi else (
        "No se identificaron hallazgos accionables relevantes en este escaneo."
    )
    if anon is not None and hi is not None and hi.category != "brand":
        impact = anon.scrub(impact)   # nunca filtrar dominios de terceros en el resumen pago
    left = [Paragraph(str(a.actionable_total), s["big"]), Paragraph("HALLAZGOS<br/>ACCIONABLES", s["big_lbl"])]
    right = [
        Paragraph(breakdown, s["body"]),
        Spacer(1, 4),
        Paragraph(escape(impact), s["card_impact"]),
        Spacer(1, 4),
        Paragraph(f"Además, {a.info_total} indicador{'es' if a.info_total != 1 else ''} informativo"
                  f"{'s' if a.info_total != 1 else ''} (inventario, sin acción inmediata).", s["small"]),
    ]
    t = Table([[left, right]], colWidths=[4.2 * cm, 12.4 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("LINEAFTER", (0, 0), (0, 0), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 12), ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("LEFTPADDING", (0, 0), (-1, -1), 14), ("RIGHTPADDING", (0, 0), (-1, -1), 14),
    ]))
    return t


def _legend(s) -> Table:
    # Chips sobrios (punto de color + etiqueta), SIN segmentos de color sólido (clip-art).
    chips = []
    for sv in ("high", "medium", "low", "info"):
        c = SEV_HEX[sv]
        chips.append(Paragraph(f'<font color="{c}">●</font>&nbsp;&nbsp;{SEV_LABEL.get(sv, sv).upper()}', s["legendchip"]))
    t = Table([chips], colWidths=[2.5 * cm] * 4, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))
    return t


def _card(item, teaser: bool, s, anon=None) -> Table:
    # Anonimizar terceros en el detalle pago, salvo en typosquatting (se muestra)
    _do = anon is not None and item.category != "brand"
    sc = (lambda t: anon.scrub(t)) if _do else (lambda t: t)
    _c = SEV_HEX[item.severity]
    content = [
        Paragraph(f'<font color="{_c}">●</font>&nbsp;&nbsp;<font color="{_c}">'
                  f'{SEV_LABEL.get(item.severity, item.severity).upper()}</font>', s["sevchip"]),
        Paragraph(escape(item.title), s["card_title"]),
    ]
    if item.historical:
        content.append(Paragraph("HISTÓRICO - requiere verificación, no implica exposición activa", s["hist"]))
    content.append(Paragraph(escape(sc(item.impact)), s["card_impact"]))

    if teaser:
        content.append(Paragraph("Ubicación exacta y solución: en el informe completo.", s["locked"]))
    else:
        # --- Detalle pago: dónde + evidencia + cómo se arregla + referencia ---
        content.append(Paragraph(f"<b>Esfuerzo de arreglo:</b> {escape(item.effort)}", s["small"]))
        # Dónde exacto (host / IP / URL)
        if item.where:
            shown = ", ".join(sc(w) for w in item.where[:8])
            if len(item.where) > 8:
                shown += f"  (+{len(item.where) - 8} más)"
            content.append(Spacer(1, 3))
            content.append(Paragraph("<b>Dónde:</b> " + escape(shown), s["card_impact"]))
        # Evidencia
        ev_lines = [escape(sc(m.evidence.splitlines()[0][:160].replace("—", "-")))
                    for m in item.members[:10] if m.evidence]
        if ev_lines:
            content.append(Spacer(1, 3))
            content.append(Paragraph("<br/>".join(ev_lines), s["evidence"]))
        # Cómo se arregla (biblioteca de remediación; rellena lo que venga vacío)
        content.append(Spacer(1, 3))
        content.append(Paragraph("<b>Cómo se arregla:</b> " + escape(item.remediation), s["reco"]))
        # Referencia (CVE / enlace)
        if item.reference:
            content.append(Paragraph("<b>Referencia:</b> " + escape(item.reference), s["small"]))

    # Panel ÚNICO con borde hairline COMPLETO (sin borde de color en ningún lado): la
    # severidad la da SOLO el chip "● ALTA". Más aire, jerarquía tipográfica.
    t = Table([[content]], colWidths=[16.6 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 14), ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ("LEFTPADDING", (0, 0), (-1, -1), 16), ("RIGHTPADDING", (0, 0), (-1, -1), 16),
    ]))
    return t


def _areas(a, s) -> Table:
    rows = [[Paragraph("<b>ÁREA DE EXPOSICIÓN</b>", s["small"]),
             Paragraph("<b>ÍTEMS</b>", s["small"]),
             Paragraph("<b>PEOR SEVERIDAD</b>", s["small"])]]
    for label, count, worst in a.areas:
        rows.append([
            Paragraph(escape(label), s["body"]),
            Paragraph(str(count), s["body"]),
            _badge(worst, s),
        ])
    t = Table(rows, colWidths=[10.2 * cm, 2.4 * cm, 4 * cm])
    style = [("BOX", (0, 0), (-1, -1), 0.5, BORDER),
             ("BACKGROUND", (0, 0), (-1, 0), HexColor("#F3F4F6")),
             ("LINEBELOW", (0, 0), (-1, 0), 0.5, ACCENT),
             ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
             ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
             ("LEFTPADDING", (0, 0), (-1, -1), 10),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [ROW_A, ROW_B])]
    for r, (_, _, worst) in enumerate(a.areas, start=1):
        style.append(("BACKGROUND", (2, r), (2, r), SEV_COL[worst]))
    t.setStyle(TableStyle(style))
    return t


_EFFORT_HEX = {"bajo": "#2f8f4e", "medio": "#e08c00", "alto": "#e5484d"}


def _effort_para(effort: str, s) -> Paragraph:
    c = _EFFORT_HEX.get(effort, "#64748b")
    return Paragraph(f'<font color="{c}"><b>{escape(effort).capitalize()}</b></font>', s["small"])


def _prio_table(a, s) -> Table:
    """Tabla de hallazgos priorizada: severidad, título, categoría, estado, esfuerzo."""
    rows = [[Paragraph("<b>SEV.</b>", s["small"]), Paragraph("<b>HALLAZGO</b>", s["small"]),
             Paragraph("<b>CATEGORÍA</b>", s["small"]), Paragraph("<b>ESTADO</b>", s["small"]),
             Paragraph("<b>ESFUERZO</b>", s["small"])]]
    for it in a.actionable:
        estado = "Histórico" if it.historical else "Activo"
        rows.append([
            _badge(it.severity, s),
            Paragraph(escape(it.title), s["body"]),
            Paragraph(escape(_CAT_LABEL.get(it.category, it.category)), s["small"]),
            Paragraph(estado, s["small"]),
            _effort_para(it.effort, s),
        ])
    t = Table(rows, colWidths=[2.1 * cm, 7.6 * cm, 3.2 * cm, 1.9 * cm, 1.8 * cm])
    style = [("BOX", (0, 0), (-1, -1), 0.5, BORDER),
             ("BACKGROUND", (0, 0), (-1, 0), HexColor("#F3F4F6")),
             ("LINEBELOW", (0, 0), (-1, 0), 0.5, ACCENT),
             ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
             ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
             ("LEFTPADDING", (0, 0), (-1, -1), 8),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [ROW_A, ROW_B])]
    for r, it in enumerate(a.actionable, start=1):
        style.append(("BACKGROUND", (0, r), (0, r), SEV_COL[it.severity]))
    t.setStyle(TableStyle(style))
    return t


def _plan_table(plan, s) -> Table:
    """Plan de remediación priorizado (quick wins arriba)."""
    rows = [[Paragraph("<b>#</b>", s["small"]), Paragraph("<b>ACCIÓN</b>", s["small"]),
             Paragraph("<b>SEV.</b>", s["small"]), Paragraph("<b>ESFUERZO</b>", s["small"])]]
    for i, it in enumerate(plan, 1):
        rows.append([
            Paragraph(str(i), s["small"]),
            Paragraph(escape(it.title), s["body"]),
            _badge(it.severity, s),
            _effort_para(it.effort, s),
        ])
    t = Table(rows, colWidths=[1.0 * cm, 10.8 * cm, 2.1 * cm, 2.7 * cm])
    t.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("BACKGROUND", (0, 0), (-1, 0), HexColor("#F3F4F6")),
             ("LINEBELOW", (0, 0), (-1, 0), 0.5, ACCENT),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [ROW_A, ROW_B]),
    ]))
    return t


def _inventory_table(findings, apex: str, s, anon=None) -> tuple[Table, int]:
    """Tabla del inventario de activos con atribución (objetivo/proveedor/compartido/verificar)."""
    inv = build_inventory(findings, apex, anon)
    rows = [[Paragraph("<b>ACTIVO</b>", s["small"]), Paragraph("<b>TIPO</b>", s["small"]),
             Paragraph("<b>CÓMO SE DESCUBRIÓ</b>", s["small"]),
             Paragraph("<b>ATRIBUCIÓN</b>", s["small"]), Paragraph("<b>HALL.</b>", s["small"])]]
    for a in inv[:40]:
        col = _ATTR_HEX.get(a.attr_kind, "#64748b")
        hall = (f"{a.n_findings} ({SEV_LABEL.get(a.worst_sev, a.worst_sev)})"
                if a.n_findings else "0")
        rows.append([
            Paragraph(escape(a.asset), s["evidence"]),
            Paragraph(escape(a.kind), s["small"]),
            Paragraph(escape(a.source), s["small"]),
            Paragraph(f'<font color="{col}"><b>{escape(a.attribution)}</b></font>', s["small"]),
            Paragraph(hall, s["small"]),
        ])
    t = Table(rows, colWidths=[3.9 * cm, 2.2 * cm, 4.0 * cm, 4.5 * cm, 2.0 * cm], repeatRows=1)
    t.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("BACKGROUND", (0, 0), (-1, 0), HexColor("#F3F4F6")),
             ("LINEBELOW", (0, 0), (-1, 0), 0.5, ACCENT),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [ROW_A, ROW_B]),
    ]))
    return t, len(inv)


def _graph_flowable(png: bytes, max_w: float = 16.6 * cm, max_h: float = 14.5 * cm) -> Image:
    """Imagen del grafo escalada para entrar en el marco (ancho y alto)."""
    from PIL import Image as PILImage
    iw, ih = PILImage.open(BytesIO(png)).size
    w = max_w
    h = w * ih / iw
    if h > max_h:
        h, w = max_h, max_h * iw / ih
    return Image(BytesIO(png), width=w, height=h)


def _methodology(scan: Scan, s) -> list:
    date = scan.started_at.strftime("%d/%m/%Y") if scan.started_at else ""
    return [
        Paragraph(
            "<b>Cómo se hizo:</b> revisión externa <b>pasiva</b> sobre información <b>pública</b> "
            "(DNS, certificados, buscadores, bases de datos públicas y las páginas públicas del "
            "propio sitio). No se accedió a ningún sistema, ni hubo escaneos intrusivos o intentos "
            "de explotación.", s["body"]),
        Spacer(1, 6),
        Paragraph(f"<b>Fecha de la evaluación:</b> {date}.", s["body"]),
        Spacer(1, 6),
        Paragraph(
            "<b>Limitaciones:</b> es una evaluación <b>punto-en-el-tiempo</b> de la exposición pública "
            "observable; no garantiza la ausencia total de riesgos ni cubre vulnerabilidades que "
            "requieran acceso autenticado o pruebas activas (eso corresponde a una auditoría con "
            "autorización firmada).", s["body"]),
    ]


def _changes_block(changes, s, anon=None) -> list:
    st = (lambda t: anon.scrub(t)) if anon is not None else (lambda t: t)
    elems = []
    unverified_count = getattr(changes, "unverified_count", 0)
    nums = [(f"+{changes.new_count}", "NUEVOS", SEV_HEX["high"]),
            (str(changes.persistent_count), "PERSISTENTES", SEV_HEX["info"]),
            (f"-{changes.resolved_count}", "RESUELTOS", "#2f8f4e"),
            (str(unverified_count), "SIN VERIFICAR", "#e08c00")]
    cells = []
    for n, lbl, col in nums:
        cells.append([Paragraph(f'<font color="{col}">{n}</font>', s["big"]),
                      Paragraph(lbl, s["big_lbl"])])
    t = Table([cells], colWidths=[4.15 * cm] * 4)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    elems.append(t)
    if changes.new_items:
        elems.append(Spacer(1, 8))
        elems.append(Paragraph("Nuevos hallazgos accionables", s["card_title"]))
        for it in changes.new_items[:20]:
            elems.append(Paragraph(f"• {escape(st(it.title))}", s["small"]))
    if changes.resolved:
        elems.append(Spacer(1, 6))
        elems.append(Paragraph("Resueltos (confirmado: la fuente re-chequeó y ya no aparecen)", s["card_title"]))
        for f in changes.resolved[:20]:
            elems.append(Paragraph(f"• {escape(st(f.title.replace('—', '-')))}", s["small"]))
    if getattr(changes, "unverified", None):
        elems.append(Spacer(1, 6))
        elems.append(Paragraph("Sin verificar (su fuente no respondió este escaneo; no se confirma arreglo)", s["card_title"]))
        for f in changes.unverified[:20]:
            elems.append(Paragraph(f"• {escape(st(f.title.replace('—', '-')))}", s["small"]))
    return elems


def _render(story, buf, brand, contact) -> bytes:
    """Documento con plantillas VERTICAL ('P', default) y HORIZONTAL ('L', para el grafo).
    El pie usa el ancho de la página actual, así sirve en ambas orientaciones."""
    foot = _footer(contact)
    doc = BaseDocTemplate(
        buf, pagesize=A4, title="Informe de Exposición", author=brand,
        leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=2 * cm,
    )
    pw, ph = A4
    lw, lh = landscape(A4)
    doc.addPageTemplates([
        PageTemplate(id="P", pagesize=A4, onPage=foot,
                     frames=[Frame(2 * cm, 2 * cm, pw - 4 * cm, ph - 3.8 * cm, id="fp")]),
        PageTemplate(id="L", pagesize=landscape(A4), onPage=foot,
                     frames=[Frame(2 * cm, 2 * cm, lw - 4 * cm, lh - 3.8 * cm, id="fl")]),
    ])
    doc.build(story)
    return buf.getvalue()


def _score_dial(findings, size: float = 5.0 * cm) -> Image:
    """Héroe de la portada: anillo del puntaje de exposición (mismo cálculo canónico que
    la app, sobre los hallazgos ACTIVOS acumulados), coloreado por nivel de severidad."""
    score, level = compute_exposure(findings)
    img = Image(BytesIO(score_dial_png(score, level)), width=size, height=size)
    img.hAlign = "CENTER"
    return img


def build_full_pdf(scan: Scan, domain: Domain, client_name: str,
                   findings: list[Finding], brand: str, contact: str,
                   changes=None, graph_png: bytes | None = None, anon=None,
                   verified_until=None) -> bytes:
    """Informe COMPLETO (pagado): 8 secciones, con DÓNDE exacto y remediación.
    Si se pasa `changes` (Changes), agrega la sección de monitoreo 'qué cambió'."""
    s = _styles()
    a = analyze(findings)
    # Anonimiza dominios de terceros en TODOS los textos de los Items (no en marca/typosquat).
    scrub_analysis(a, anon)
    def _sc(text, item):
        return anon.scrub(text) if (anon is not None and item.category != "brand") else text
    plan = _plan_order(a.actionable)
    author_contact = contact or signature_line(" - ")
    story = []

    # --- 1. PORTADA ---
    story += [Spacer(1, 1.9 * cm)]
    story += _header_block(brand, settings.report_doc_title,
                           "Revisión externa pasiva (OSINT) sobre información pública. "
                           "Documento confidencial.", s)
    story += [Spacer(1, 12), _score_dial(findings, size=5.4 * cm), Spacer(1, 16)]
    story += [_meta_table(client_name, domain.domain, scan, s, verified_until)]
    story += [Spacer(1, 12),
              Paragraph(f"<b>{escape(author())}</b> - Investigador de Seguridad", s["body"]),
              Paragraph(escape(author_contact), s["small"])]
    story.append(PageBreak())

    # --- 2. RESUMEN EJECUTIVO ---
    story += [Paragraph("1. Resumen ejecutivo", s["section"]), _exec_summary(a, s, anon),
              Spacer(1, 6), _legend(s)]
    if a.actionable:
        story.append(Spacer(1, 6))
        story.append(Paragraph("Riesgos principales (en lenguaje de negocio)", s["card_title"]))
        story.append(Spacer(1, 6))
        for it in a.actionable[:5]:
            story.append(Paragraph(
                f'<font color="#0C7B92">•</font>&nbsp;&nbsp;<b>{escape(_sc(it.title, it))}:</b> '
                f'{escape(_sc(it.impact, it))}', s["biz"]))
        if plan:
            first = plan[0]
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                f"<b>Por dónde empezar:</b> “{escape(first.title)}” (severidad "
                f"{SEV_LABEL.get(first.severity, first.severity).lower()}, esfuerzo {escape(first.effort)}).",
                s["biz_lead"]))

    # --- 2. INVENTARIO DE ACTIVOS DESCUBIERTOS (con atribución) ---
    story.append(PageBreak())
    story.append(Paragraph("2. Inventario de activos descubiertos", s["section"]))
    story.append(Paragraph(
        "Cada activo (dominio, subdominio o IP) con cómo se descubrió y a quién pertenece. Las IPs de "
        "proveedores de hosting o de hosts compartidos NO se atribuyen automáticamente a la organización: "
        "cuando no es claro, se marca \"A verificar\".", s["small"]))
    story.append(Spacer(1, 6))
    inv_t, inv_n = _inventory_table(findings, domain.domain, s, anon)
    story.append(inv_t)
    if inv_n > 40:
        story.append(Paragraph(f"(+{inv_n - 40} activos más)", s["small"]))

    # --- 3. MAPA DE CONEXIONES (grafo embebido en página HORIZONTAL, para que entre mejor) ---
    story.append(NextPageTemplate("L"))
    story.append(PageBreak())
    story.append(Paragraph("3. Mapa de conexiones", s["section"]))
    story.append(Paragraph(
        "Cómo se relacionan los activos: qué IP resuelve cada dominio/subdominio, qué proveedor aloja "
        "cada IP, los servidores de correo y los dominios parecidos. La leyenda está dentro de la imagen.",
        s["small"]))
    story.append(Spacer(1, 6))
    if graph_png:
        story.append(_graph_flowable(graph_png, max_w=landscape(A4)[0] - 4 * cm))
    else:
        story.append(Paragraph("No hay suficientes conexiones para dibujar el mapa.", s["body"]))

    # --- 4. TABLA DE HALLAZGOS PRIORIZADA (vuelve a VERTICAL) ---
    story.append(NextPageTemplate("P"))
    story.append(PageBreak())
    story.append(Paragraph("4. Tabla de hallazgos priorizada", s["section"]))
    if a.actionable:
        story.append(_prio_table(a, s))
    else:
        story.append(Paragraph("No se identificaron hallazgos accionables.", s["body"]))

    # --- 5. DETALLE POR HALLAZGO (la parte que se paga) ---
    story.append(PageBreak())
    story.append(Paragraph("5. Detalle por hallazgo", s["section"]))
    if a.actionable:
        for it in a.actionable:
            story.append(_card(it, teaser=False, s=s, anon=anon))
            story.append(Spacer(1, 7))
    else:
        story.append(Paragraph("Sin hallazgos accionables.", s["body"]))

    # Indicadores informativos (inventario)
    if a.informational:
        story.append(Paragraph("Indicadores informativos (inventario)", s["card_title"]))
        for it in a.informational:
            hist = " · histórico" if it.historical else ""
            story.append(Paragraph(f"• {escape(_sc(it.title, it))}{hist}", s["small"]))

    # --- 5/6. PLAN DE REMEDIACIÓN PRIORIZADO (quick wins arriba) ---
    story.append(PageBreak())
    story.append(Paragraph("6. Plan de remediación priorizado", s["section"]))
    if plan:
        story.append(_plan_table(plan, s))
        story.append(Spacer(1, 4))
        story.append(Paragraph("Orden sugerido: primero lo de mayor impacto y menor esfuerzo "
                               "(quick wins).", s["small"]))
    else:
        story.append(Paragraph("Sin acciones pendientes.", s["body"]))

    # Panorama por área (complemento)
    story.append(Paragraph("Áreas de exposición", s["section"]))
    story.append(_areas(a, s))

    # --- 7. CAMBIOS (monitoreo recurrente) ---
    if changes is not None:
        story.append(PageBreak())
        story.append(Paragraph("7. Qué cambió desde el informe anterior", s["section"]))
        story += _changes_block(changes, s, anon)

    # --- METODOLOGÍA Y ALCANCE (anexo: 8 si hay cambios, si no 7) ---
    story.append(Paragraph(f"{'8' if changes is not None else '7'}. Metodología y alcance", s["section"]))
    story += _methodology(scan, s)

    return _render(story, BytesIO(), brand, contact)
