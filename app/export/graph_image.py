"""Render server-side del Grafo de Conexiones para el informe (imagen estática).

Reusa las entidades/relaciones que YA construye graph_builder (tablas Entity/Edge);
no rehace la lógica del grafo, solo dibuja una vista legible para el informe. Opcional:
agrega los dominios parecidos (typosquatting) desde los findings.

Sin dependencias de pago ni nuevas: networkx (layout) + Pillow (dibujo) -> PNG bytes,
que se embeben en HTML (base64) y en el PDF (reportlab Image).
"""
from __future__ import annotations

import os
from io import BytesIO

import networkx as nx
from PIL import Image, ImageDraw, ImageFont
from sqlalchemy import select

from app.export.branding import DOC_BG_RGB
from storage.database import get_session
from storage.models import Edge, Entity

RELEVANT = {"domain", "subdomain", "ip", "asn", "certificate", "typo"}
MAX_NODES = 36

# Paleta CLARA del informe (mismo fondo #FAFAF9, teal profundo) — el grafo es PARTE
# del documento, no una imagen pegada.
_BG = DOC_BG_RGB                     # #FAFAF9 (claro)
_LABEL = (26, 29, 36)               # charcoal — etiquetas oscuras legibles
_MUTED = (107, 114, 128)            # texto secundario de la leyenda
_GRID = (229, 231, 235)             # divisores hairline gris claro
_EDGE = (180, 186, 196)             # arista por defecto (gris media)
_HALO = DOC_BG_RGB                  # contorno del nodo = color de fondo (separa de aristas)
_FONTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets", "fonts"))

# (color RGB, forma, radio, etiqueta de leyenda) por tipo — paleta clara del informe.
TYPE_STYLE = {
    "domain":      ((12, 123, 146),  "circle", 11, "Dominio / servidor"),
    "subdomain":   ((37, 99, 235),   "circle", 9,  "Subdominio"),
    "ip":          ((192, 138, 30),  "square", 11, "Direccion IP"),
    "asn":         ((107, 114, 128), "square", 11, "Proveedor / organizacion"),
    "certificate": ((13, 148, 136),  "circle", 9,  "Certificado compartido"),
    "typo":        ((217, 84, 59),   "circle", 9,  "Dominio parecido (typosquat)"),
}
APEX_STYLE = ((11, 94, 110), "circle", 18, "Dominio principal")

REL_LABEL = {
    "resolves_to": "resuelve a", "belongs_to": "pertenece a (proveedor)",
    "child_of": "subdominio de", "has_mx": "correo (MX)", "has_ns": "DNS (NS)",
    "links_to": "enlaza a", "shares_with": "comparte certificado",
    "has_cert": "tiene certificado", "parecido_a": "parecido a (typosquat)",
}
REL_COLOR = {
    "resolves_to": (192, 138, 30), "belongs_to": (130, 138, 152), "child_of": (60, 120, 200),
    "has_mx": (13, 148, 136), "has_ns": (120, 90, 180), "links_to": (150, 158, 170),
    "shares_with": (13, 148, 136), "has_cert": (13, 148, 136), "parecido_a": (217, 84, 59),
}


def _font(size: int, bold: bool = False):
    # Fuentes de marca (Satoshi) para que el grafo combine con el documento.
    cands = [os.path.join(_FONTS_DIR, "Satoshi-Bold.ttf" if bold else "Satoshi-Medium.ttf"),
             r"C:\Windows\Fonts\arialbd.ttf", r"C:\Windows\Fonts\arial.ttf",
             r"C:\Windows\Fonts\segoeui.ttf", "DejaVuSans.ttf", "arial.ttf"]
    for p in cands:
        try:
            return ImageFont.truetype(p, size)
        except Exception:
            continue
    return ImageFont.load_default()


async def _load(scan_id: str):
    async with get_session() as s:
        ents = list((await s.execute(select(Entity).where(Entity.scan_id == scan_id))).scalars().all())
        edges = list((await s.execute(select(Edge).where(Edge.scan_id == scan_id))).scalars().all())
    by_id = {e.id: e for e in ents}
    edge_tuples = []
    for ed in edges:
        src, tgt = by_id.get(ed.source_id), by_id.get(ed.target_id)
        if src and tgt:
            edge_tuples.append(((src.type, src.value), (tgt.type, tgt.value), ed.relation))
    nodes = {(e.type, e.value): e.value for e in ents}
    return nodes, edge_tuples


def _augment_typo(findings, apex_key, nodes, edges, limit=5):
    if not findings:
        return
    count = 0
    for f in findings:
        if count >= limit:
            break
        if not (f.fingerprint or "").startswith("brand|typosquat_group|"):
            continue
        for line in (f.evidence or "").splitlines():
            if count >= limit:
                break
            host = line.split("|")[0].strip().lower()
            if host and "." in host:
                key = ("typo", host)
                if key not in nodes:
                    nodes[key] = host
                    edges.append((apex_key, key, "parecido_a"))
                    count += 1


SUBDOMAIN_CAP = 20   # más subdominios que esto se resumen en un nodo "(+N)"


def _trunc(s: str, n: int = 26) -> str:
    return s if len(s) <= n else s[: n - 1] + "."


def _label(key, apex: str, anon=None) -> str:
    """Etiqueta legible. A los hosts del propio dominio les saca el sufijo del apex
    (webmail.sanatoriointernacional.com.py -> 'webmail'). Los dominios/orgs de TERCEROS se
    anonimizan ('Tercero N') si se pasa `anon`; las IPs y los dominios parecidos (typo) no."""
    v = str(key[1])
    if v == apex:
        return _trunc(v, 32)
    if key[0] in ("subdomain", "domain") and apex and v.endswith("." + apex):
        return _trunc(v[: -(len(apex) + 1)], 24)        # activo propio (apex/subdominio)
    # Tercero: cualquier dominio/host/proveedor NO propio (incl. nodos tipo 'subdomain'
    # que en realidad son vecinos co-resueltos). Los typo y las IPs no se anonimizan.
    if anon is not None and key[0] in ("domain", "subdomain", "asn"):
        return _trunc(anon.label(v), 24)
    return _trunc(v, 24)


async def render_scan_graph_png(scan_id: str, findings=None, apex: str = "", anon=None) -> bytes | None:
    """PNG bytes del grafo del scan, o None si no hay datos suficientes. Si se pasa `anon`
    (Anonymizer), los nodos de terceros (dominios/proveedores) salen como 'Tercero N'."""
    apex = (apex or "").strip().lower()
    nodes, edges = await _load(scan_id)

    nodes = {k: v for k, v in nodes.items() if k[0] in RELEVANT}
    edges = [(a, b, r) for (a, b, r) in edges if a in nodes and b in nodes]

    apex_key = ("domain", apex) if apex else None
    if apex_key and apex_key not in nodes:
        nodes[apex_key] = apex
    if apex_key:
        _augment_typo(findings, apex_key, nodes, edges)
        edges = [(a, b, r) for (a, b, r) in edges if a in nodes and b in nodes]

    if len(nodes) < 2 or not edges:
        return None

    deg: dict = {k: 0 for k in nodes}
    for a, b, _ in edges:
        deg[a] = deg.get(a, 0) + 1
        deg[b] = deg.get(b, 0) + 1

    # Resumir subdominios cuando son muchos (clutter): conservar los más conectados
    # y agrupar el resto en un nodo "+N subdominios".
    subs = [k for k in nodes if k[0] == "subdomain"]
    if len(subs) > SUBDOMAIN_CAP and apex_key:
        keep_subs = set(sorted(subs, key=lambda k: -deg.get(k, 0))[:SUBDOMAIN_CAP])
        drop = set(subs) - keep_subs
        for k in drop:
            nodes.pop(k, None)
        edges = [(a, b, r) for (a, b, r) in edges if a not in drop and b not in drop]
        summ = ("subdomain", f"+{len(drop)} subdominios")
        nodes[summ] = f"+{len(drop)} subdominios"
        edges.append((apex_key, summ, "child_of"))

    # Backstop por si todavía hay demasiados nodos
    if len(nodes) > MAX_NODES:
        ranked = sorted(nodes, key=lambda k: -deg.get(k, 0))
        keep = set(ranked[:MAX_NODES])
        if apex_key and apex_key not in keep:
            keep = set(ranked[:MAX_NODES - 1]) | {apex_key}
        nodes = {k: v for k, v in nodes.items() if k in keep}
        edges = [(a, b, r) for (a, b, r) in edges if a in nodes and b in nodes]

    g = nx.Graph()
    g.add_nodes_from(nodes.keys())
    for a, b, _r in edges:
        g.add_edge(a, b)
    try:
        pos = nx.kamada_kawai_layout(g)        # mejor reparto (usa scipy)
    except Exception:
        try:
            pos = nx.spring_layout(g, seed=42, k=2.4 / (len(nodes) ** 0.5), iterations=220)
        except Exception:
            pos = nx.circular_layout(g)

    return _draw(nodes, edges, pos, apex_key, anon)


def _draw(nodes, edges, pos, apex_key, anon=None) -> bytes:
    W, H = 1760, 1120
    TITLE_H, LEGEND_H, PAD = 28, 188, 140
    area_top, area_bot = TITLE_H, H - LEGEND_H                 # y crece hacia abajo (PIL)
    apex = apex_key[1] if apex_key else ""

    xs = [p[0] for p in pos.values()]
    ys = [p[1] for p in pos.values()]
    minx, maxx, miny, maxy = min(xs), max(xs), min(ys), max(ys)
    spanx = (maxx - minx) or 1.0
    spany = (maxy - miny) or 1.0

    def X(p):
        return PAD + (p[0] - minx) / spanx * (W - 2 * PAD)

    def Y(p):
        return area_top + (p[1] - miny) / spany * (area_bot - area_top)

    img = Image.new("RGB", (W, H), _BG)
    dr = ImageDraw.Draw(img)
    f_node = _font(19)
    f_apex = _font(23, bold=True)
    f_leg = _font(18)
    f_legb = _font(19, bold=True)

    # Aristas
    for a, b, r in edges:
        pa, pb = pos[a], pos[b]
        dr.line([X(pa), Y(pa), X(pb), Y(pb)], fill=REL_COLOR.get(r, _EDGE), width=2)

    # Nodos + etiquetas
    for key, label in nodes.items():
        x, y = X(pos[key]), Y(pos[key])
        is_apex = key == apex_key
        color, shape, rad, _lbl = (APEX_STYLE if is_apex else
                                   TYPE_STYLE.get(key[0], ((100, 116, 139), "circle", 9, "")))
        box = [x - rad, y - rad, x + rad, y + rad]
        if shape == "square":
            dr.rectangle(box, fill=color, outline=_HALO, width=2)
        else:
            dr.ellipse(box, fill=color, outline=_HALO, width=2)
        # Etiqueta hacia adentro: los nodos del lado derecho la llevan a su izquierda
        # para no salirse del lienzo.
        font = f_apex if is_apex else f_node
        lbl = _label(key, apex, anon)
        try:
            tw = dr.textlength(lbl, font=font)
        except Exception:
            tw = len(lbl) * 9
        lx = (x - rad - 5 - tw) if x > W * 0.64 else (x + rad + 5)
        dr.text((lx, y - 10), lbl, fill=_LABEL, font=font)

    _legend(dr, nodes, edges, W, H, LEGEND_H, f_legb, f_leg)

    buf = BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _legend(dr, nodes, edges, W, H, legend_h, f_b, f_n):
    base = H - legend_h
    dr.line([40, base, W - 40, base], fill=_GRID, width=1)
    y = base + 14
    dr.text((40, y), "Referencias (tipos de activo):", fill=_MUTED, font=f_b)
    y += 30

    types_in = {k[0] for k in nodes}
    x = 40
    items = [("apex", APEX_STYLE)] + [(t, TYPE_STYLE[t]) for t in TYPE_STYLE if t in types_in]
    seen = set()
    for _t, (color, shape, _rad, lbl) in items:
        if lbl in seen:
            continue
        seen.add(lbl)
        if shape == "square":
            dr.rectangle([x, y, x + 16, y + 16], fill=color)
        else:
            dr.ellipse([x, y, x + 16, y + 16], fill=color)
        dr.text((x + 22, y - 1), lbl, fill=_LABEL, font=f_n)
        x += 40 + len(lbl) * 9.5
        if x > W - 320:
            x, y = 40, y + 30

    # Relaciones presentes
    rels_in = []
    for _, _, r in edges:
        if r not in rels_in:
            rels_in.append(r)
    y += 46
    dr.text((40, y), "Conexiones:", fill=_MUTED, font=f_b)
    y += 28
    x = 40
    for r in rels_in:
        lbl = REL_LABEL.get(r, r)
        dr.line([x, y + 8, x + 26, y + 8], fill=REL_COLOR.get(r, (203, 213, 225)), width=4)
        dr.text((x + 32, y - 1), lbl, fill=_LABEL, font=f_n)
        x += 56 + len(lbl) * 9.5
        if x > W - 280:
            x, y = 40, y + 28
