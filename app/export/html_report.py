"""Informe COMPLETO (pagado) en HTML — entregable premium.

A diferencia del teaser (oculta ubicación y no trae remediación), este informe
revela el DÓNDE exacto, el CÓMO se arregla, el resumen ejecutivo y un plan de
remediación priorizado. Reusa report_data.analyze() y la biblioteca de remediación.

8 secciones: portada · resumen ejecutivo · tabla priorizada · detalle por hallazgo ·
histórico vs activo · plan priorizado · metodología/alcance · (opcional) cambios.
"""
from __future__ import annotations

import base64
import html
import re

from app.core.exposure import compute_exposure
from app.export.asset_inventory import build_inventory
from app.export.branding import score_dial_png
from app.export.remediation import EFFORT_RANK
from app.export.report_data import Changes, Item, analyze, scrub_analysis
from config import settings
from storage.models import Domain, Finding, Scan

# Paleta CLARA / PREMIUM (off-white · teal profundo · charcoal) — PDF y grafo igual.
_ATTR_COLOR = {"objetivo": "#0C7B92", "proveedor": "#2563EB",
               "compartido": "#C08A1E", "verificar": "#D9543B"}

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SEV_LABEL = {"high": "Alta", "medium": "Media", "low": "Baja", "info": "Info"}
_SEV_COLOR = {"high": "#D9543B", "medium": "#C08A1E", "low": "#2563EB", "info": "#6B7280"}
_EFFORT_COLOR = {"bajo": "#0C7B92", "medio": "#C08A1E", "alto": "#D9543B"}
_CAT_LABEL = {
    "subdomain": "Subdominios", "dns": "DNS", "email": "Correo / Spoofing",
    "exposure": "Exposición", "tech": "Tecnología", "archive": "Histórico (archive)",
    "infra": "Infraestructura / IPs", "brand": "Suplantación / Marca",
    "contact": "Contacto",
}
# Riesgo de negocio por categoría (para el resumen ejecutivo, sin jerga)
_BIZ_RISK = {
    "email": "suplantación de la institución por correo (fraude a pacientes/clientes en tu nombre)",
    "brand": "phishing con dominios parecidos al tuyo (suplantación de marca)",
    "tech": "robo de datos por software con vulnerabilidades públicas conocidas",
    "exposure": "acceso no autorizado a archivos o paneles expuestos",
    "infra": "intercepción de tráfico o pérdida de confianza por configuración débil",
    "subdomain": "toma de control de subdominios para alojar contenido malicioso",
    "dns": "debilidades de configuración que facilitan la suplantación",
}

_URL_RE = re.compile(r"(https?://[^\s<]+)")


def _linkify(text: str) -> str:
    return _URL_RE.sub(r'<a href="\1" target="_blank" rel="noopener">\1</a>', html.escape(text))


def _sev_badge(sev: str) -> str:
    c = _SEV_COLOR.get(sev, "#5a6472")
    return (f'<span style="background:{c};color:#fff;font-weight:700;padding:2px 8px;'
            f'border-radius:5px;font-size:0.72rem;">{_SEV_LABEL.get(sev, sev).upper()}</span>')


def _effort_badge(effort: str) -> str:
    c = _EFFORT_COLOR.get(effort, "#64748b")
    return (f'<span style="border:1px solid {c};color:{c};font-weight:700;padding:1px 7px;'
            f'border-radius:4px;font-size:0.72rem;text-transform:capitalize;">{html.escape(effort)}</span>')


def _estado(it: Item) -> str:
    return ("Histórico - verificar" if it.historical else "Activo")


def _plan_order(actionable: list[Item]) -> list[Item]:
    """Quick wins arriba: por severidad (desc) y a igual severidad, menor esfuerzo primero."""
    return sorted(actionable, key=lambda i: (_SEV_RANK.get(i.severity, 9),
                                             EFFORT_RANK.get(i.effort, 1)))


def _inventory_html(findings: list[Finding], apex: str, anon=None) -> str:
    inv = build_inventory(findings, apex, anon)
    if not inv:
        return "<p class='muted'>No se inventariaron activos en este escaneo.</p>"
    rows = []
    for asset in inv[:50]:
        col = _ATTR_COLOR.get(asset.attr_kind, "#64748b")
        chip = (f'<span style="background:{col}1a;color:{col};border:1px solid {col}55;'
                f'padding:1px 8px;border-radius:10px;font-size:0.74rem;font-weight:600;">'
                f'{html.escape(asset.attribution)}</span>')
        hall = (f'{asset.n_findings} {_sev_badge(asset.worst_sev)}' if asset.n_findings else
                '<span class="muted">0</span>')
        rows.append(f"""<tr>
          <td style="font-family:ui-monospace,monospace;font-size:0.82rem">{html.escape(asset.asset)}</td>
          <td>{html.escape(asset.kind)}</td>
          <td style="font-size:0.82rem">{html.escape(asset.source)}</td>
          <td>{chip}</td>
          <td style="white-space:nowrap">{hall}</td>
        </tr>""")
    extra = (f"<p class='muted' style='font-size:0.8rem;margin-top:6px'>(+{len(inv) - 50} activos más)</p>"
             if len(inv) > 50 else "")
    return (f"""<table class="rep-table">
      <thead><tr><th>Activo</th><th>Tipo</th><th>Cómo se descubrió</th><th>Atribución</th><th>Hallazgos</th></tr></thead>
      <tbody>{"".join(rows)}</tbody></table>{extra}""")


def build_html_report(
    scan: Scan, domain: Domain, client_name: str, findings: list[Finding],
    changes: Changes | None = None, graph_png: bytes | None = None, anon=None,
    verified_until=None,
) -> str:
    a = analyze(findings)
    # Anonimiza dominios de terceros en TODOS los textos de los Items (no en marca/typosquat).
    scrub_analysis(a, anon)
    # Dial del puntaje de exposición (mismo cálculo canónico que la app/PDF).
    score, level = compute_exposure(findings)
    dial_b64 = base64.b64encode(score_dial_png(score, level)).decode("ascii")

    def _sc(text: str, item) -> str:
        """Anonimiza terceros en textos del informe, salvo en typosquatting (se muestra)."""
        return anon.scrub(text) if (anon is not None and item.category != "brand") else text
    sev = a.sev_counts
    # Fecha = rango HONESTO de escaneos reales (los DATOS son los activos acumulados del target).
    from app.export.report_data import fmt_doc_dates
    scan_date = fmt_doc_dates(scan.started_at, verified_until, fmt="%d/%m/%Y %H:%M")
    author_contact = settings.report_contact

    # ── Postura general (2-3 frases) ──────────────────────────────────────────
    if sev["high"] > 0:
        risk_level, risk_color = "ALTO", _SEV_COLOR["high"]
        postura = (f"La revisión externa de <strong>{html.escape(domain.domain)}</strong> identificó "
                   f"<strong>{a.actionable_total}</strong> hallazgo(s) accionable(s), de los cuales "
                   f"<strong>{sev['high']}</strong> son de severidad alta. La postura general es "
                   f"<strong style='color:{risk_color}'>ALTA</strong>: hay puntos que un atacante podría "
                   f"aprovechar sin acceder a los sistemas. Se recomienda priorizar su corrección.")
    elif sev["medium"] > 0:
        risk_level, risk_color = "MEDIO", _SEV_COLOR["medium"]
        postura = (f"La revisión externa de <strong>{html.escape(domain.domain)}</strong> identificó "
                   f"<strong>{a.actionable_total}</strong> hallazgo(s) accionable(s), sin exposiciones de "
                   f"severidad alta. La postura general es <strong style='color:{risk_color}'>MEDIA</strong>: "
                   f"hay debilidades que conviene mitigar a corto plazo.")
    elif sev["low"] > 0:
        risk_level, risk_color = "BAJO", _SEV_COLOR["low"]
        postura = (f"La revisión externa de <strong>{html.escape(domain.domain)}</strong> encontró solo "
                   f"hallazgos menores. La postura general es <strong style='color:{risk_color}'>BAJA</strong>; "
                   f"se aconseja aplicar las buenas prácticas indicadas.")
    else:
        risk_level, risk_color = "MÍNIMO", _SEV_COLOR["info"]
        postura = (f"La revisión externa de <strong>{html.escape(domain.domain)}</strong> no encontró "
                   f"hallazgos accionables. La postura general es <strong style='color:{risk_color}'>MÍNIMA</strong>. "
                   f"Se recomienda mantener revisiones periódicas.")

    # ── 3-5 riesgos principales en lenguaje de negocio ────────────────────────
    biz_lines = []
    seen_biz: set[str] = set()
    for it in a.actionable:
        risk = _BIZ_RISK.get(it.category)
        if risk and risk not in seen_biz:
            seen_biz.add(risk)
            biz_lines.append(
                f"<li style='margin-bottom:12px'><strong style='color:var(--bright)'>"
                f"{html.escape(it.title)}:</strong> {html.escape(_sc(it.impact, it))}</li>")
        if len(biz_lines) >= 5:
            break
    biz_html = ("<ul style='margin:16px 0 4px;padding-left:22px;line-height:1.7;font-size:.96rem;color:var(--dim)'>"
                + "".join(biz_lines) + "</ul>"
                if biz_lines else "<p class='muted'>Sin riesgos accionables relevantes.</p>")

    # ── Recomendación de prioridad ────────────────────────────────────────────
    plan = _plan_order(a.actionable)
    prioridad_html = ""
    if plan:
        first = plan[0]
        prioridad_html = (f"<p style='margin:14px 0 0'><strong>Por dónde empezar:</strong> "
                          f"“{html.escape(first.title)}” (severidad {_SEV_LABEL.get(first.severity, first.severity).lower()}, "
                          f"esfuerzo {html.escape(first.effort)}). Ver el plan priorizado más abajo.</p>")

    # ── Tabla de hallazgos priorizada ─────────────────────────────────────────
    prio_rows = []
    for it in a.actionable:
        prio_rows.append(f"""
        <tr>
          <td>{_sev_badge(it.severity)}</td>
          <td><strong>{html.escape(it.title)}</strong></td>
          <td>{html.escape(_CAT_LABEL.get(it.category, it.category))}</td>
          <td>{html.escape(_estado(it))}</td>
          <td>{_effort_badge(it.effort)}</td>
        </tr>""")
    prio_table = (f"""<table class="rep-table">
      <thead><tr><th>Severidad</th><th>Hallazgo</th><th>Categoría</th><th>Estado</th><th>Esfuerzo</th></tr></thead>
      <tbody>{"".join(prio_rows)}</tbody></table>""" if prio_rows
      else "<p class='muted'>No se identificaron hallazgos accionables.</p>")

    # ── Detalle por hallazgo (la parte que se paga) ───────────────────────────
    detail_blocks = []
    for it in a.actionable:
        sev_color = _SEV_COLOR.get(it.severity, "#5a6472")
        hist = ('<div class="hist-tag">HISTÓRICO - requiere verificación, no implica exposición activa hoy</div>'
                if it.historical else "")
        # Dónde: ubicaciones exactas
        donde = ""
        if it.where:
            locs = "".join(f"<li>{_linkify(_sc(w, it))}</li>" for w in it.where[:15])
            extra = f"<li class='muted'>(+{len(it.where) - 15} más)</li>" if len(it.where) > 15 else ""
            donde = f"<div class='block'><span class='block-k'>Dónde</span><ul class='where'>{locs}{extra}</ul></div>"
        # Evidencia (de los miembros)
        ev_lines = [html.escape(_sc(m.evidence.splitlines()[0][:200].replace("—", "-"), it))
                    for m in it.members[:8] if m.evidence]
        evid = (f"<div class='block'><span class='block-k'>Evidencia</span>"
                f"<pre class='evidence'>{'<br>'.join(ev_lines)}</pre></div>" if ev_lines else "")
        ref = (f"<div class='block'><span class='block-k'>Referencia</span> {_linkify(it.reference)}</div>"
               if it.reference else "")
        detail_blocks.append(f"""
        <div class="finding">
          <div class="finding-head">
            {_sev_badge(it.severity)}
            <span class="cat">{html.escape(_CAT_LABEL.get(it.category, it.category))}</span>
            <span class="effort-inline">esfuerzo: {_effort_badge(it.effort)}</span>
          </div>
          <div class="title">{html.escape(it.title)}</div>
          {hist}
          <div class="block"><span class="block-k">Por qué importa</span><div class="block-v">{html.escape(_sc(it.impact, it))}</div></div>
          {donde}
          {evid}
          <div class="block reco-block"><span class="block-k">Cómo se arregla</span><div class="block-v">{html.escape(it.remediation)}</div></div>
          {ref}
        </div>""")
    detail_html = "\n".join(detail_blocks) if detail_blocks else "<p class='muted'>Sin hallazgos accionables.</p>"

    # ── Plan de remediación priorizado (quick wins arriba) ────────────────────
    plan_rows = []
    for i, it in enumerate(plan, 1):
        plan_rows.append(f"""
        <tr>
          <td style="text-align:center;font-weight:700;color:#64748b">{i}</td>
          <td><strong>{html.escape(it.title)}</strong></td>
          <td>{_sev_badge(it.severity)}</td>
          <td>{_effort_badge(it.effort)}</td>
        </tr>""")
    plan_table = (f"""<table class="rep-table">
      <thead><tr><th>#</th><th>Acción</th><th>Severidad</th><th>Esfuerzo</th></tr></thead>
      <tbody>{"".join(plan_rows)}</tbody></table>
      <p class="muted" style="font-size:0.82rem;margin-top:8px">Orden sugerido: primero lo de mayor
      impacto y menor esfuerzo (quick wins).</p>""" if plan_rows
      else "<p class='muted'>Sin acciones pendientes.</p>")

    # ── Indicadores informativos (inventario) ─────────────────────────────────
    info_html = ""
    if a.informational:
        items = "".join(f"<li>{html.escape(_sc(it.title, it))}{' · histórico' if it.historical else ''}</li>"
                        for it in a.informational)
        info_html = (f"<h2 class='subsection-header'>Indicadores informativos (inventario)</h2>"
                     f"<p class='muted' style='font-size:0.85rem'>{a.info_total} indicador(es) sin acción "
                     f"inmediata, listados como inventario.</p><ul class='info-list'>{items}</ul>")

    # ── Sección de cambios (monitoreo) ────────────────────────────────────────
    changes_html = ""
    if changes is not None:
        _st = (lambda t: anon.scrub(t)) if anon is not None else (lambda t: t)
        new_blocks = "".join(
            f"<li>{_sev_badge(it.severity)} <strong>{html.escape(_st(it.title))}</strong></li>"
            for it in changes.new_items[:20]
        ) or "<li class='muted'>Sin hallazgos nuevos.</li>"
        resolved_blocks = "".join(
            f"<li>{html.escape(_st(f.title.replace('—', '-')))}</li>" for f in changes.resolved[:20]
        ) or "<li class='muted'>Ninguno resuelto.</li>"
        unverified = getattr(changes, "unverified", [])
        unverified_count = getattr(changes, "unverified_count", 0)
        unverified_blocks = "".join(
            f"<li>{html.escape(_st(f.title.replace('—', '-')))}</li>" for f in unverified[:20]
        ) or "<li class='muted'>Ninguno.</li>"
        changes_html = f"""
        <h1 class="section-header">7. Qué cambió desde el informe anterior</h1>
        <div class="summary">
          <div class="card"><div class="n" style="color:{_SEV_COLOR['high']}">+{changes.new_count}</div><div class="l">Nuevos</div></div>
          <div class="card"><div class="n" style="color:{_SEV_COLOR['info']}">{changes.persistent_count}</div><div class="l">Persistentes</div></div>
          <div class="card"><div class="n" style="color:#2f8f4e">-{changes.resolved_count}</div><div class="l">Resueltos</div></div>
          <div class="card"><div class="n" style="color:#e08c00">{unverified_count}</div><div class="l">Sin verificar</div></div>
        </div>
        <h2 class="subsection-header">Nuevos hallazgos accionables</h2>
        <ul class="info-list">{new_blocks}</ul>
        <h2 class="subsection-header">Resueltos (confirmado: la fuente re-chequeó)</h2>
        <ul class="info-list">{resolved_blocks}</ul>
        <h2 class="subsection-header">Sin verificar (su fuente no respondió; no se confirma arreglo)</h2>
        <ul class="info-list">{unverified_blocks}</ul>"""

    # ── Inventario de activos + Mapa de conexiones ────────────────────────────
    inventory_html = _inventory_html(findings, domain.domain, anon)
    if graph_png:
        b64 = base64.b64encode(graph_png).decode("ascii")
        graph_html = (f'<img src="data:image/png;base64,{b64}" alt="Mapa de conexiones" '
                      f'style="max-width:100%;border:1px solid rgba(255,255,255,.12);border-radius:10px">')
    else:
        graph_html = "<p class='muted'>No hay suficientes conexiones para dibujar el mapa.</p>"

    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe de Revisión de Seguridad - {html.escape(domain.domain)}</title>
<style>
  @import url("https://api.fontshare.com/v2/css?f[]=clash-display@600,500&f[]=satoshi@400,500,700&display=swap");
  @import url("https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap");
  * {{ box-sizing: border-box; }}
  :root {{
    --bg:#F1F1EF; --panel:#FFFFFF; --text:#1A1D24; --dim:#4B5563; --faint:#6B7280; --bright:#14161B;
    --accent:#0C7B92; --accent2:#2563EB; --border:#E5E7EB;
    --glass:#FAFAF9; --glass2:#FFFFFF;
    --fd:"Clash Display",system-ui,sans-serif; --fb:"Satoshi",system-ui,-apple-system,sans-serif;
    --fm:"JetBrains Mono",ui-monospace,monospace;
  }}
  html {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  body {{ font-family:var(--fb); color:var(--text); background:var(--bg); margin:0; padding:24px 0; line-height:1.55;
    background-image: radial-gradient(60vw 40vw at 86% 0%, rgba(12,123,146,.05), transparent 60%);
    background-attachment:fixed; background-repeat:no-repeat; }}
  .cover-page, .report-page {{ max-width:900px; margin:0 auto 24px; padding:56px 52px;
    background:var(--panel); border:1px solid var(--border); border-radius:16px; box-shadow:0 1px 4px rgba(20,22,28,.05); }}
  .cover-page {{ min-height:90vh; display:flex; flex-direction:column; justify-content:space-between; page-break-after:always; }}
  .cover-header {{ display:flex; justify-content:space-between; align-items:flex-start; }}
  .wordmark {{ font-family:var(--fd); font-weight:600; font-size:1.25rem; color:var(--accent); letter-spacing:.5px; }}
  .wordmark small {{ display:block; font-family:var(--fb); font-weight:400; font-size:.62rem; color:var(--faint);
    letter-spacing:.6px; text-transform:uppercase; margin-top:2px; }}
  .cover-confidential {{ color:var(--accent); border:1px solid color-mix(in srgb, var(--accent) 45%, transparent);
    padding:4px 12px; border-radius:999px; font-weight:700; font-size:.72rem; letter-spacing:1px; }}
  .cover-body {{ margin:auto 0; text-align:center; }}
  .cover-dial {{ width:196px; height:196px; margin:0 auto 24px; display:block; }}
  .cover-title {{ font-family:var(--fd); font-weight:600; font-size:2.3rem; color:var(--bright); line-height:1.1; margin:0 0 12px; }}
  .cover-subtitle {{ font-size:1.05rem; color:var(--dim); font-weight:400; margin:0 0 34px; }}
  .cover-info {{ display:grid; grid-template-columns:1fr 1fr; gap:14px 24px; text-align:left;
    background:var(--glass2); border:1px solid var(--border); border-radius:12px; padding:18px 22px; max-width:560px; margin:0 auto; }}
  .cover-info-item span {{ color:var(--accent); display:block; font-size:.68rem; font-weight:700;
    text-transform:uppercase; letter-spacing:.6px; margin-bottom:2px; }}
  .cover-info-item strong {{ color:var(--bright); font-weight:600; }}
  .cover-author {{ margin-top:28px; font-size:.9rem; color:var(--dim); text-align:center; }}
  .cover-author strong {{ color:var(--bright); }}
  .cover-footer {{ font-size:.82rem; color:var(--faint); border-top:1px solid var(--border);
    padding-top:18px; display:flex; justify-content:space-between; }}
  h1.section-header {{ font-family:var(--fd); font-weight:600; font-size:1.35rem; color:var(--bright);
    border-bottom:1px solid var(--border); padding-bottom:10px; margin:42px 0 18px; position:relative; }}
  h1.section-header::after {{ content:""; position:absolute; left:0; bottom:-1px; width:58px; height:2px; background:var(--accent); }}
  h2.subsection-header {{ font-family:var(--fd); font-weight:500; font-size:1.08rem; color:var(--text); margin:26px 0 10px; }}
  .summary {{ display:flex; gap:10px; margin:18px 0; flex-wrap:wrap; }}
  .card {{ flex:1; min-width:100px; background:var(--glass); border:1px solid var(--border); border-radius:12px; padding:14px; text-align:center; }}
  .card .n {{ font-family:var(--fd); font-size:1.7rem; font-weight:600; color:var(--bright); }}
  .card .l {{ font-size:.7rem; color:var(--faint); text-transform:uppercase; letter-spacing:.4px; }}
  .banner {{ border-radius:12px; padding:16px 18px; margin:16px 0; font-size:.9rem; line-height:1.5; }}
  .banner-exec {{ background:var(--glass); border:1px solid var(--border); color:var(--text); }}
  .banner-warn {{ background:color-mix(in srgb, var(--accent) 8%, transparent);
    border:1px solid color-mix(in srgb, var(--accent) 28%, transparent); color:var(--text); }}
  .rep-table {{ width:100%; border-collapse:collapse; margin-top:12px; }}
  .rep-table th {{ padding:9px 10px; text-align:left; font-size:.7rem; color:var(--faint);
    text-transform:uppercase; letter-spacing:.5px; border-bottom:1px solid var(--accent); }}
  .rep-table td {{ padding:9px 10px; border-bottom:1px solid var(--border); font-size:.86rem; vertical-align:middle; color:var(--dim); }}
  .rep-table td strong {{ color:var(--text); }}
  .finding {{ background:var(--glass); border:1px solid var(--border); border-radius:10px;
    padding:18px 20px; margin:14px 0; page-break-inside:avoid; }}
  .finding-head {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:.78rem; margin-bottom:8px; }}
  .cat {{ color:var(--accent); font-weight:600; }}
  .effort-inline {{ margin-left:auto; color:var(--faint); }}
  .title {{ font-family:var(--fd); font-weight:500; font-size:1.05rem; color:var(--bright); }}
  .hist-tag {{ color:#E5A93A; font-weight:700; font-size:.76rem; margin:6px 0; }}
  .block {{ margin-top:10px; }}
  .block-k {{ display:block; font-size:.68rem; text-transform:uppercase; letter-spacing:.5px; color:var(--accent); font-weight:700; margin-bottom:3px; }}
  .block-v {{ font-size:.9rem; color:var(--dim); }}
  .reco-block {{ background:color-mix(in srgb, var(--accent) 7%, transparent);
    border:1px solid color-mix(in srgb, var(--accent) 25%, transparent); border-radius:10px; padding:11px 13px; }}
  .reco-block .block-v {{ color:var(--text); }}
  .where {{ margin:0; padding-left:18px; font-size:.85rem; font-family:var(--fm); color:var(--dim); }}
  .where a {{ color:var(--accent); }}
  .evidence {{ background:#F3F4F6; color:#374151; padding:12px; border:1px solid var(--border); border-radius:8px;
    font-size:.8rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; margin:0; font-family:var(--fm); }}
  .evidence a {{ color:var(--accent); }}
  .info-list {{ columns:2; font-size:.85rem; color:var(--dim); padding-left:18px; }}
  .info-list li {{ margin-bottom:4px; }}
  .muted {{ color:var(--faint); }}
  a {{ color:var(--accent); }}
  footer {{ margin-top:40px; padding-top:16px; border-top:1px solid var(--border); color:var(--faint); font-size:.78rem; text-align:center; }}
  @media print {{
    body {{ padding:0; }}
    .cover-page, .report-page {{ border:none; border-radius:0; max-width:none; padding:24px 0; }}
    .finding, .summary {{ page-break-inside:avoid; }}
    .info-list {{ columns:1; }}
  }}
</style>
</head>
<body>

<!-- 1. PORTADA -->
<div class="cover-page">
  <div class="cover-header">
    <div style="font-size:.72rem;font-weight:700;letter-spacing:.9px;text-transform:uppercase;color:var(--faint)">Reconocimiento externo pasivo</div>
    <span class="cover-confidential">CONFIDENCIAL</span>
  </div>
  <div class="cover-body">
    <img class="cover-dial" src="data:image/png;base64,{dial_b64}" alt="Puntaje de exposición {score}/10 — {risk_level}">
    <h1 class="cover-title">{html.escape(settings.report_doc_title)}</h1>
    <h2 class="cover-subtitle">Revisión externa pasiva (OSINT) sobre información pública</h2>
    <div class="cover-info">
      <div class="cover-info-item"><span>Institución</span><strong>{html.escape(client_name)}</strong></div>
      <div class="cover-info-item"><span>Dominio</span><strong>{html.escape(domain.domain)}</strong></div>
      <div class="cover-info-item"><span>Postura general</span><strong style="color:{risk_color}">{risk_level}</strong></div>
      <div class="cover-info-item"><span>Fechas</span><strong>{html.escape(scan_date)}</strong></div>
    </div>
    <div class="cover-author">
      <strong>{html.escape(settings.report_author)}</strong> · Investigador de Seguridad<br>
      <span class="muted">{html.escape(author_contact)}</span>
    </div>
  </div>
  <div class="cover-footer">
    <div>Confidencial</div>
    <div>Informe ID: REP-{html.escape(scan.id[:8].upper())}</div>
  </div>
</div>

<!-- CUERPO -->
<div class="report-page">
  <h1 class="section-header" style="margin-top:0">1. Resumen ejecutivo</h1>
  <div class="banner banner-exec">{postura}</div>
  <div class="summary">
    <div class="card"><div class="n">{a.actionable_total}</div><div class="l">Accionables</div></div>
    <div class="card"><div class="n" style="color:{_SEV_COLOR['high']}">{sev['high']}</div><div class="l">Alta</div></div>
    <div class="card"><div class="n" style="color:{_SEV_COLOR['medium']}">{sev['medium']}</div><div class="l">Media</div></div>
    <div class="card"><div class="n" style="color:{_SEV_COLOR['low']}">{sev['low']}</div><div class="l">Baja</div></div>
    <div class="card"><div class="n" style="color:{_SEV_COLOR['info']}">{a.info_total}</div><div class="l">Informativos</div></div>
  </div>
  <h2 class="subsection-header">Riesgos principales (en lenguaje de negocio)</h2>
  {biz_html}
  {prioridad_html}

  <h1 class="section-header">2. Inventario de activos descubiertos</h1>
  <p class="muted" style="font-size:0.86rem">Cada activo (dominio, subdominio o IP) con cómo se
  descubrió y a quién pertenece. Las IPs de proveedores de hosting o de hosts compartidos NO se
  atribuyen automáticamente a la organización: cuando no es claro, se marca "A verificar".</p>
  {inventory_html}

  <h1 class="section-header">3. Mapa de conexiones</h1>
  <p class="muted" style="font-size:0.86rem">Cómo se relacionan los activos descubiertos: qué IP
  resuelve cada dominio/subdominio, qué proveedor aloja cada IP, los servidores de correo y los
  dominios parecidos. La leyenda está dentro de la imagen.</p>
  {graph_html}

  <h1 class="section-header">4. Tabla de hallazgos priorizada</h1>
  {prio_table}

  <h1 class="section-header">5. Detalle por hallazgo</h1>
  {detail_html}
  {info_html}

  <h1 class="section-header">6. Plan de remediación priorizado</h1>
  {plan_table}

  {changes_html}

  <h1 class="section-header">{'8' if changes is not None else '7'}. Metodología y alcance</h1>
  <div class="banner banner-warn">
    <strong>Cómo se hizo:</strong> revisión externa <strong>pasiva</strong> sobre información
    <strong>pública</strong> (registros DNS, certificados, buscadores, bases de datos públicas y las
    páginas públicas del propio sitio). <strong>No</strong> se accedió a ningún sistema, no se realizaron
    escaneos intrusivos ni intentos de explotación.
  </div>
  <p style="font-size:0.88rem;color:#334155">
    <strong>{html.escape(scan_date)}.</strong><br>
    <strong>Limitaciones:</strong> es una evaluación <strong>punto-en-el-tiempo</strong> de la exposición
    pública observable; no garantiza la ausencia total de riesgos ni cubre vulnerabilidades que requieran
    acceso autenticado o pruebas activas (eso corresponde a una auditoría con autorización firmada).
  </p>

  <footer>
    {html.escape(settings.report_doc_title)} · {html.escape(domain.domain)} · ID {html.escape(scan.id)} · Confidencial.<br>
    {html.escape(settings.report_author)} - Investigador de Seguridad · {html.escape(author_contact)}
  </footer>
</div>

</body>
</html>"""
