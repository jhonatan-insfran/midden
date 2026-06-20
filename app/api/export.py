"""Endpoints de export del reporte de un scan: XML (procesable), HTML y PDF (legibles)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import func, select

from app.core.diff import active_findings, get_scan_findings, ok_collectors_of_scan
from app.export.anonymize import Anonymizer
from app.export.graph_image import render_scan_graph_png
from app.export.html_report import build_html_report
from app.export.pdf_report import build_full_pdf
from app.export.report_data import compute_changes
from app.export.xml_report import build_report
from config import settings
from storage.database import get_session
from storage.models import Client, Domain, Scan

router = APIRouter(prefix="/api", tags=["export"])


async def _load_scan_context(scan_id: str):
    """Carga (scan, domain, client_name, findings, verified_until) o lanza 404.

    DATOS: SIEMPRE los hallazgos ACTIVOS ACUMULADOS del TARGET (la verdad completa: incluye el
    breach y todo lo activo), NO el snapshot del escaneo elegido. El `scan` solo aporta la FECHA
    mostrada (lo elige el selector). `verified_until` = escaneo done más reciente del dominio,
    para mostrar el rango honesto investigado→última verificación."""
    async with get_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            raise HTTPException(404, "Scan no encontrado")
        domain = await session.get(Domain, scan.domain_id)
        client = await session.get(Client, domain.client_id) if domain else None
        client_name = client.name if client else ""
        verified_until = (await session.execute(
            select(func.max(Scan.started_at)).where(
                Scan.domain_id == scan.domain_id, Scan.status == "done")
        )).scalar()
    # Hallazgos ACTIVOS del target (verdad acumulada), no el snapshot de un escaneo.
    findings = await active_findings(domain.id) if domain else []
    return scan, domain, client_name, findings, verified_until


async def _changes_vs_previous(scan, findings):
    """Diff contra el scan completado anterior del mismo dominio (para monitoreo).
    Devuelve un objeto Changes, o None si no hay informe previo."""
    async with get_session() as session:
        prev = (await session.execute(
            select(Scan).where(
                Scan.domain_id == scan.domain_id, Scan.status == "done",
                Scan.started_at < scan.started_at,
            ).order_by(Scan.started_at.desc())
        )).scalars().first()
    if not prev:
        return None
    prev_findings = await get_scan_findings(prev.id)
    ok_sources = await ok_collectors_of_scan(scan.id)
    return compute_changes(findings, prev_findings, ok_sources)


@router.get("/scans/{scan_id}/export.xml")
async def export_scan_xml(scan_id: str) -> Response:
    scan, domain, client_name, findings, _verified = await _load_scan_context(scan_id)
    xml = build_report(scan, domain, client_name, findings)
    filename = f"recon_{domain.domain}_{scan_id[:8]}.xml"
    return Response(
        content=xml,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def report_scan_html(scan_id: str, changes: bool = Query(False)) -> HTMLResponse:
    """Informe completo legible. `changes=true` agrega la sección de monitoreo
    'qué cambió desde el informe anterior' (si hay un escaneo previo)."""
    scan, domain, client_name, findings, verified_until = await _load_scan_context(scan_id)
    ch = await _changes_vs_previous(scan, findings) if changes else None
    anon = Anonymizer(domain.domain).prime(findings)   # terceros -> "Tercero N" consistente
    graph = await render_scan_graph_png(scan_id, findings, domain.domain, anon=anon)
    html_doc = build_html_report(scan, domain, client_name, findings, ch, graph_png=graph,
                                 anon=anon, verified_until=verified_until)
    return HTMLResponse(content=html_doc, headers=_NO_CACHE)


# Reportes: el contenido se regenera en cada request (depende de los hallazgos en DB y
# de las correcciones de texto al render). Sin esto el navegador cachea el PDF/HTML por
# URL y re-sirve una versión vieja descargada antes (causa típica de "sigue saliendo el
# texto viejo"). no-store fuerza una descarga fresca siempre.
_NO_CACHE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache", "Expires": "0"}


def _pdf_response(pdf: bytes, filename: str) -> Response:
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', **_NO_CACHE},
    )


@router.get("/scans/{scan_id}/report.pdf")
async def report_pdf(scan_id: str, changes: bool = Query(False)) -> Response:
    """Informe completo como PDF descargable. `changes=true` agrega la sección de
    monitoreo 'qué cambió desde el informe anterior' (si hay un escaneo previo)."""
    scan, domain, client_name, findings, verified_until = await _load_scan_context(scan_id)
    ch = await _changes_vs_previous(scan, findings) if changes else None
    anon = Anonymizer(domain.domain).prime(findings)   # terceros -> "Tercero N" consistente
    graph = await render_scan_graph_png(scan_id, findings, domain.domain, anon=anon)
    pdf = build_full_pdf(scan, domain, client_name, findings,
                         settings.report_brand, settings.report_contact, ch, graph_png=graph,
                         anon=anon, verified_until=verified_until)
    return _pdf_response(pdf, f"informe_{domain.domain}_{scan_id[:8]}.pdf")
