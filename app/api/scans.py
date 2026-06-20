"""Endpoints de scans: lanzar, consultar estado/progreso, listar findings,
y revisar/limpiar escaneos colgados (huerfanos sin tarea viva)."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.collectors.registry import (
    all_collectors, collector_catalog, is_passive_name, passive_collectors_for_categories,
)
from app.core.diff import get_scan_findings
from app.core.exposure import level_from_score
from app.core.scanner import ACTIVE_TASKS, rerun_collectors, run_scan, skip_collector, spawn
from app.schemas import (
    CollectorInfo, FindingOut, ScanDetail, ScanLaunch, ScanRerun, ScanOut,
)
from storage.database import get_session
from storage.models import Client, Domain, Scan

router = APIRouter(prefix="/api", tags=["scans"])


@router.get("/collectors", response_model=list[CollectorInfo])
async def list_collectors() -> list[dict]:
    """Catalogo de collectors disponibles (para que el frontend arme el picker)."""
    return collector_catalog()


@router.post("/domains/{domain_id}/scans", response_model=ScanOut, status_code=202)
async def launch_scan(domain_id: int, payload: ScanLaunch) -> Scan:
    """Lanza un scan pasivo o social asincrono. Devuelve el scan con status=running;
    el frontend hace polling de GET /scans/{id}.

    Para objetivos target_type='social', usa SOCIAL_COLLECTORS por defecto.
    El parametro maigret_all_sites controla el alcance de Maigret (500 vs 3000+).
    """
    async with get_session() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(404, "Dominio no encontrado")
        target = domain.domain
        target_type = domain.target_type or "domain"

    # Importar lista correcta según tipo de objetivo
    from app.collectors.registry import all_collectors, all_social_collectors
    if target_type == "social":
        available_list = [c for c in all_social_collectors() if c.is_available()]
    else:
        # include_optional=True: universo SELECCIONABLE (incluye opt-in como gitlab_secrets) para
        # validar una selección explícita; el set POR DEFECTO (abajo) sí excluye los opt-in.
        available_list = [c for c in all_collectors(include_optional=True) if c.is_available()]

    available = {c.name for c in available_list}

    if payload.collectors:
        chosen = [c for c in payload.collectors if c in available]
        if not chosen:
            raise HTTPException(400, "Ningun collector valido/disponible seleccionado")
    else:
        # Set por defecto: excluye los opt-in (enabled_by_default=False) para no ensuciar el scan.
        chosen = [c.name for c in available_list if getattr(c, "enabled_by_default", True)]

    async with get_session() as session:
        scan = Scan(
            id=str(uuid.uuid4()),
            domain_id=domain_id,
            mode="social" if target_type == "social" else "passive",
            status="queued",   # run_scan lo pasa a 'running' cuando arranca de verdad
        )
        session.add(scan)
        await session.flush()
        await session.refresh(scan)
        scan_id = scan.id

    # Tarea de fondo: corre fuera del request. spawn() guarda referencia fuerte
    # (create_task a secas puede ser recolectada por el GC y dejar el scan colgado)
    # y registra la tarea bajo el scan_id (deteccion de huerfanos / cancelar).
    spawn(run_scan(
        scan_id, domain_id, target, chosen,
        maigret_all_sites=payload.maigret_all_sites,
    ), scan_id=scan_id)

    async with get_session() as session:
        return await session.get(Scan, scan_id)


# ── Escaneos colgados: revisar y limpiar ──────────────────────────────────────
# OJO: estas rutas van ANTES de /scans/{scan_id} para que "stuck"/"cleanup-stuck"
# no se capturen como un scan_id.

@router.get("/scans/stuck")
async def list_stuck_scans() -> dict:
    """Scans en 'queued'/'running' con su contexto (dominio/cliente) y si estan
    HUERFANOS: figuran vivos en la BD pero NO tienen tarea corriendo en este
    proceso (reinicio del server, tarea perdida). Un huerfano nunca va a avanzar:
    hay que limpiarlo (cleanup) o reintentarlo."""
    async with get_session() as session:
        rows = (await session.execute(
            select(Scan, Domain, Client)
            .join(Domain, Scan.domain_id == Domain.id)
            .join(Client, Domain.client_id == Client.id)
            .where(Scan.status.in_(["queued", "running"]))
            .order_by(Scan.started_at)
        )).all()
        items = [{
            "scan_id": s.id,
            "status": s.status,
            "domain_id": d.id,
            "domain": d.domain,
            "client_id": c.id,
            "client_name": c.name,
            "started_at": s.started_at,
            "orphaned": s.id not in ACTIVE_TASKS,
        } for s, d, c in rows]
    return {
        "stuck": items,
        "orphaned_count": sum(1 for i in items if i["orphaned"]),
        "active_count": sum(1 for i in items if not i["orphaned"]),
    }


@router.post("/scans/cleanup-stuck")
async def cleanup_stuck_scans(cancel_active: bool = Query(False)) -> dict:
    """Limpia los scans colgados: marca como 'error' los HUERFANOS (en la BD como
    queued/running pero sin tarea viva). Con `cancel_active=true` ademas CANCELA
    los que si tienen tarea corriendo (se cierran como 'error: cancelado').
    Devuelve cuantos se limpiaron/cancelaron."""
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cleaned = 0
    async with get_session() as session:
        alive = list((await session.execute(
            select(Scan).where(Scan.status.in_(["queued", "running"]))
        )).scalars().all())
        for s in alive:
            if s.id not in ACTIVE_TASKS:
                s.status = "error"
                s.finished_at = now
                s.error_summary = ("Escaneo huerfano (la tarea de fondo se perdio, "
                                   "p.ej. por un reinicio). Limpiado a pedido; reintenta si hace falta.")
                cleaned += 1

    cancelled = 0
    if cancel_active:
        for scan_id, task in list(ACTIVE_TASKS.items()):
            task.cancel()   # run_scan lo cierra como 'error: cancelado por el usuario'
            cancelled += 1

    return {"cleaned": cleaned, "cancelled": cancelled}


@router.get("/scans/{scan_id}", response_model=ScanDetail)
async def get_scan(scan_id: str) -> dict:
    from sqlalchemy import func
    from storage.models import ScanFinding, Finding
    async with get_session() as session:
        result = await session.execute(
            select(Scan).where(Scan.id == scan_id).options(selectinload(Scan.collector_runs))
        )
        scan = result.scalar_one_or_none()
        if not scan:
            raise HTTPException(404, "Scan no encontrado")
        
        # Obtener cantidad de hallazgos "high"
        stmt = (
            select(func.count(Finding.id))
            .join(ScanFinding, ScanFinding.finding_id == Finding.id)
            .where(Finding.severity == "high", ScanFinding.scan_id == scan_id)
        )
        high_count = (await session.execute(stmt)).scalar() or 0

        # Retornar dict para evitar problemas de tipos orm con atributos calculados
        return {
            "id": scan.id,
            "domain_id": scan.domain_id,
            "mode": scan.mode,
            "status": scan.status,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
            "collectors_run": scan.collectors_run,
            "total_findings": scan.total_findings,
            "new_since_last": scan.new_since_last,
            "error_summary": scan.error_summary,
            "collector_runs": scan.collector_runs,
            "high_findings_count": high_count,
            "exposure_score": scan.exposure_score,
            "exposure_level": level_from_score(scan.exposure_score),
            "partial": scan.partial,
        }


@router.get("/domains/{domain_id}/scans", response_model=list[ScanOut])
async def list_domain_scans(domain_id: int) -> list[dict]:
    from sqlalchemy import func
    from storage.models import ScanFinding, Finding
    async with get_session() as session:
        result = await session.execute(
            select(Scan).where(Scan.domain_id == domain_id).order_by(Scan.started_at.desc())
        )
        scans = list(result.scalars().all())
        if not scans:
            return []

        # Obtener cantidad de hallazgos "high" para cada scan de forma agrupada
        stmt = (
            select(ScanFinding.scan_id, func.count(Finding.id))
            .join(Finding, ScanFinding.finding_id == Finding.id)
            .where(Finding.severity == "high", ScanFinding.scan_id.in_([s.id for s in scans]))
            .group_by(ScanFinding.scan_id)
        )
        res = await session.execute(stmt)
        high_counts = {scan_id: count for scan_id, count in res.all()}

        out_list = []
        for s in scans:
            out_list.append({
                "id": s.id,
                "domain_id": s.domain_id,
                "mode": s.mode,
                "status": s.status,
                "started_at": s.started_at,
                "finished_at": s.finished_at,
                "collectors_run": s.collectors_run,
                "total_findings": s.total_findings,
                "new_since_last": s.new_since_last,
                "error_summary": s.error_summary,
                "high_findings_count": high_counts.get(s.id, 0),
                "exposure_score": s.exposure_score,
                "exposure_level": level_from_score(s.exposure_score),
                "partial": s.partial,
            })
        return out_list


@router.get("/domains/{domain_id}/changes")
async def domain_changes(domain_id: int) -> dict:
    """Qué cambió en la seguridad del dominio entre sus DOS últimos escaneos completados.

    Devuelve:
      - resolved: hallazgos RESUELTOS confirmados (la fuente volvió a correr OK y ya no
        aparecen). Es el "antes tenían X, ahora no" verificado.
      - unverified: desaparecieron PERO su fuente no corrió OK ese escaneo, así que no se
        puede confirmar que se arreglaron (endurecimiento anti falso 'resuelto').
      - new_count / persistent_count: nuevos y los que siguen igual.
    Necesita >= 2 escaneos completados (línea base + re-escaneo)."""
    from app.core.diff import ok_collectors_of_scan
    from app.export.report_data import compute_changes

    async with get_session() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(404, "Dominio no encontrado")
        dones = list((await session.execute(
            select(Scan).where(Scan.domain_id == domain_id, Scan.status == "done")
            .order_by(Scan.started_at.desc())
        )).scalars().all())

    empty = {"resolved": [], "unverified": [], "new_count": 0, "resolved_count": 0,
             "unverified_count": 0, "persistent_count": 0}
    if len(dones) < 2:
        return {"available": False, "scans_done": len(dones),
                "reason": "Se necesitan al menos 2 escaneos completados para comparar.",
                **empty}

    curr, prev = dones[0], dones[1]
    current = await get_scan_findings(curr.id)
    previous = await get_scan_findings(prev.id)
    ok_sources = await ok_collectors_of_scan(curr.id)
    ch = compute_changes(current, previous, ok_sources)

    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}

    def fo(f) -> dict:
        return {"title": f.title, "category": f.category, "severity": f.severity,
                "source": f.source, "first_seen": f.first_seen, "last_seen": f.last_seen}

    def serialize(items: list) -> list[dict]:
        return [fo(f) for f in sorted(items, key=lambda x: (sev_rank.get(x.severity, 9), x.category))]

    return {
        "available": True,
        "current_scan": {"id": curr.id, "started_at": curr.started_at, "finished_at": curr.finished_at},
        "previous_scan": {"id": prev.id, "started_at": prev.started_at, "finished_at": prev.finished_at},
        "resolved": serialize(ch.resolved),
        "unverified": serialize(ch.unverified),
        "new_count": ch.new_count,
        "resolved_count": ch.resolved_count,
        "unverified_count": ch.unverified_count,
        "persistent_count": ch.persistent_count,
    }


@router.post("/scans/{scan_id}/rerun", response_model=ScanOut, status_code=202)
async def rerun_scan(scan_id: str, payload: ScanRerun) -> dict:
    """Reintenta fuentes puntuales sobre el MISMO scan (merge, no fila nueva).
    - Sin `collectors` ni `categories`: reintenta las que fallaron (error / rate_limited).
    - Con `categories` (ej. ["email"]): re-escaneo GRANULAR — el backend resuelve los
      collectors pasivos de esas categorías. Se combina con `collectors` explícitos.
    Scope gate fail-closed: si algún collector pedido es ACTIVO, se rechaza (403).
    Devuelve el scan con status=running; el frontend hace polling como en un scan normal.
    """
    async with get_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            raise HTTPException(404, "Scan no encontrado")
        if scan.status in ("queued", "running"):
            raise HTTPException(409, "El escaneo ya esta en curso")
        domain = await session.get(Domain, scan.domain_id)
        target_type = domain.target_type if domain else "domain"

    # Resolver la lista efectiva de fuentes: explícitas + las de las categorías pedidas.
    effective: list[str] | None
    if payload.collectors or payload.categories:
        names: list[str] = list(payload.collectors or [])
        names += passive_collectors_for_categories(payload.categories or [], target_type)
        # únicos, preservando orden
        seen: set[str] = set()
        effective = [n for n in names if not (n in seen or seen.add(n))]
        # Scope gate fail-closed: ninguna fuente activa por este camino.
        activos = [n for n in effective if not is_passive_name(n)]
        if activos:
            raise HTTPException(403, f"Re-escaneo granular es solo pasivo; fuentes activas rechazadas: {', '.join(activos)}")
        if not effective:
            raise HTTPException(422, "Las categorías pedidas no tienen collectors pasivos para re-correr.")
    else:
        effective = None   # comportamiento actual: reintentar solo las que fallaron

    spawn(rerun_collectors(scan_id, effective), scan_id=scan_id)

    async with get_session() as session:
        s = await session.get(Scan, scan_id)
        return {
            "id": s.id, "domain_id": s.domain_id, "mode": s.mode, "status": "running",
            "started_at": s.started_at, "finished_at": s.finished_at,
            "collectors_run": s.collectors_run, "total_findings": s.total_findings,
            "new_since_last": s.new_since_last, "error_summary": s.error_summary,
            "high_findings_count": 0,
            "exposure_score": s.exposure_score,
            "exposure_level": level_from_score(s.exposure_score),
            "partial": s.partial,
        }


@router.delete("/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str) -> None:
    """Elimina un escaneo puntual (con su historial, grafo y trazas).

    Cascada (FK ON DELETE CASCADE): borra scan_findings, collector_runs, entities
    y edges del scan. Los Finding del dominio NO se borran (son compartidos entre
    scans); si este era su last_scan_id, queda en NULL (ON DELETE SET NULL)."""
    async with get_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            raise HTTPException(404, "Scan no encontrado")
        await session.delete(scan)


@router.post("/scans/{scan_id}/skip-collector")
async def skip_scan_collector(scan_id: str, collector: str = Query(...)) -> dict:
    """Omite manualmente un colector que está corriendo en este scan (p.ej. crt_sh cuando
    crt.sh está caído): lo cancela para que el escaneo termine sin esperar sus reintentos.
    Queda como 'skipped' (no cuenta como 'ok'; el carry-over conserva lo previo)."""
    async with get_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            raise HTTPException(404, "Escaneo no encontrado")
        if scan.status not in ("running", "queued"):
            raise HTTPException(409, "El escaneo ya no está corriendo")
    was_running = skip_collector(scan_id, collector)
    return {"collector": collector, "skipped": True, "was_running": was_running}


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def scan_findings(
    scan_id: str,
    category: str | None = Query(None),
    severity: str | None = Query(None),
    status: str | None = Query(None),
):
    findings = await get_scan_findings(scan_id, category, severity, status)
    # La lista del scan muestra lo ACTIVO (misma verdad que el puntaje): se OCULTAN los
    # hallazgos RESUELTOS que sigan enlazados al scan — p.ej. un carry-over viejo ya
    # reconciliado/superseded (la postura de correo única reemplazó los DMARC/SPF granulares).
    # El diff de cambios (GET /domains/{id}/changes) SÍ los reporta como "resueltos".
    return [f for f in findings if f.state != "resolved"]


@router.get("/scans/{scan_id}/graph")
async def get_scan_graph(scan_id: str) -> dict:
    """Retorna las entidades y aristas asociadas al escaneo, en formato compatible con vis-network."""
    from storage.models import Entity, Edge, Scan, Domain
    async with get_session() as session:
        ent_res = await session.execute(
            select(Entity).where(Entity.scan_id == scan_id)
        )
        entities = list(ent_res.scalars().all())
        
        # Si no hay entidades y el scan ya terminó, intentamos generar el grafo retroactivamente
        if not entities:
            scan_res = await session.execute(
                select(Scan).where(Scan.id == scan_id)
            )
            scan = scan_res.scalar_one_or_none()
            if scan and scan.status == "done":
                dom_res = await session.execute(
                    select(Domain).where(Domain.id == scan.domain_id)
                )
                domain = dom_res.scalar_one_or_none()
                if domain:
                    try:
                        from app.core.graph_builder import build_scan_graph
                        await build_scan_graph(scan_id, domain.domain)
                        # Recargar las entidades recién generadas
                        ent_res = await session.execute(
                            select(Entity).where(Entity.scan_id == scan_id)
                        )
                        entities = list(ent_res.scalars().all())
                    except Exception:
                        pass
        
        if not entities:
            return {"nodes": [], "edges": []}

        edge_res = await session.execute(
            select(Edge).where(Edge.scan_id == scan_id)
        )
        edges = list(edge_res.scalars().all())

        type_labels = {
            "domain": "Dominio principal",
            "subdomain": "Subdominio",
            "ip": "Dirección IP",
            "asn": "Organización / ASN",
            "email": "Servidor de Correo",
            "certificate": "Certificado SSL",
            "technology": "Tecnología Web",
            "cve": "Vulnerabilidad (CVE)",
            "historic_url": "URL Histórica (Wayback)"
        }

        nodes_out = []
        for e in entities:
            nodes_out.append({
                "id": e.id,
                "label": e.value,
                "group": e.type,
                "title": f"{type_labels.get(e.type, e.type.capitalize())}: {e.value}"
            })

        edges_out = []
        for ed in edges:
            edges_out.append({
                "from": ed.source_id,
                "to": ed.target_id,
                "label": ed.relation
            })

        return {"nodes": nodes_out, "edges": edges_out}
