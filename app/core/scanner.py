"""Orquestador de scans pasivos.

Corre los collectors seleccionados en paralelo (con limite de concurrencia),
aislando fallos: si una fuente cae o llega a su limite, se registra en su
CollectorRun y el scan continua con las demas — nunca aborta todo por una.

Al terminar aplica el diff (app.core.diff) y cierra el Scan con el resumen.
Portado del patron asyncio.gather + stats-por-fuente de pipeline/run_once.py
del Crawler.

Soporte de target_type:
  "domain"  — corre PASSIVE_COLLECTORS (Tipo A)
  "social"  — corre SOCIAL_COLLECTORS (Tipo B) con parámetro maigret_all_sites
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete, func, select

from app.collectors.base import BaseCollector, FindingData, RateLimitError, SourceUnavailableError
from app.collectors.registry import get_collector, all_social_collectors
from app.core.diff import (
    active_findings, apply_findings, get_scan_findings, scan_is_partial, update_finding_states,
)
from app.core.exposure import compute_exposure
from app.core.graph_builder import build_scan_graph
from app.core.ip_intel import enrich as enrich_ips
from app.core.leak_intel import enrich as enrich_leaks
from app.core.takeover import check_takeovers
from config import settings
from storage.database import backup_database, get_session
from storage.models import (
    CollectorRun, Domain, Finding, Scan, ScanBatch, ScanBatchItem, ScanFinding,
)

logger = logging.getLogger(__name__)

# Tope de duracion de un scan. Evita que una fuente lenta (p.ej. ip_intel con
# RDAP caido) deje el scan colgado en 'running' indefinidamente.
SCAN_TIMEOUT = 900  # 15 minutos
# Tope EXTERNO por target en un lote (escaneo masivo / re-escaneo): cubre el scan
# completo (collectors + diff + grafo + clasificacion). Si un target lo excede, se
# marca error y el lote sigue con los demas — uno lento nunca cuelga el batch.
BULK_JOB_TIMEOUT = SCAN_TIMEOUT + 120

# Referencias FUERTES a las tareas de fondo. asyncio.create_task() solo guarda una
# referencia debil: sin esto, el recolector de basura puede matar una tarea en
# pleno vuelo y el lote queda "en cola" para siempre, sin error ni log (era una de
# las causas posibles del cuelgue del escaneo masivo).
_BG_TASKS: set[asyncio.Task] = set()

# Scans con tarea VIVA en este proceso (scan_id -> Task). Permite distinguir un
# scan realmente corriendo de uno HUERFANO (status queued/running en la BD pero
# sin tarea: reinicio, GC, crash), y cancelar a pedido desde la UI.
ACTIVE_TASKS: dict[str, asyncio.Task] = {}
# Tareas POR-COLECTOR de un scan vivo: permiten OMITIR una fuente puntual (p.ej. crt.sh
# caído) sin matar el scan entero.
COLLECTOR_TASKS: dict[str, dict[str, asyncio.Task]] = {}
# Colectores marcados para omitir manualmente: distingue un skip puntual (caught -> 'skipped')
# de una cancelación del scan completo (re-raise).
SKIP_COLLECTORS: dict[str, set[str]] = {}


def skip_collector(scan_id: str, name: str) -> bool:
    """Omite manualmente un colector que está corriendo (p.ej. crt_sh cuando crt.sh está
    caído): lo cancela para que el scan termine sin él, marcándolo 'skipped' (no cuenta como
    'ok' -> el carry-over conserva lo previo). Devuelve True si había tarea viva que cancelar."""
    SKIP_COLLECTORS.setdefault(scan_id, set()).add(name)
    task = COLLECTOR_TASKS.get(scan_id, {}).get(name)
    if task is not None and not task.done():
        task.cancel()
        return True
    return False


def spawn(coro, *, scan_id: str | None = None) -> asyncio.Task:
    """create_task manteniendo una referencia fuerte hasta que termine.
    SIEMPRE usar esto (y no asyncio.create_task a secas) para tareas de scan.

    Con `scan_id`, registra la tarea en ACTIVE_TASKS DESDE YA (no recién cuando
    run_scan arranca): así un scan 'queued' nunca parece huérfano por la ventana
    entre crear la tarea y que el loop la ejecute."""
    task = asyncio.create_task(coro)
    _BG_TASKS.add(task)
    task.add_done_callback(_BG_TASKS.discard)
    if scan_id is not None:
        ACTIVE_TASKS[scan_id] = task
        task.add_done_callback(
            lambda t, sid=scan_id: ACTIVE_TASKS.pop(sid, None) if ACTIVE_TASKS.get(sid) is t else None)
    return task


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


async def _mark_scan_error(scan_id: str, msg: str) -> None:
    """Cierra un scan en 'error' con su motivo. Best-effort: nunca lanza (se usa
    en los caminos de fallo, donde una excepcion secundaria taparia la original)."""
    try:
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            if s and s.status not in ("done", "error", "interrumpido"):
                s.status = "error"
                s.finished_at = _now()
                s.error_summary = msg[:500]
    except Exception:
        logger.exception("No se pudo marcar error el scan %s", scan_id)


async def mark_interrupted_scans() -> int:
    """Marca como 'interrumpido' los scans SUELTOS (sin lote) que quedaron en
    'queued'/'running'. Se llama al arrancar la app: si hay scans vivos en la BD es
    porque el server se reinicio y se perdio su tarea de fondo (un scan vivo no
    sobrevive al reinicio). Los scans de un LOTE NO se tocan aca: los reconcilia
    reconcile_interrupted_batches() para poder reanudar el lote desde lo pendiente."""
    async with get_session() as session:
        stale = list((await session.execute(
            select(Scan).where(
                Scan.status.in_(["queued", "running"]),
                Scan.batch_id.is_(None),
            )
        )).scalars().all())
        for s in stale:
            s.status = "interrumpido"
            s.finished_at = _now()
            s.error_summary = "Escaneo interrumpido (servidor reiniciado). Volve a lanzarlo."
    if stale:
        logger.warning("Reconciliados %d scans colgados -> interrumpido", len(stale))
    return len(stale)


async def _run_collector(
    cls: type[BaseCollector],
    domain: str,
    client: httpx.AsyncClient,
    scan_id: str,
    sem: asyncio.Semaphore,
    bypass_cache: bool = False,
) -> list[FindingData]:
    """Corre un collector aislado: registra su CollectorRun y nunca propaga
    la excepcion (la captura y la deja registrada)."""
    # Registrar inicio
    async with get_session() as session:
        run = CollectorRun(scan_id=scan_id, collector=cls.name, status="running")
        session.add(run)
        await session.flush()
        run_id = run.id

    status = "ok"
    error: str | None = None
    findings: list[FindingData] = []

    try:
        async with sem:   # dentro del try: cubre también una cancelación esperando el semáforo
            inst = cls()
            inst._bypass_cache = bypass_cache
            findings = await inst.collect(domain, client)
    except RateLimitError as exc:
        status, error = "rate_limited", str(exc)[:300]
        logger.warning("%s rate-limited: %s", cls.name, exc)
    except SourceUnavailableError as exc:
        # Fuente sin datos verificables (objetivo caído / cuerpo vacío). NO es error
        # nuestro ni resolución: status 'no_data' (no cuenta como ok -> carry-over conserva).
        status, error = "no_data", str(exc)[:300]
        logger.info("%s sin datos verificables: %s", cls.name, exc)
    except asyncio.CancelledError:
        # ¿Omitido manualmente (crt.sh caído, etc.) o cancelación del scan completo?
        if cls.name in SKIP_COLLECTORS.get(scan_id, set()):
            status, error = "skipped", "Omitido manualmente (fuente caída)."
            logger.info("%s omitido por el usuario en %s", cls.name, scan_id)
        else:
            raise   # cancelación del scan entero: propagar para que se cierre 'error: cancelado'
    except Exception as exc:  # aislamiento: una fuente caida no rompe el scan
        status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        logger.warning("%s fallo: %s", cls.name, exc)

    # Registrar fin
    async with get_session() as session:
        run = (await session.execute(
            select(CollectorRun).where(CollectorRun.id == run_id)
        )).scalar_one()
        run.status = status
        run.error = error
        run.items_found = len(findings)
        run.finished_at = _now()

    return findings


async def _run_ip_intel(
    hostnames: set[str],
    domain: str,
    client: httpx.AsyncClient,
    scan_id: str,
) -> list[FindingData]:
    """Fase 2: resuelve los hosts descubiertos a IPs e identifica sus duenos.
    Se registra como un CollectorRun ('ip_intel') para trazabilidad, igual que
    los collectors normales, y aisla sus fallos."""
    async with get_session() as session:
        run = CollectorRun(scan_id=scan_id, collector="ip_intel", status="running")
        session.add(run)
        await session.flush()
        run_id = run.id

    status, error = "ok", None
    findings: list[FindingData] = []
    try:
        findings = await enrich_ips(domain, hostnames, client)
    except Exception as exc:
        status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        logger.warning("ip_intel fallo: %s", exc)

    async with get_session() as session:
        run = (await session.execute(
            select(CollectorRun).where(CollectorRun.id == run_id)
        )).scalar_one()
        run.status = status
        run.error = error
        run.items_found = len(findings)
        run.finished_at = _now()

    return findings


async def _run_takeover(
    hostnames: set[str],
    domain: str,
    client: httpx.AsyncClient,
    scan_id: str,
) -> list[FindingData]:
    """Fase 2: revisa CNAMEs colgantes hacia servicios de terceros (takeover).
    Se registra como CollectorRun ('subdomain_takeover') y aisla sus fallos."""
    async with get_session() as session:
        run = CollectorRun(scan_id=scan_id, collector="subdomain_takeover", status="running")
        session.add(run)
        await session.flush()
        run_id = run.id

    status, error = "ok", None
    findings: list[FindingData] = []
    try:
        findings = await check_takeovers(domain, hostnames, client)
    except Exception as exc:
        status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        logger.warning("subdomain_takeover fallo: %s", exc)

    async with get_session() as session:
        run = (await session.execute(
            select(CollectorRun).where(CollectorRun.id == run_id)
        )).scalar_one()
        run.status = status
        run.error = error
        run.items_found = len(findings)
        run.finished_at = _now()

    return findings


async def _run_leak_intel(
    emails: set[str],
    domain: str,
    client: httpx.AsyncClient,
    scan_id: str,
) -> list[FindingData]:
    """Fase 2: chequea el dominio y los emails cosechados contra filtraciones
    publicas (LeakCheck). Se registra como CollectorRun ('leak_check') y aisla fallos."""
    async with get_session() as session:
        run = CollectorRun(scan_id=scan_id, collector="leak_check", status="running")
        session.add(run)
        await session.flush()
        run_id = run.id

    status, error = "ok", None
    findings: list[FindingData] = []
    try:
        findings = await enrich_leaks(domain, emails, client)
    except Exception as exc:
        status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        logger.warning("leak_check fallo: %s", exc)

    async with get_session() as session:
        run = (await session.execute(
            select(CollectorRun).where(CollectorRun.id == run_id)
        )).scalar_one()
        run.status = status
        run.error = error
        run.items_found = len(findings)
        run.finished_at = _now()

    return findings


async def _classify_and_store(domain_id: int, domain: str, findings: list[FindingData]) -> None:
    """Clasifica el dominio por sector/tipo de sitio (sin red: solo sobre los
    findings ya recolectados) y lo persiste. Aisla fallos: nunca rompe el scan."""
    try:
        from app.core.site_classifier import classify_domain, signals_from_findings
        signals = signals_from_findings(domain, findings)
        sector, site_type = classify_domain(signals)
        async with get_session() as session:
            d = await session.get(Domain, domain_id)
            if d:
                # Solo completar si esta vacio: NO pisar una clasificacion curada
                # (descubrimiento por seeds) ni un override manual del operador.
                if not d.sector:
                    d.sector = sector
                if not d.site_type:
                    d.site_type = site_type
        logger.info("Clasificacion %s -> sector=%s tipo=%s", domain, sector, site_type)
    except Exception:
        logger.exception("Clasificacion fallo para %s", domain)


async def _store_exposure(scan_id: str) -> float:
    """Calcula el puntaje de exposición CANÓNICO desde los hallazgos ACTIVOS del TARGET
    (state != resolved), EXACTAMENTE como el scan full/rerun (compute_exposure(active_findings)),
    y lo guarda en scans.exposure_score. NO se calcula sobre el snapshot del scan
    (get_scan_findings incluye findings ya RESUELTOS que siguen enlazados al scan, y
    compute_exposure no mira el state -> inflaría)."""
    async with get_session() as session:
        s = await session.get(Scan, scan_id)
        if not s:
            return 0.0
        domain_id = s.domain_id
    score, _level = compute_exposure(await active_findings(domain_id))
    async with get_session() as session:
        s = await session.get(Scan, scan_id)
        if s:
            s.exposure_score = score
    return score


async def backfill_exposure_scores(only_missing: bool = True) -> int:
    """Recalcula y guarda exposure_score para los scans 'done' (todos, o solo los que no
    lo tienen). Se corre al arrancar la app para que listas/tarjetas dejen de mostrar el
    puntaje viejo y reflejen el canónico. Idempotente."""
    async with get_session() as session:
        q = select(Scan.id).where(Scan.status == "done")
        if only_missing:
            q = q.where(Scan.exposure_score.is_(None))
        ids = list((await session.execute(q)).scalars().all())
    n = 0
    for sid in ids:
        try:
            await _store_exposure(sid)
            n += 1
        except Exception:
            logger.exception("backfill exposure %s", sid)
    if ids:
        logger.info("Backfill de exposure_score: %d scans recalculados", n)
    return n


async def recompute_exposure_for_calibrated_findings() -> int:
    """Recalcula exposure_score del ÚLTIMO scan 'done' de los dominios cuyo puntaje se RECALIBRÓ
    por migración (sin re-escanear): SECRETOS por tipo (Google/Maps = media, no alta), CORREO
    colapsado a la postura única (resuelve los DMARC/SPF granulares apilados) y el INVENTARIO de
    Wayback (rutas públicas-por-diseño bajadas a info: /.well-known/*, assets, imágenes). Acotado
    a esos dominios e idempotente (recomputar da el mismo valor una vez estable)."""
    async with get_session() as session:
        dom_ids = list((await session.execute(
            select(Finding.domain_id).where(
                Finding.fingerprint.like("exposure|secret|%")
                | Finding.fingerprint.like("exposure|gh_secret|%")
                | Finding.fingerprint.like("exposure|gh_mention|%")
                | Finding.fingerprint.like("email|posture|%")
                | Finding.fingerprint.like("archive|http%")
                | Finding.fingerprint.like("exposure|reputation|%")
            ).distinct()
        )).scalars().all())
        scan_ids: list[str] = []
        for did in dom_ids:
            sid = (await session.execute(
                select(Scan.id).where(Scan.domain_id == did, Scan.status == "done")
                .order_by(Scan.started_at.desc()).limit(1)
            )).scalar()
            if sid:
                scan_ids.append(sid)
    n = 0
    for sid in scan_ids:
        try:
            await _store_exposure(sid)
            n += 1
        except Exception:
            logger.exception("recompute exposure (recalibrado) %s", sid)
    if n:
        logger.info("Exposure recalculado en %d scans recalibrados (secretos/correo/wayback)", n)
    return n


async def backfill_reputation_findings() -> int:
    """Re-renderiza los hallazgos de REPUTACIÓN desde la CACHÉ (sin re-escanear) para que su
    texto refleje la lógica ACTUAL de classify() — en particular, el conteo de motores de
    VirusTotal CONSISTENTE con los nombres listados (antes el resumen decía 'N maliciosos' y el
    detalle listaba malicious+suspicious). Idempotente: re-clasificar la misma data cacheada da
    el mismo resultado. No re-consulta a las fuentes (usa lo ya guardado)."""
    from app.collectors.passive.reputation import classify
    from storage.models import ReputationCache
    now_ts = int(datetime.now(timezone.utc).timestamp())
    async with get_session() as session:
        caches = list((await session.execute(select(ReputationCache))).scalars().all())
    by_dom: dict[str, dict] = {}
    for c in caches:
        by_dom.setdefault(c.domain, {})[c.source] = c.data
    n = 0
    for dom, srcs in by_dom.items():
        vt, uh = srcs.get("virustotal"), srcs.get("urlhaus")
        if vt is None and uh is None:
            continue
        fd = classify(dom, vt, uh, False, now_ts)
        async with get_session() as session:
            f = (await session.execute(
                select(Finding).where(Finding.fingerprint == fd.fingerprint)
            )).scalars().first()
            if f and (f.description != fd.description or f.evidence != fd.evidence
                      or f.title != fd.title or f.severity != fd.severity):
                f.title, f.description, f.evidence = fd.title, fd.description, fd.evidence
                f.severity, f.recommendation = fd.severity, fd.recommendation
                n += 1
    if n:
        logger.info("Reputación re-renderizada desde caché en %d hallazgos (conteo VT consistente)", n)
    return n


def _emails_from_findings(findings: list[FindingData]) -> set[str]:
    """Extrae los emails cosechados por contact_info (fingerprint contact|email|)."""
    emails: set[str] = set()
    for f in findings:
        if f.fingerprint and f.fingerprint.startswith("contact|email|"):
            emails.add(f.fingerprint.split("|", 2)[2])
    return emails


# Correos vistos por última vez hace más de esto dejan de re-chequearse contra HIBP/LeakCheck:
# evita re-consultar para siempre correos zombi (ex-empleados, typos de un scan viejo) que
# gastan cuota y meten ruido. Ventana amplia para no romper el reuso cuando el sitio está caído.
KNOWN_EMAIL_MAX_AGE_DAYS = 180


async def _known_emails(domain_id: int) -> set[str]:
    """Emails YA conocidos del dominio (findings contact|email| de escaneos previos) vistos
    en los últimos KNOWN_EMAIL_MAX_AGE_DAYS días. leak_check los REUSA: así un fallo transitorio
    de contact_info (sitio caído/vacío) no borra el hallazgo de filtraciones. Los correos viejos
    no re-vistos caducan (no se re-chequean indefinidamente). Los nuevos del scan se suman aparte."""
    cutoff = _now() - timedelta(days=KNOWN_EMAIL_MAX_AGE_DAYS)
    async with get_session() as session:
        rows = (await session.execute(
            select(Finding.fingerprint).where(
                Finding.domain_id == domain_id,
                Finding.fingerprint.like("contact|email|%"),
                Finding.last_seen >= cutoff,
            )
        )).scalars().all()
    return {fp.split("|", 2)[2] for fp in rows if fp and fp.count("|") >= 2}


def _hosts_to_enrich(domain: str, findings: list[FindingData]) -> set[str]:
    """Junta los hostnames que vale la pena resolver a IP: el apex, los
    subdominios hallados y los dominios que comparten certificado (pivotes)."""
    hosts = {domain}
    for f in findings:
        if f.category == "subdomain" and f.title:
            hosts.add(f.title)
        elif f.fingerprint and f.fingerprint.startswith("infra|shared_cert|") and f.evidence:
            hosts.add(f.evidence.strip())
    return hosts


def _build_social_target(domain_obj: Domain) -> str:
    """Construye el string de target para collectors sociales.

    Formato: "nombre_o_handle|handle|ruc|email"
    Los collectors parsean lo que necesitan por posición.
    """
    parts = [
        domain_obj.domain,                          # [0] nombre/handle principal
        domain_obj.social_handle or "",             # [1] handle de IG/FB
        domain_obj.ruc or "",                       # [2] RUC Paraguay
        domain_obj.social_email or "",              # [3] email
    ]
    return "|".join(parts)


async def _run_batch_job(
    scan_id: str, domain_id: int, domain: str, collectors: list[str],
    sem: asyncio.Semaphore, label: str,
) -> None:
    """Un target de un lote, AISLADO: timeout externo propio y cierre fail-safe.
    Pase lo que pase (timeout, crash antes del try interno de run_scan, cancelacion),
    el Scan termina en done/error con motivo visible — nunca queda colgado, y un
    target lento o roto no afecta a los demas."""
    # Registrar la tarea YA (aun esperando el semaforo = 'en cola'): un scan
    # encolado del lote tiene tarea viva y NO debe contarse como huerfano.
    task = asyncio.current_task()
    if task is not None:
        ACTIVE_TASKS[scan_id] = task
    try:
        await _run_batch_job_inner(scan_id, domain_id, domain, collectors, sem, label)
    finally:
        ACTIVE_TASKS.pop(scan_id, None)


async def _run_batch_job_inner(
    scan_id: str, domain_id: int, domain: str, collectors: list[str],
    sem: asyncio.Semaphore, label: str,
) -> None:
    async with sem:
        try:
            await asyncio.wait_for(
                run_scan(scan_id, domain_id, domain, list(collectors)),
                timeout=BULK_JOB_TIMEOUT,
            )
        except asyncio.TimeoutError:
            logger.error("%s: scan %s (%s) excedio %ds", label, scan_id, domain, BULK_JOB_TIMEOUT)
            await _mark_scan_error(
                scan_id, f"Timeout del lote: el escaneo excedio {BULK_JOB_TIMEOUT // 60} minutos y se aborto.")
        except asyncio.CancelledError:
            await _mark_scan_error(scan_id, "Escaneo cancelado por el usuario.")
            # No re-lanzar: el resto del lote sigue
        except Exception as exc:
            logger.exception("%s: scan %s (%s) fallo", label, scan_id, domain)
            await _mark_scan_error(scan_id, f"{type(exc).__name__}: {exc}")


async def run_bulk(jobs: list[tuple[str, int, str]], collector_names: list[str]) -> None:
    """Corre varios escaneos (escaneo masivo) con concurrencia limitada
    (settings.bulk_concurrency) para no saturar red/DNS ni trabar SQLite.
    `jobs` = lista de (scan_id, domain_id, domain)."""
    # Backup preventivo de la DB ANTES de un batch grande: si un cierre brusco ocurre a mitad,
    # queda un snapshot consistente reciente para restaurar. Best-effort, en un hilo (no bloquea).
    if len(jobs) >= settings.db_backup_min_batch:
        await asyncio.to_thread(backup_database, f"bulk x{len(jobs)}")
    sem = asyncio.Semaphore(settings.bulk_concurrency)
    await asyncio.gather(
        *[_run_batch_job(sid, did, dom, collector_names, sem, "run_bulk")
          for sid, did, dom in jobs],
        return_exceptions=True,   # un job nunca tumba al resto del lote
    )


# ── Lote masivo PERSISTENTE y reanudable ────────────────────────────────────────
# Un ScanBatch + una cola de ScanBatchItem por target sobreviven al cierre de la app.
# Cada item se commitea 'hecho' SOLO cuando su scan cerró 'done' (commit por-target):
# si el proceso muere, el progreso ya hecho NO se pierde y al reabrir se reanuda lo
# que falta. La concurrencia usa el mismo tope (settings.bulk_concurrency) que run_bulk.

async def _set_item_state(
    item_id: int, state: str, *, scan_id: str | None = None, error: str | None = None,
) -> None:
    """Commit POR-TARGET del estado de un item del lote. Cada update es su propia
    transacción (get_session) -> un fallo posterior no revierte progreso ya hecho."""
    try:
        async with get_session() as session:
            it = await session.get(ScanBatchItem, item_id)
            if not it:
                return
            it.state = state
            if scan_id is not None:
                it.scan_id = scan_id
            if state == "corriendo":
                it.started_at = _now()
                it.attempts = (it.attempts or 0) + 1
            elif state in ("hecho", "error", "interrumpido"):
                it.finished_at = _now()
            if error is not None:
                it.error_summary = error[:500]
    except Exception:
        logger.exception("No se pudo fijar estado %s del item %s", state, item_id)


async def _recompute_batch(batch_id: str) -> None:
    """Recalcula contadores y estado agregado del lote desde sus items. Idempotente
    (varios items terminando a la vez recomputan desde un SELECT fresco: última gana)."""
    try:
        async with get_session() as session:
            b = await session.get(ScanBatch, batch_id)
            if not b:
                return
            items = list((await session.execute(
                select(ScanBatchItem).where(ScanBatchItem.batch_id == batch_id)
            )).scalars().all())
            b.total = len(items)
            b.done = sum(1 for i in items if i.state == "hecho")
            b.error = sum(1 for i in items if i.state == "error")
            pend = sum(1 for i in items if i.state in ("pendiente", "corriendo", "interrumpido"))
            if pend == 0:
                b.status = "hecho"
                b.finished_at = _now()
            else:
                b.status = "corriendo"
    except Exception:
        logger.exception("No se pudo recomputar el lote %s", batch_id)


async def run_batch(batch_id: str) -> None:
    """Worker del lote persistente. Corre los items pendientes/interrumpidos con
    concurrencia acotada y commitea CADA target a 'hecho' SOLO si su scan cerró 'done'
    (commit por-target, no al final del lote). Si un item no tiene un scan corrible
    (reanudación: el viejo quedó 'interrumpido'), le crea uno fresco ligado al lote.
    Es seguro re-spawnearlo: solo procesa lo que aún no está hecho."""
    sem = asyncio.Semaphore(settings.bulk_concurrency)
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        if not b:
            return
        b.status = "corriendo"
        items = list((await session.execute(
            select(ScanBatchItem)
            .where(ScanBatchItem.batch_id == batch_id,
                   ScanBatchItem.state.in_(["pendiente", "interrumpido"]))
            .order_by(ScanBatchItem.position)
        )).scalars().all())
        # Snapshot a tuplas: no usar objetos ORM fuera de su sesión en el gather largo.
        plan = [(i.id, i.domain_id, i.target, list(i.collectors or []), i.scan_id) for i in items]

    if not plan:
        await _recompute_batch(batch_id)
        return

    async def _one(item_id: int, domain_id: int, target: str,
                   collectors: list[str], scan_id: str | None) -> None:
        async with sem:                       # gate de concurrencia (NO doble semáforo)
            # Asegurar un scan CORRIBLE (queued). En reanudación, mintear uno fresco.
            async with get_session() as session:
                sc = await session.get(Scan, scan_id) if scan_id else None
                if sc is None or sc.status != "queued":
                    scan_id = str(uuid.uuid4())
                    session.add(Scan(id=scan_id, domain_id=domain_id, mode="passive",
                                     status="queued", batch_id=batch_id))
            await _set_item_state(item_id, "corriendo", scan_id=scan_id)
            task = asyncio.current_task()
            if task is not None:
                ACTIVE_TASKS[scan_id] = task   # tarea viva: el scan no parece huérfano
            try:
                await asyncio.wait_for(
                    run_scan(scan_id, domain_id, target, list(collectors)),
                    timeout=BULK_JOB_TIMEOUT,
                )
            except asyncio.TimeoutError:
                await _mark_scan_error(
                    scan_id, f"Timeout del lote: el escaneo excedió {BULK_JOB_TIMEOUT // 60} minutos.")
            except asyncio.CancelledError:
                # Apagado del servidor: NO escribir 'error' permanente. El item queda
                # como está (corriendo) y el reconcile al reiniciar lo reanuda.
                ACTIVE_TASKS.pop(scan_id, None)
                raise
            except Exception as exc:
                await _mark_scan_error(scan_id, f"{type(exc).__name__}: {exc}")
            finally:
                ACTIVE_TASKS.pop(scan_id, None)
        # Fuera del semáforo: commit POR-TARGET del estado final según el scan real.
        async with get_session() as session:
            sc = await session.get(Scan, scan_id)
            ok = sc is not None and sc.status == "done"
            reason = (sc.error_summary if sc else None) or "El escaneo no terminó."
        await _set_item_state(item_id, "hecho" if ok else "error",
                              error=None if ok else reason)
        await _recompute_batch(batch_id)

    await asyncio.gather(*[_one(*p) for p in plan], return_exceptions=True)
    await _recompute_batch(batch_id)


async def resume_batch(batch_id: str, retry_errors: bool = False) -> None:
    """Reanuda un lote interrumpido: relanza SOLO lo no-hecho (pendiente/interrumpido),
    y opcionalmente reencola los 'error'. Los 'hecho' se respetan (no se re-escanean)."""
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        if not b:
            return
        if retry_errors:
            errs = list((await session.execute(
                select(ScanBatchItem).where(
                    ScanBatchItem.batch_id == batch_id, ScanBatchItem.state == "error")
            )).scalars().all())
            for it in errs:
                it.state = "pendiente"
                it.error_summary = None
        b.status = "corriendo"
        b.finished_at = None
    spawn(run_batch(batch_id))


async def reconcile_interrupted_batches() -> int:
    """Al ARRANCAR la app: reconcilia los lotes que quedaron a mitad por un corte.
    Marca sus items 'corriendo' como 'interrumpido' (y sus scans en vuelo como
    'interrumpido'), y deja el lote en 'interrumpido' para que la UI ofrezca REANUDAR.
    NO relanza por su cuenta: el usuario decide (banner '¿Reanudar?')."""
    reconciled = 0
    async with get_session() as session:
        batches = list((await session.execute(
            select(ScanBatch).where(ScanBatch.status.in_(["pendiente", "corriendo"]))
        )).scalars().all())
        for b in batches:
            items = list((await session.execute(
                select(ScanBatchItem).where(ScanBatchItem.batch_id == b.id)
            )).scalars().all())
            for it in items:
                if it.state == "corriendo":
                    it.state = "interrumpido"
                    if it.scan_id:
                        sc = await session.get(Scan, it.scan_id)
                        if sc and sc.status in ("queued", "running"):
                            sc.status = "interrumpido"
                            sc.finished_at = _now()
                            sc.error_summary = "Lote interrumpido (servidor reiniciado)."
            pend = sum(1 for it in items if it.state in ("pendiente", "interrumpido"))
            if pend:
                b.status = "interrumpido"
            else:
                b.status = "hecho"
                if not b.finished_at:
                    b.finished_at = _now()
            reconciled += 1
    if reconciled:
        logger.warning("Reconciliados %d lotes interrumpidos (esperando reanudar)", reconciled)
    return reconciled


async def run_rescan(jobs: list[tuple[str, int, str, list[str]]]) -> None:
    """Re-escaneo masivo de dominios EXISTENTES. Cada job lleva sus propios
    collectors (para que los dominios sociales corran los collectors sociales y
    los de dominio web los pasivos). `jobs` = (scan_id, domain_id, domain, collectors)."""
    sem = asyncio.Semaphore(settings.bulk_concurrency)
    await asyncio.gather(
        *[_run_batch_job(sid, did, dom, cols, sem, "run_rescan")
          for sid, did, dom, cols in jobs],
        return_exceptions=True,
    )


async def run_rerun_bulk(jobs: list[tuple[str, list[str]]]) -> None:
    """Re-escaneo PARCIAL masivo: re-corre un subconjunto de fuentes sobre el ÚLTIMO
    scan completado de varios dominios, MERGEANDO en cada uno (no crea filas nuevas ni
    borra las otras categorías). `jobs` = [(scan_id, collector_names), ...]. Concurrencia
    acotada para no saturar."""
    sem = asyncio.Semaphore(settings.bulk_concurrency)

    async def _one(scan_id: str, names: list[str]) -> None:
        async with sem:
            await rerun_collectors(scan_id, names)

    await asyncio.gather(
        *[_one(sid, names) for sid, names in jobs],
        return_exceptions=True,   # un rerun nunca tumba al resto del lote
    )


async def rerun_collectors(scan_id: str, collector_names: list[str] | None = None) -> None:
    """Re-ejecuta collectors puntuales sobre un scan EXISTENTE y mergea los
    resultados (NO crea una fila nueva). Pensado para reintentar el mismo dia las
    fuentes que fallaron por errores transitorios (crt.sh 502, wayback 503, etc.).

    Si `collector_names` es None, reintenta las fuentes con estado error/rate_limited.
    """
    task = asyncio.current_task()
    if task is not None:
        ACTIVE_TASKS[scan_id] = task
    try:
        await _rerun_collectors_inner(scan_id, collector_names)
    except asyncio.CancelledError:
        await _mark_scan_error(scan_id, "Reintento cancelado por el usuario.")
        raise
    finally:
        ACTIVE_TASKS.pop(scan_id, None)


async def _rerun_collectors_inner(scan_id: str, collector_names: list[str] | None) -> None:
    sem = asyncio.Semaphore(settings.max_concurrent_collectors)
    headers = {"User-Agent": settings.user_agent}

    # Resolver scan, dominio y que collectors reintentar
    async with get_session() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            logger.warning("rerun: scan %s inexistente", scan_id)
            return
        domain_id = scan.domain_id
        runs = (await session.execute(
            select(CollectorRun).where(CollectorRun.scan_id == scan_id)
        )).scalars().all()
        targets = list(collector_names) if collector_names else [
            r.collector for r in runs if r.status in ("error", "rate_limited", "no_data")
        ]
        scan.status = "running"
        scan.error_summary = None

    if not targets:
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            if s:
                s.status = "done"
        return

    async with get_session() as session:
        domain_obj = await session.get(Domain, domain_id)
        target_type = domain_obj.target_type if domain_obj else "domain"
        apex = domain_obj.domain if domain_obj else ""
        social_target = _build_social_target(domain_obj) if domain_obj else apex

    is_social = target_type == "social"
    effective_target = social_target if is_social else apex
    # Enrichers de fase 2: no son clases registradas (get_collector devuelve None), hay que
    # despacharlos explícitamente o el rerun por categoría sería un NO-OP para ellos.
    want_ip_intel = "ip_intel" in targets and not is_social
    want_takeover = "subdomain_takeover" in targets and not is_social
    want_leak = "leak_check" in targets and not is_social
    _ENRICHERS = ("ip_intel", "subdomain_takeover", "leak_check")
    normal = [n for n in targets if n not in _ENRICHERS]
    classes = [c for n in normal if (c := get_collector(n)) and c.is_available()]

    try:
        # Borrar los CollectorRun viejos de las fuentes a reintentar (sin duplicar)
        async with get_session() as session:
            await session.execute(delete(CollectorRun).where(
                CollectorRun.scan_id == scan_id,
                CollectorRun.collector.in_(targets),
            ))

        async with httpx.AsyncClient(
            headers=headers, timeout=settings.http_timeout, follow_redirects=True,
        ) as client:
            async def _work() -> None:
                if classes:
                    # Rescan forzado: saltar el cache para traer datos frescos
                    results = await asyncio.gather(
                        *[_run_collector(c, effective_target, client, scan_id, sem, bypass_cache=True) for c in classes]
                    )
                    found = [f for chunk in results for f in chunk]
                    if found:
                        await apply_findings(domain_id, scan_id, found)
                # ip_intel y subdomain_takeover comparten el set de hosts (recomputado desde
                # los findings ACTUALES del scan); leak_check usa los emails.
                if want_ip_intel or want_takeover:
                    current = await get_scan_findings(scan_id)
                    hosts = {apex}
                    for f in current:
                        if f.category == "subdomain" and f.title:
                            hosts.add(f.title)
                        elif f.fingerprint and f.fingerprint.startswith("infra|shared_cert|") and f.evidence:
                            hosts.add(f.evidence.strip())
                    if want_ip_intel:
                        ip_found = await _run_ip_intel(hosts, apex, client, scan_id)
                        if ip_found:
                            await apply_findings(domain_id, scan_id, ip_found)
                    if want_takeover:
                        tk_found = await _run_takeover(hosts, apex, client, scan_id)
                        if tk_found:
                            await apply_findings(domain_id, scan_id, tk_found)
                if want_leak:
                    # Emails del scan actual + los conocidos del dominio (igual que el scan full)
                    current = await get_scan_findings(scan_id)
                    emails = _emails_from_findings(current) | await _known_emails(domain_id)
                    leak_found = await _run_leak_intel(emails, apex, client, scan_id)
                    if leak_found:
                        await apply_findings(domain_id, scan_id, leak_found)

            await asyncio.wait_for(_work(), timeout=SCAN_TIMEOUT)

        # Recomputar totales del scan desde la asociacion
        async with get_session() as session:
            total = (await session.execute(
                select(func.count()).select_from(ScanFinding)
                .where(ScanFinding.scan_id == scan_id)
            )).scalar_one()
            new_count = (await session.execute(
                select(func.count()).select_from(ScanFinding)
                .where(ScanFinding.scan_id == scan_id, ScanFinding.status == "new")
            )).scalar_one()

        try:
            await build_scan_graph(scan_id, apex)
        except Exception as gexc:
            logger.exception("rerun: fallo grafo %s: %s", scan_id, gexc)

        # Ciclo de vida + puntaje desde los ACTIVOS del target (igual que el scan full).
        partial = await scan_is_partial(scan_id)
        await update_finding_states(domain_id, scan_id, partial)
        exposure, _lvl = compute_exposure(await active_findings(domain_id))
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            if s:
                s.status = "done"
                s.finished_at = _now()
                s.total_findings = total
                s.new_since_last = new_count
                s.exposure_score = exposure
                s.partial = partial
        logger.info("rerun scan %s: %d findings totales (%d nuevos)", scan_id, total, new_count)

    except Exception as exc:
        logger.exception("rerun scan %s fallo", scan_id)
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            if s:
                s.status = "error"
                s.finished_at = _now()
                s.error_summary = f"{type(exc).__name__}: {exc}"[:500]


async def run_scan(
    scan_id: str,
    domain_id: int,
    domain: str,
    collector_names: list[str],
    maigret_all_sites: bool = False,
) -> None:
    """Ejecuta el scan completo. Pensado para correr como tarea asyncio de fondo
    (lanzar SIEMPRE via spawn(), nunca asyncio.create_task a secas).

    Ciclo de estado visible: el Scan se crea 'queued' (en cola); aca pasa a
    'running' (escaneando, con started_at real) y termina en done/error. La
    tarea queda registrada en ACTIVE_TASKS mientras vive (deteccion de
    huerfanos + cancelacion a pedido).

    Para scans sociales (target_type="social"):
    - Corre los SOCIAL_COLLECTORS en vez de los PASSIVE_COLLECTORS
    - Pasa el target social completo (nombre|handle|ruc|email) a los collectors
    - Omite la fase de ip_intel (no aplica sin dominio)
    """
    sem = asyncio.Semaphore(settings.max_concurrent_collectors)
    headers = {"User-Agent": settings.user_agent}

    # Registrar la tarea viva (para /scans/stuck y la cancelacion a pedido) y
    # pasar el scan a 'running': el frontend ve "en cola" -> "escaneando".
    task = asyncio.current_task()
    if task is not None:
        ACTIVE_TASKS[scan_id] = task
    try:
        async with get_session() as session:
            scan_row = await session.get(Scan, scan_id)
            if scan_row is None:
                logger.warning("run_scan: scan %s ya no existe (borrado?)", scan_id)
                return
            scan_row.status = "running"
            scan_row.started_at = _now()   # cuando EMPEZO de verdad, no cuando se encolo
            domain_obj = await session.get(Domain, domain_id)
            target_type = domain_obj.target_type if domain_obj else "domain"
            social_target = _build_social_target(domain_obj) if domain_obj else domain

        is_social = target_type == "social"
        await _run_scan_inner(
            scan_id, domain_id, domain, collector_names, maigret_all_sites,
            sem, headers, is_social, social_target,
        )
    except asyncio.CancelledError:
        await _mark_scan_error(scan_id, "Escaneo cancelado por el usuario.")
        raise
    finally:
        ACTIVE_TASKS.pop(scan_id, None)
        COLLECTOR_TASKS.pop(scan_id, None)
        SKIP_COLLECTORS.pop(scan_id, None)


async def _run_scan_inner(
    scan_id: str,
    domain_id: int,
    domain: str,
    collector_names: list[str],
    maigret_all_sites: bool,
    sem: asyncio.Semaphore,
    headers: dict,
    is_social: bool,
    social_target: str,
) -> None:
    """Cuerpo del scan (collectors + fase 2 + diff + grafo + clasificacion).
    Cierra el Scan en done/error; el ciclo queued->running y el registro de la
    tarea viven en run_scan()."""
    # Resolver clases validas y disponibles
    classes: list[type[BaseCollector]] = []
    for name in collector_names:
        cls = get_collector(name)
        if cls and cls.is_available():
            classes.append(cls)

    # Configurar maigret con el parámetro all_sites si aplica
    if maigret_all_sites:
        for cls in classes:
            if cls.name == "maigret_username":
                cls._all_sites = True

    # El target que se pasa a los collectors
    effective_target = social_target if is_social else domain

    try:
        async with httpx.AsyncClient(
            headers=headers,
            timeout=settings.http_timeout,
            follow_redirects=True,
        ) as client:
            async def _collect() -> list[FindingData]:
                # Una tarea por colector, registradas en COLLECTOR_TASKS para poder OMITIR
                # una fuente puntual (skip_collector) sin matar el scan.
                col_tasks = {
                    c.name: asyncio.ensure_future(
                        _run_collector(c, effective_target, client, scan_id, sem))
                    for c in classes
                }
                COLLECTOR_TASKS[scan_id] = col_tasks
                results = await asyncio.gather(*col_tasks.values())
                found: list[FindingData] = [f for chunk in results for f in chunk]
                # Fase 2: ip_intel + takeover + leak_check solo en dominio web (Tipo A)
                if not is_social:
                    hosts = _hosts_to_enrich(domain, found)
                    found += await _run_ip_intel(hosts, domain, client, scan_id)
                    found += await _run_takeover(hosts, domain, client, scan_id)
                    # Emails del scan actual + los YA conocidos del dominio (reuso): así el
                    # hallazgo de filtraciones no se pierde si contact_info falla esta vez,
                    # y los correos nuevos también se chequean.
                    emails = _emails_from_findings(found) | await _known_emails(domain_id)
                    found += await _run_leak_intel(emails, domain, client, scan_id)
                return found

            # Watchdog: si el scan excede el tope, aborta y se marca como error
            all_findings = await asyncio.wait_for(_collect(), timeout=SCAN_TIMEOUT)

        _total_seen, new_count = await apply_findings(domain_id, scan_id, all_findings)
        # CICLO DE VIDA a nivel TARGET (actualiza, no reemplaza). Si una fuente de ENUMERACIÓN
        # falló, el escaneo es PARCIAL y NO se resuelve nada (inputs degradados); los hallazgos
        # no re-vistos quedan ACTIVOS "no reverificados" (no se borran, no bajan el score).
        partial = await scan_is_partial(scan_id)
        await update_finding_states(domain_id, scan_id, partial)

        # Generar el grafo de entidades y relaciones a partir de los hallazgos
        try:
            graph_domain = domain if not is_social else (domain.split("|")[0] or domain)
            await build_scan_graph(scan_id, graph_domain)
        except Exception as graph_exc:
            logger.exception("Fallo al construir el grafo para el scan %s: %s", scan_id, graph_exc)

        # Clasificacion de sector/tipo (sobre los findings ya recolectados)
        classify_target = domain if not is_social else (domain.split("|")[0] or domain)
        await _classify_and_store(domain_id, classify_target, all_findings)

        # Puntaje CANÓNICO desde los hallazgos ACTIVOS del TARGET (verdad acumulada), no desde
        # el snapshot del scan: una fuente caída no puede bajar el puntaje.
        active = await active_findings(domain_id)
        exposure, _lvl = compute_exposure(active)
        async with get_session() as session:
            total = (await session.execute(
                select(func.count()).select_from(ScanFinding).where(ScanFinding.scan_id == scan_id)
            )).scalar_one()
            scan = (await session.execute(
                select(Scan).where(Scan.id == scan_id)
            )).scalar_one()
            scan.status = "done"
            scan.finished_at = _now()
            scan.collectors_run = [c.name for c in classes]
            scan.total_findings = total
            scan.new_since_last = new_count
            scan.exposure_score = exposure
            scan.partial = partial

        logger.info("Scan %s done: %d findings (parcial=%s), %d nuevos · activos=%d",
                    scan_id, total, partial, new_count, len(active))

    except Exception as exc:
        logger.exception("Scan %s fallo catastroficamente", scan_id)
        async with get_session() as session:
            scan = (await session.execute(
                select(Scan).where(Scan.id == scan_id)
            )).scalar_one_or_none()
            if scan:
                scan.status = "error"
                scan.finished_at = _now()
                scan.error_summary = f"{type(exc).__name__}: {exc}"[:500]
