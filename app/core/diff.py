"""Motor de diff — el corazon del monitoreo mensual.

Dado el conjunto de FindingData recolectados en un scan, los persiste contra
el historico del dominio:
  - fingerprint ya conocido  -> update last_seen + datos, status=existing
  - fingerprint nuevo        -> insert con first_seen=now, status=new

Asi, en cada scan sabemos exactamente QUE APARECIO NUEVO desde la ultima vez.
Patron analogo al dedup (source, external_id) del Crawler, extendido con
first_seen/last_seen para el eje temporal.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select

from app.collectors.base import FindingData
from storage.database import get_session
from storage.models import CollectorRun, Finding, ScanFinding

# La FUENTE de un finding (Finding.source) no siempre coincide con el nombre del
# CollectorRun (lo que registra ok_collectors_of_scan). ip_intel emite findings con
# source 'ip_intel', 'internetdb' y 'reverse_ip', pero su CollectorRun se llama 'ip_intel'.
# Este alias evita "resolver de más" Y "arrastrar de más": que un finding internetdb/reverse_ip
# se compare contra el collector que de verdad lo corrió.
_SOURCE_COLLECTOR_ALIAS = {"internetdb": "ip_intel", "reverse_ip": "ip_intel"}

# Estado de ScanFinding para hallazgos ARRASTRADOS (carry-over): su fuente no se pudo
# verificar este scan, así que no son "existing" confirmados ni "new". Se separan para que
# el diff de cambios los muestre en "Sin verificar" (y no los cuente como "persisten").
CARRIED = "carried"


def collector_of_source(source: str | None) -> str:
    """Nombre del CollectorRun que produce un Finding.source dado (aplica el alias).
    Fuente ÚNICA compartida por update_finding_states (ciclo de vida) y compute_changes
    (diff de cambios) para que no vuelvan a desincronizarse."""
    s = source or ""
    return _SOURCE_COLLECTOR_ALIAS.get(s, s)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


async def apply_findings(
    domain_id: int, scan_id: str, found: list[FindingData]
) -> tuple[int, int]:
    """Persiste los hallazgos del scan aplicando el diff.

    Returns: (total_en_este_scan, nuevos_desde_el_ultimo)
    """
    now = _now()

    # Dedup intra-scan por fingerprint (varios collectors pueden traer el mismo)
    by_fp: dict[str, FindingData] = {}
    for f in found:
        by_fp.setdefault(f.fingerprint, f)

    new_count = 0
    async with get_session() as session:
        # Findings previos de este dominio, indexados por fingerprint
        existing_rows = (await session.execute(
            select(Finding).where(Finding.domain_id == domain_id)
        )).scalars().all()
        existing = {f.fingerprint: f for f in existing_rows}

        # finding_ids ya asociados a ESTE scan: para que re-aplicar (rerun parcial)
        # sea idempotente y no viole UNIQUE(scan_id, finding_id).
        already_in_scan = set((await session.execute(
            select(ScanFinding.finding_id).where(ScanFinding.scan_id == scan_id)
        )).scalars().all())

        for fp, fd in by_fp.items():
            row = existing.get(fp)
            if row is None:
                # Hallazgo nuevo
                row = Finding(
                    domain_id=domain_id,
                    last_scan_id=scan_id,
                    fingerprint=fp,
                    category=fd.category,
                    severity=fd.severity,
                    title=fd.title,
                    description=fd.description,
                    evidence=fd.evidence,
                    source=fd.source,
                    recommendation=fd.recommendation,
                    sensitive=fd.sensitive,
                    first_seen=now,
                    last_seen=now,
                    status="new",
                )
                session.add(row)
                await session.flush()  # obtener row.id para la asociacion
                this_status = "new"
                new_count += 1
            else:
                # Hallazgo ya conocido: refrescar datos y marcar como existente
                row.last_seen = now
                row.last_scan_id = scan_id
                row.status = "existing"
                row.severity = fd.severity
                row.title = fd.title
                row.description = fd.description
                row.evidence = fd.evidence
                row.source = fd.source
                row.recommendation = fd.recommendation
                row.sensitive = fd.sensitive
                this_status = "existing"

            # Registrar la aparicion en ESTE scan con su estado puntual.
            # Si ya estaba asociado (rerun parcial sobre el mismo scan), no duplicar.
            if row.id not in already_in_scan:
                session.add(ScanFinding(
                    scan_id=scan_id, finding_id=row.id, status=this_status
                ))
                already_in_scan.add(row.id)

    return len(by_fp), new_count


async def get_scan_findings(
    scan_id: str,
    category: str | None = None,
    severity: str | None = None,
    status: str | None = None,
) -> list[Finding]:
    """Findings vistos en un scan dado (via la asociacion ScanFinding), con el
    estado new/existing tal como estaba EN ESE scan. Filtros opcionales."""
    async with get_session() as session:
        # Estado por-scan de cada finding
        sf_rows = (await session.execute(
            select(ScanFinding.finding_id, ScanFinding.status)
            .where(ScanFinding.scan_id == scan_id)
        )).all()
        status_by_id = {fid: st for fid, st in sf_rows}
        if not status_by_id:
            return []

        q = select(Finding).where(Finding.id.in_(list(status_by_id.keys())))
        if category:
            q = q.where(Finding.category == category)
        if severity:
            q = q.where(Finding.severity == severity)
        findings = list((await session.execute(q)).scalars().all())

    # Sobreescribir status con el de este scan puntual (no el global)
    for f in findings:
        f.status = status_by_id.get(f.id, f.status)
    if status:
        findings = [f for f in findings if f.status == status]

    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.category, f.title))
    return findings


# Fuentes de ENUMERACIÓN (inventario de subdominios). Son UNIÓN: si una cae, las otras
# cubren. Pero si alguna falla, el inventario y los chequeos derivados (breach/leak) pueden
# quedar incompletos -> el escaneo se marca PARCIAL y NO resuelve nada (no se puede confirmar
# ausencias con inputs degradados).
ENUMERATION_COLLECTORS = {"crt_sh", "certspotter", "hackertarget", "rapiddns", "subfinder"}

# Fuentes HOLÍSTICAS / SELF-CONTAINED: emiten un veredicto ÚNICO por sujeto y su determinación
# NO depende del inventario de enumeración (consultan DNS/HTTP directos). Cuando una de estas
# re-corre OK, SUPERSEDE sus propios hallazgos previos del mismo sujeto: los que NO reaparecen se
# RESUELVEN aun en un escaneo PARCIAL (una caída de enumeración no debe dejar vivos hallazgos que
# la fuente ya re-evaluó). Resuelve estados contradictorios apilados — p.ej. correo: la POSTURA
# única ('email|posture|') reemplaza los DMARC/SPF granulares de una versión vieja del colector.
SUPERSEDING_SOURCES = {"email_security"}


async def scan_is_partial(scan_id: str) -> bool:
    """True si alguna fuente de ENUMERACIÓN no corrió OK (error/rate_limited/no_data/skipped):
    el inventario puede estar incompleto -> escaneo PARCIAL (no se resuelve nada)."""
    async with get_session() as session:
        rows = (await session.execute(
            select(CollectorRun.collector, CollectorRun.status)
            .where(CollectorRun.scan_id == scan_id,
                   CollectorRun.collector.in_(list(ENUMERATION_COLLECTORS)))
        )).all()
    return any(status != "ok" for _c, status in rows)


async def update_finding_states(domain_id: int, scan_id: str, partial: bool) -> dict:
    """Actualiza el CICLO DE VIDA de los hallazgos del TARGET tras un escaneo (no reemplaza:
    actualiza). Para cada hallazgo del dominio:
      - re-visto este scan          -> ACTIVE (verificado presente, last_verified_at=ahora).
      - NO visto, su fuente OK y el scan NO es parcial -> RESOLVED (confirmado que ya no está).
      - NO visto, fuente caída / scan PARCIAL          -> UNVERIFIED (sigue ACTIVO, no
        reverificado). Una falla NUNCA resuelve ni baja el score; un RESOLVED previo no se
        resucita por una falla posterior.
    Los no-resueltos se enlazan a ESTE scan (status CARRIED) para que aparezcan en su vista.
    Devuelve conteos por estado. Idempotente."""
    ok = await ok_collectors_of_scan(scan_id)
    now = _now()
    counts = {"active": 0, "unverified": 0, "resolved": 0}
    async with get_session() as session:
        # 'seen' = GENUINAMENTE recolectado este scan (new/existing). EXCLUYE 'carried' (los
        # arrastrados de una corrida previa): si no, re-evaluar marcaría como ACTIVE algo que
        # solo está arrastrado (rompe la idempotencia y pierde el estado 'unverified').
        seen = set((await session.execute(
            select(ScanFinding.finding_id).where(
                ScanFinding.scan_id == scan_id, ScanFinding.status != CARRIED)
        )).scalars().all())
        already = set((await session.execute(
            select(ScanFinding.finding_id).where(ScanFinding.scan_id == scan_id)
        )).scalars().all())
        findings = (await session.execute(
            select(Finding).where(Finding.domain_id == domain_id)
        )).scalars().all()
        for f in findings:
            if f.id in seen:
                f.state = "active"
                f.last_verified_at = now
                f.last_scan_id = scan_id
                counts["active"] += 1
            elif collector_of_source(f.source) in ok and (
                    not partial or collector_of_source(f.source) in SUPERSEDING_SOURCES):
                # Fuente OK y NO reapareció -> RESUELTO. En scan COMPLETO vale para cualquier
                # fuente; en scan PARCIAL, solo para fuentes HOLÍSTICAS (SUPERSEDING_SOURCES): su
                # salida nueva SUPERSEDE a la vieja del mismo sujeto (su veredicto no depende del
                # inventario de enumeración, así que una caída de enumeración no debe preservarla).
                f.state = "resolved"
                counts["resolved"] += 1
            elif f.state == "resolved":
                counts["resolved"] += 1         # ya resuelto; una falla no lo resucita
            else:
                f.state = "unverified"          # no reverificado: sigue ACTIVO
                f.last_scan_id = scan_id
                counts["unverified"] += 1
                if f.id not in already:          # mostrarlo en la vista del scan
                    session.add(ScanFinding(scan_id=scan_id, finding_id=f.id, status=CARRIED))
                    already.add(f.id)
    return counts


async def active_findings(domain_id: int) -> list[Finding]:
    """Hallazgos ACTIVOS del TARGET (verdad acumulada): todo lo que NO está 'resolved'
    (active + unverified). El puntaje de exposición se calcula sobre ESTE conjunto, no sobre
    el snapshot de un solo escaneo -> una fuente caída no puede bajar el score."""
    async with get_session() as session:
        return list((await session.execute(
            select(Finding).where(Finding.domain_id == domain_id, Finding.state != "resolved")
        )).scalars().all())


async def ok_collectors_of_scan(scan_id: str) -> set[str]:
    """Collectors que corrieron con EXITO (status='ok') en este scan.

    Es el insumo para endurecer el 'resuelto': un hallazgo solo se da por resuelto
    si la fuente que lo detecta (Finding.source) volvio a correr OK en el scan actual
    y aun asi no reaparecio. Si la fuente fallo / no corrio, su desaparicion NO es
    confirmable (queda 'sin verificar'), evitando el falso 'lo arreglaron'."""
    async with get_session() as session:
        rows = (await session.execute(
            select(CollectorRun.collector).where(
                CollectorRun.scan_id == scan_id, CollectorRun.status == "ok",
            )
        )).scalars().all()
    return set(rows)
