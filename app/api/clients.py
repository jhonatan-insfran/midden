"""Endpoints de clientes y sus dominios."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app.core.dedup import (
    find_duplicate_groups, find_existing_domain, merge_all_duplicates,
)
from app.core.domain_utils import (
    InvalidDomainError, client_name_from_domain, normalize_domain,
)
from app.core.exposure import level_from_score
from app.schemas import (
    BatchOut, BulkScan, BulkScanResult, ClientCreate, ClientOut, ClientSummaryOut, ClientUpdate,
    DomainAddOut, DomainCreate, DomainOut, DomainUpdate, DuplicatesResponse,
    IncompleteScansResponse, MergeDuplicatesResult, ReRunIncompleteRequest, RescanRequest,
    ResumeBatchRequest,
)
from storage.database import get_session
from storage.models import (
    Client, Domain, Edge, Entity, Scan, ScanBatch, ScanBatchItem,
)

_GRAPH_TYPE_LABELS = {
    "domain": "Dominio", "subdomain": "Subdominio", "ip": "Dirección IP",
    "asn": "Organización / ASN", "email": "Servidor de Correo",
    "certificate": "Certificado SSL", "technology": "Tecnología",
    "cve": "Vulnerabilidad (CVE)", "historic_url": "URL Histórica",
}


# Alias retrocompatible: la implementación vive ahora en app.core.domain_utils
_client_name_from_domain = client_name_from_domain

router = APIRouter(prefix="/api", tags=["clients"])


@router.post("/clients", response_model=ClientOut, status_code=201)
async def create_client(payload: ClientCreate) -> Client:
    async with get_session() as session:
        client = Client(
            name=payload.name.strip(),
            notes=payload.notes,
            category=(payload.category or "").strip() or None,
        )
        session.add(client)
        await session.flush()
        await session.refresh(client)
        return client


@router.get("/clients", response_model=list[ClientOut])
async def list_clients() -> list[Client]:
    """Lista todos los clientes (un cliente = carpeta de dominios escaneados)."""
    async with get_session() as session:
        result = await session.execute(select(Client).order_by(Client.name))
        return list(result.scalars().all())


@router.get("/clients/categories", response_model=list[str])
async def list_client_categories() -> list[str]:
    """Categorías (carpetas) en uso, para reutilizar al crear/editar objetivos.
    DEBE declararse antes de /clients/{client_id} para no chocar con el path param."""
    async with get_session() as session:
        rows = (await session.execute(
            select(Client.category).where(Client.category.isnot(None)).distinct()
        )).scalars().all()
    return sorted({(c or "").strip() for c in rows if c and c.strip()})


@router.get("/clients/summary", response_model=list[ClientSummaryOut])
async def clients_summary() -> list[dict]:
    """Vista panorámica en UNA sola llamada: por cada cliente, sus dominios y —por
    dominio— el último scan y el último COMPLETADO (con su high_findings_count, para
    calcular el riesgo en el frontend sin pedir findings).

    Reemplaza la cascada N+1 que hacía el dashboard (listClients → listDomains por
    cliente → listScans por dominio → getFindings por dominio): con 89 clientes eran
    cientos de requests; ahora son ~4 queries acotadas. DEBE declararse antes de
    /clients/{client_id} para no chocar con el path param."""
    from storage.models import Finding, ScanFinding

    async with get_session() as session:
        clients = list((await session.execute(
            select(Client).order_by(Client.name)
        )).scalars().all())
        if not clients:
            return []
        client_ids = [c.id for c in clients]

        domains = list((await session.execute(
            select(Domain).where(Domain.client_id.in_(client_ids))
        )).scalars().all())
        domain_ids = [d.id for d in domains]

        # Todos los scans del workspace en UNA query, agrupados por dominio (orden desc).
        scans_by_domain: dict[int, list[Scan]] = {}
        if domain_ids:
            all_scans = (await session.execute(
                select(Scan).where(Scan.domain_id.in_(domain_ids))
                .order_by(Scan.started_at.desc())
            )).scalars().all()
            for s in all_scans:
                scans_by_domain.setdefault(s.domain_id, []).append(s)

        latest_by_domain: dict[int, Scan] = {}
        latest_done_by_domain: dict[int, Scan] = {}
        running_by_domain: dict[int, bool] = {}
        done_ids: list[str] = []
        for did, slist in scans_by_domain.items():
            latest_by_domain[did] = slist[0]
            done = next((s for s in slist if s.status == "done"), None)
            if done is not None:
                latest_done_by_domain[did] = done
                done_ids.append(done.id)
            running_by_domain[did] = any(s.status in ("running", "queued") for s in slist)

        # high_findings_count SOLO de los últimos completados (los que pesan en el riesgo).
        high_counts: dict[str, int] = {}
        if done_ids:
            res = await session.execute(
                select(ScanFinding.scan_id, func.count(Finding.id))
                .join(Finding, ScanFinding.finding_id == Finding.id)
                .where(Finding.severity == "high", ScanFinding.scan_id.in_(done_ids))
                .group_by(ScanFinding.scan_id)
            )
            high_counts = {scan_id: count for scan_id, count in res.all()}

        domains_by_client: dict[int, list[Domain]] = {}
        for d in domains:
            domains_by_client.setdefault(d.client_id, []).append(d)

        def lite(s: Scan | None) -> dict | None:
            if s is None:
                return None
            return {
                "id": s.id, "domain_id": s.domain_id, "mode": s.mode, "status": s.status,
                "started_at": s.started_at, "finished_at": s.finished_at,
                "collectors_run": s.collectors_run, "total_findings": s.total_findings,
                "new_since_last": s.new_since_last, "error_summary": s.error_summary,
                "high_findings_count": high_counts.get(s.id, 0),
                "exposure_score": s.exposure_score,
                "exposure_level": level_from_score(s.exposure_score),
                "partial": s.partial,
            }

        out: list[dict] = []
        for c in clients:
            cdomains = domains_by_client.get(c.id, [])
            scans_map: dict[str, dict] = {}
            for d in cdomains:
                scans_map[str(d.id)] = {
                    "latest": lite(latest_by_domain.get(d.id)),
                    "latest_done": lite(latest_done_by_domain.get(d.id)),
                    "running": running_by_domain.get(d.id, False),
                }
            out.append({
                "client": ClientOut.model_validate(c),
                "domains": [DomainOut.model_validate(d) for d in cdomains],
                "scans": scans_map,
            })
        return out


@router.get("/findings/search")
async def findings_search(
    source: list[str] = Query(default=[]),
    category: list[str] = Query(default=[]),
    severity: str | None = None,
) -> dict:
    """Búsqueda CROSS-CLIENTE por TIPO de hallazgo: qué clientes/dominios tienen findings de
    un `source` y/o `category` dados, en su ÚLTIMO scan COMPLETADO. P.ej. para "breach":
    source=breach_check&source=leak_check. Devuelve filas por dominio (conteo, severidad
    máxima, fuentes, títulos de muestra) + el scan_id para enlazar. Batched como
    /clients/summary (no cascada N+1). DEBE ir antes de /clients/{client_id}."""
    from storage.models import Finding, ScanFinding

    sources = [s for s in source if s]
    cats = [c for c in category if c]
    empty = {"matches": [], "total_domains": 0, "total_clients": 0}
    if not sources and not cats:
        return empty

    async with get_session() as session:
        clients = {c.id: c for c in (await session.execute(
            select(Client).order_by(Client.name)
        )).scalars().all()}
        if not clients:
            return empty

        domains = list((await session.execute(
            select(Domain).where(Domain.client_id.in_(list(clients.keys())))
        )).scalars().all())
        domain_by_id = {d.id: d for d in domains}
        if not domain_by_id:
            return empty

        # Último scan COMPLETADO por dominio (estado actual).
        all_done = (await session.execute(
            select(Scan).where(Scan.domain_id.in_(list(domain_by_id.keys())), Scan.status == "done")
            .order_by(Scan.started_at.desc())
        )).scalars().all()
        latest_done: dict[int, Scan] = {}
        for s in all_done:
            latest_done.setdefault(s.domain_id, s)      # primero = más reciente (orden desc)
        scan_to_domain = {s.id: did for did, s in latest_done.items()}
        if not scan_to_domain:
            return empty

        # Findings que matchean (source y/o category) dentro de esos scans.
        cond = []
        if sources:
            cond.append(Finding.source.in_(sources))
        if cats:
            cond.append(Finding.category.in_(cats))
        q = (select(ScanFinding.scan_id, Finding.severity, Finding.source, Finding.title)
             .join(Finding, ScanFinding.finding_id == Finding.id)
             .where(ScanFinding.scan_id.in_(list(scan_to_domain.keys())), or_(*cond)))
        if severity:
            q = q.where(Finding.severity == severity)
        rows = (await session.execute(q)).all()

        SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
        agg: dict[str, dict] = {}
        for scan_id, sev, src, title in rows:
            g = agg.setdefault(scan_id, {"count": 0, "sev": "info", "sources": set(), "samples": []})
            g["count"] += 1
            if SEV.get(sev, 9) < SEV.get(g["sev"], 9):
                g["sev"] = sev
            if src:
                g["sources"].add(src)
            if len(g["samples"]) < 3 and title:
                g["samples"].append(title)

        matches = []
        for scan_id, g in agg.items():
            d = domain_by_id[scan_to_domain[scan_id]]
            c = clients.get(d.client_id)
            if not c:
                continue
            sc = latest_done[d.id]
            matches.append({
                "client_id": c.id, "client_name": c.name,
                "domain_id": d.id, "domain": d.domain, "scan_id": scan_id,
                "count": g["count"], "top_severity": g["sev"],
                "sources": sorted(g["sources"]), "samples": g["samples"],
                "finished_at": sc.finished_at, "exposure_score": sc.exposure_score,
                "exposure_level": level_from_score(sc.exposure_score),
            })
        matches.sort(key=lambda m: (SEV.get(m["top_severity"], 9), -m["count"], m["client_name"].lower()))
        return {
            "matches": matches,
            "total_domains": len(matches),
            "total_clients": len({m["client_id"] for m in matches}),
        }


@router.get("/clients/{client_id}", response_model=ClientOut)
async def get_client(client_id: int) -> Client:
    async with get_session() as session:
        client = await session.get(Client, client_id)
        if not client:
            raise HTTPException(404, "Cliente no encontrado")
        return client


@router.delete("/clients/{client_id}", status_code=204)
async def delete_client(client_id: int) -> None:
    async with get_session() as session:
        client = await session.get(Client, client_id)
        if not client:
            raise HTTPException(404, "Cliente no encontrado")
        # Cascada (FK ON DELETE CASCADE): borra dominios, scans y findings
        await session.delete(client)


@router.patch("/clients/{client_id}", response_model=ClientOut)
async def update_client(client_id: int, payload: ClientUpdate) -> Client:
    """Actualiza nombre, notas y estado en pipeline del cliente. Campos omitidos no se tocan."""
    async with get_session() as session:
        client = await session.get(Client, client_id)
        if not client:
            raise HTTPException(404, "Cliente no encontrado")
        
        # Extraer solo los campos explícitamente enviados (admitiendo nulls)
        data = payload.model_dump(exclude_unset=True)
        
        if "name" in data:
            val = data["name"]
            stripped = val.strip() if val else ""
            if not stripped:
                raise HTTPException(422, "El nombre no puede estar vacío")
            client.name = stripped
        if "notes" in data:
            client.notes = data["notes"]
        if "category" in data:
            cat = (data["category"] or "").strip()
            client.category = cat or None
        await session.flush()
        await session.refresh(client)
        return client


@router.post("/clients/{client_id}/domains", response_model=DomainAddOut, status_code=201)
async def add_domain(client_id: int, payload: DomainCreate) -> DomainAddOut:
    """Agrega un dominio al cliente. PREVENCIÓN de duplicados: si el dominio
    NORMALIZADO ya existe (este u otro cliente), NO se crea uno nuevo: se devuelve
    el existente con reused=True y un mensaje (así no duplicás al olvidar que ya lo tenías)."""
    async with get_session() as session:
        client = await session.get(Client, client_id)
        if not client:
            raise HTTPException(404, "Cliente no encontrado")

        # Para objetivos sociales, el campo 'domain' es el nombre/handle
        # y NO necesita normalización de dominio web
        if payload.target_type == "social":
            identifier = (payload.domain or payload.social_handle or "").strip()
            if not identifier:
                raise HTTPException(422, "Se requiere un nombre o handle para el objetivo social")
            clean_domain = identifier
        else:
            try:
                clean_domain = normalize_domain(payload.domain)
            except InvalidDomainError as exc:
                raise HTTPException(422, str(exc))

            # ¿Ya existe ese dominio normalizado? -> reusar, no duplicar
            existing = await find_existing_domain(session, clean_domain)
            if existing is not None:
                owner = await session.get(Client, existing.client_id)
                owner_name = owner.name if owner else "?"
                same = existing.client_id == client_id
                msg = (
                    f"Este dominio ya existía (cliente {owner_name}). No se duplicó."
                    if same else
                    f"Este dominio ya existía en el cliente {owner_name}. No se creó "
                    f"un duplicado: usá ese. Si querés unificarlos, fusioná duplicados."
                )
                out = DomainAddOut.model_validate(existing)
                out.reused = True
                out.message = msg
                out.existing_client_id = existing.client_id
                out.existing_client_name = owner_name
                return out

        domain = Domain(
            client_id=client_id,
            domain=clean_domain,
            scope_notes=payload.scope_notes,
            authorization_on_file=payload.authorization_on_file,
            authorization_date=payload.authorization_date,
            # Social OSINT
            target_type=payload.target_type,
            social_handle=payload.social_handle,
            social_email=payload.social_email,
            ruc=payload.ruc,
        )
        session.add(domain)
        try:
            await session.flush()
        except IntegrityError:
            raise HTTPException(409, "Ese dominio/objetivo ya existe para este cliente")
        await session.refresh(domain)
        return DomainAddOut.model_validate(domain)


@router.get("/clients/{client_id}/domains", response_model=list[DomainOut])
async def list_domains(client_id: int) -> list[Domain]:
    async with get_session() as session:
        result = await session.execute(
            select(Domain).where(Domain.client_id == client_id).order_by(Domain.domain)
        )
        return list(result.scalars().all())


@router.get("/domains/{domain_id}", response_model=DomainOut)
async def get_domain(domain_id: int) -> Domain:
    async with get_session() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(404, "Dominio no encontrado")
        return domain


@router.patch("/domains/{domain_id}", response_model=DomainOut)
async def update_domain(domain_id: int, payload: DomainUpdate) -> Domain:
    """Edición del dominio (se normaliza al guardar: sin esquema/path/www., apex)
    y override manual del sector / tipo de sitio. Campos omitidos no se tocan."""
    valid_sectors = {
        "salud", "educacion", "financiero", "legal", "gobierno", "retail",
        "gastronomia", "industria", "tecnologia", "inmobiliaria", "turismo",
        "medios", "ong", "otro",
    }
    valid_types = {"institucional", "ecommerce", "blog", "portal", "landing", "desconocido"}
    async with get_session() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(404, "Dominio no encontrado")
        data = payload.model_dump(exclude_unset=True)
        if "domain" in data and data["domain"] is not None:
            if domain.target_type == "social":
                # En objetivos sociales 'domain' es el nombre/handle: sin normalización web
                new_dom = (data["domain"] or "").strip()
                if not new_dom:
                    raise HTTPException(422, "El nombre del objetivo no puede estar vacío")
            else:
                try:
                    new_dom = normalize_domain(data["domain"])
                except InvalidDomainError as exc:
                    raise HTTPException(422, str(exc))
            if new_dom != domain.domain:
                clash = (await session.execute(
                    select(Domain).where(
                        Domain.client_id == domain.client_id,
                        Domain.domain == new_dom,
                        Domain.id != domain.id,
                    )
                )).scalars().first()
                if clash:
                    raise HTTPException(
                        409, f"El cliente ya tiene el dominio '{new_dom}' (normalizado). "
                             "Borrá uno de los dos en vez de editarlo.")
                domain.domain = new_dom
        if "sector" in data:
            val = data["sector"]
            if val is not None and val not in valid_sectors:
                raise HTTPException(422, f"Sector no válido. Opciones: {', '.join(sorted(valid_sectors))}")
            domain.sector = val
        if "site_type" in data:
            val = data["site_type"]
            if val is not None and val not in valid_types:
                raise HTTPException(422, f"Tipo de sitio no válido. Opciones: {', '.join(sorted(valid_types))}")
            domain.site_type = val
        await session.flush()
        await session.refresh(domain)
        return domain


@router.delete("/domains/{domain_id}", status_code=204)
async def delete_domain(domain_id: int) -> None:
    async with get_session() as session:
        domain = await session.get(Domain, domain_id)
        if not domain:
            raise HTTPException(404, "Dominio no encontrado")
        # Cascada: borra scans, findings y collector_runs del dominio
        await session.delete(domain)


@router.get("/clients/{client_id}/graph")
async def client_graph(client_id: int) -> dict:
    """Grafo combinado del cliente: une los grafos del último escaneo completado
    de CADA dominio, fusionando las entidades por (tipo, valor). Así, una misma
    IP/ASN/certificado/dominio compartido conecta a dos dominios (similitud); si
    no comparten nada, quedan como subgrafos separados."""
    async with get_session() as session:
        domains = (await session.execute(
            select(Domain).where(Domain.client_id == client_id)
        )).scalars().all()
        scan_ids: list[tuple[str, str]] = []   # (scan_id, apex_domain)
        for d in domains:
            sc = (await session.execute(
                select(Scan).where(Scan.domain_id == d.id, Scan.status == "done")
                .order_by(Scan.started_at.desc())
            )).scalars().first()
            if sc:
                scan_ids.append((sc.id, d.domain))
        if not scan_ids:
            return {"nodes": [], "edges": []}

    # Reconstruir el grafo de cada scan para reflejar la lógica actual
    # (idempotente: solo agrega lo que falte, p.ej. dominios enlazados).
    from app.core.graph_builder import build_scan_graph
    for sid, apex in scan_ids:
        try:
            await build_scan_graph(sid, apex)
        except Exception:
            pass
    scan_id_list = [sid for sid, _ in scan_ids]

    async with get_session() as session:
        ents = (await session.execute(
            select(Entity).where(Entity.scan_id.in_(scan_id_list))
        )).scalars().all()
        edges = (await session.execute(
            select(Edge).where(Edge.scan_id.in_(scan_id_list))
        )).scalars().all()

    # Fusionar entidades por (tipo, valor) -> id sintético; marcar las compartidas
    key_to_id: dict[tuple[str, str], int] = {}
    key_scans: dict[tuple[str, str], set[str]] = {}
    oldid_to_key: dict[int, tuple[str, str]] = {}
    next_id = 1
    for e in ents:
        key = (e.type, e.value)
        oldid_to_key[e.id] = key
        if key not in key_to_id:
            key_to_id[key] = next_id
            key_scans[key] = set()
            next_id += 1
        key_scans[key].add(e.scan_id)

    nodes = []
    for (etype, evalue), nid in key_to_id.items():
        shared = len(key_scans[(etype, evalue)]) > 1
        label_t = _GRAPH_TYPE_LABELS.get(etype, etype.capitalize())
        nodes.append({
            "id": nid, "label": evalue, "group": etype, "shared": shared,
            "title": f"{label_t}: {evalue}" + (" — compartido entre dominios" if shared else ""),
        })

    seen: set[tuple[int, int, str]] = set()
    out_edges = []
    for ed in edges:
        sk = oldid_to_key.get(ed.source_id)
        tk = oldid_to_key.get(ed.target_id)
        if not sk or not tk:
            continue
        sid, tid = key_to_id[sk], key_to_id[tk]
        k = (sid, tid, ed.relation)
        if k in seen:
            continue
        seen.add(k)
        out_edges.append({"from": sid, "to": tid, "label": ed.relation})

    return {"nodes": nodes, "edges": out_edges}


@router.post("/bulk-scan", response_model=list[BulkScanResult], status_code=202)
async def bulk_scan(payload: BulkScan) -> list[dict]:
    """Escaneo masivo: recibe una lista de links/dominios, crea un cliente por
    cada uno (nombre derivado del dominio), agrega el dominio y lanza el escaneo.
    Reutiliza cliente/dominio existentes para no duplicar. Devuelve el resumen."""
    from app.collectors.registry import all_collectors
    from app.core.scanner import run_batch, spawn

    results: list[dict] = []
    jobs: list[tuple[str, int, str]] = []
    seen_domains: set[str] = set()
    batch_id: str | None = None

    async with get_session() as session:
        for raw in payload.targets:
            raw = (raw or "").strip()
            if not raw:
                continue
            try:
                # Normaliza TODO: esquema/credenciales/puerto/path fuera, sin
                # "www.", reducido al apex (www.contapy.com.py/es -> contapy.com.py)
                dom = normalize_domain(raw)
            except InvalidDomainError as exc:
                results.append({"target": raw, "domain": None, "client_id": None,
                                "client_name": None, "scan_id": None, "status": f"inválido: {exc}"})
                continue
            if dom in seen_domains:
                results.append({"target": raw, "domain": dom, "client_id": None,
                                "client_name": None, "scan_id": None, "status": "duplicado en la lista"})
                continue
            seen_domains.add(dom)

            # PREVENCIÓN: ¿el dominio ya existe? -> reusar ese (su cliente y dominio),
            # NO crear duplicado. Solo se le suma un scan nuevo.
            existing = await find_existing_domain(session, dom)
            if existing is not None:
                owner = await session.get(Client, existing.client_id)
                domain_obj = existing
                client = owner
                client_created = False
                reused = True
                status_msg = f"ya existía (cliente {owner.name if owner else '?'}) — +1 escaneo"
            else:
                name = _client_name_from_domain(dom)
                client = (await session.execute(
                    select(Client).where(func.lower(Client.name) == name.lower())
                )).scalars().first()
                client_created = client is None
                if not client:
                    client = Client(name=name)
                    session.add(client)
                    await session.flush()
                domain_obj = (await session.execute(
                    select(Domain).where(Domain.client_id == client.id, Domain.domain == dom)
                )).scalars().first()
                if not domain_obj:
                    domain_obj = Domain(client_id=client.id, domain=dom, target_type="domain")
                    session.add(domain_obj)
                    await session.flush()
                reused = False
                status_msg = "en cola"

            scan = Scan(id=str(uuid.uuid4()), domain_id=domain_obj.id,
                        mode="passive", status="queued")
            session.add(scan)
            await session.flush()
            jobs.append((scan.id, domain_obj.id, dom))
            results.append({"target": raw, "domain": dom, "domain_id": domain_obj.id,
                            "client_id": client.id, "client_name": client.name,
                            "client_created": client_created, "reused": reused,
                            "scan_id": scan.id, "status": status_msg})

        # LOTE PERSISTENTE: el escaneo masivo crea un ScanBatch + una cola por target
        # (ScanBatchItem) en la BD, en la MISMA transacción que los Scans. Así, si el
        # proceso muere a mitad, al reabrir la app sabe qué quedó pendiente y puede
        # REANUDAR. run_batch commitea cada target al terminar OK (no al final del lote).
        if jobs:
            chosen = [c.name for c in all_collectors() if c.is_available()]
            batch_id = str(uuid.uuid4())
            session.add(ScanBatch(id=batch_id, kind="bulk",
                                  status="corriendo", collectors=chosen, total=len(jobs)))
            for pos, (sid, did, dom2) in enumerate(jobs):
                sc = await session.get(Scan, sid)
                if sc:
                    sc.batch_id = batch_id
                session.add(ScanBatchItem(batch_id=batch_id, domain_id=did, target=dom2,
                                          scan_id=sid, state="pendiente", position=pos,
                                          collectors=chosen))
            for r in results:
                if r.get("scan_id"):
                    r["batch_id"] = batch_id

    if jobs:
        # spawn (no create_task a secas): referencia fuerte; sin ella el GC puede
        # matar la tarea y el lote queda "en cola" para siempre.
        spawn(run_batch(batch_id))
    return results


# ── Recuperación: lotes persistentes + escaneos incompletos ───────────────────

def _batch_out(b, items: list) -> dict:
    """Serializa un ScanBatch + sus items a la forma BatchOut (con contadores)."""
    counts = {"pendiente": 0, "corriendo": 0, "hecho": 0, "error": 0, "interrumpido": 0}
    for it in items:
        counts[it.state] = counts.get(it.state, 0) + 1
    return {
        "id": b.id, "kind": b.kind, "status": b.status,
        "created_at": b.created_at, "finished_at": b.finished_at,
        "total": b.total or len(items), "counts": counts,
        "items": [{
            "id": it.id, "domain_id": it.domain_id, "target": it.target,
            "scan_id": it.scan_id, "state": it.state, "position": it.position,
            "attempts": it.attempts, "error_summary": it.error_summary,
            "started_at": it.started_at, "finished_at": it.finished_at,
        } for it in items],
    }


async def _load_batch(session, batch_id: str):
    b = await session.get(ScanBatch, batch_id)
    if not b:
        return None, None
    items = list((await session.execute(
        select(ScanBatchItem).where(ScanBatchItem.batch_id == batch_id)
        .order_by(ScanBatchItem.position)
    )).scalars().all())
    return b, items


# OJO con el orden: /batches/latest-incomplete DEBE declararse ANTES que
# /batches/{batch_id}, o FastAPI captura "latest-incomplete" como un batch_id.
@router.get("/batches/latest-incomplete")
async def latest_incomplete_batch() -> dict:
    """El lote INTERRUMPIDO más reciente (o null). Alimenta el banner
    'Lote interrumpido: X hechos, Y pendientes, Z con error. ¿Reanudar?'."""
    async with get_session() as session:
        b = (await session.execute(
            select(ScanBatch).where(ScanBatch.status == "interrumpido")
            .order_by(ScanBatch.created_at.desc()).limit(1)
        )).scalars().first()
        if not b:
            return {"batch": None}
        items = list((await session.execute(
            select(ScanBatchItem).where(ScanBatchItem.batch_id == b.id)
            .order_by(ScanBatchItem.position)
        )).scalars().all())
        return {"batch": _batch_out(b, items)}


@router.get("/batches/{batch_id}", response_model=BatchOut)
async def get_batch(batch_id: str) -> dict:
    """Estado del lote persistente + su cola por target (para el banner/progreso)."""
    async with get_session() as session:
        b, items = await _load_batch(session, batch_id)
        if not b:
            raise HTTPException(404, "Lote no encontrado")
        return _batch_out(b, items)


@router.post("/batches/{batch_id}/resume", response_model=BatchOut, status_code=202)
async def resume_batch_endpoint(batch_id: str, payload: ResumeBatchRequest | None = None) -> dict:
    """Reanuda un lote: re-corre SOLO lo no-hecho (pendiente/interrumpido) y, si
    retry_errors, también los 'error'. Los 'hecho' no se re-escanean."""
    from app.core.scanner import resume_batch
    retry = bool(payload and payload.retry_errors)
    async with get_session() as session:
        exists = await session.get(ScanBatch, batch_id)
        if not exists:
            raise HTTPException(404, "Lote no encontrado")
    await resume_batch(batch_id, retry_errors=retry)
    async with get_session() as session:
        b, items = await _load_batch(session, batch_id)
        return _batch_out(b, items)


async def _incomplete_scans(session) -> list[dict]:
    """Por cada dominio, su ÚLTIMO scan; conserva los que quedaron 'error' o
    'interrumpido'. Excluye los targets de un lote AÚN no terminado (esos los cubre
    el banner de reanudar, no esta vista, para no duplicar)."""
    from app.core.scanner import ACTIVE_TASKS
    live_batch_ids = set((await session.execute(
        select(ScanBatch.id).where(ScanBatch.status.in_(["pendiente", "corriendo", "interrumpido"]))
    )).scalars().all())
    rows = (await session.execute(
        select(Scan, Domain, Client)
        .join(Domain, Scan.domain_id == Domain.id)
        .join(Client, Domain.client_id == Client.id)
        .order_by(Scan.domain_id, Scan.started_at.desc())
    )).all()
    seen: set[int] = set()
    out: list[dict] = []
    for s, d, c in rows:
        if d.id in seen:
            continue
        seen.add(d.id)                       # primer row por dominio = el más reciente
        if s.status not in ("error", "interrumpido"):
            continue
        if s.batch_id and s.batch_id in live_batch_ids:
            continue                          # lo gestiona el banner de reanudar
        out.append({
            "scan_id": s.id, "domain_id": d.id, "domain": d.domain,
            "client_id": c.id, "client_name": c.name,
            "mode": s.mode, "status": s.status, "reason": s.error_summary,
            "started_at": s.started_at, "finished_at": s.finished_at,
            "partial": bool(s.partial), "orphaned": s.id not in ACTIVE_TASKS,
            "batch_id": s.batch_id,
        })
    return out


@router.get("/scans/incomplete", response_model=IncompleteScansResponse)
async def list_incomplete_scans() -> dict:
    """Todos los targets cuyo ÚLTIMO escaneo quedó con ERROR o INTERRUMPIDO (corte /
    reinicio), con su motivo y fecha — para verlos juntos y re-ejecutarlos."""
    async with get_session() as session:
        items = await _incomplete_scans(session)
    return {
        "items": items,
        "error": sum(1 for i in items if i["status"] == "error"),
        "interrumpido": sum(1 for i in items if i["status"] == "interrumpido"),
        "never_done": 0,
    }


@router.post("/scans/rerun-incomplete", response_model=list[BulkScanResult], status_code=202)
async def rerun_incomplete(payload: ReRunIncompleteRequest) -> list[dict]:
    """Re-ejecuta los escaneos incompletos: TODOS (all=true) o los elegidos (domain_ids
    / scan_ids). Crea un Scan fresco por target y lo relanza. Respeta el tipo de objetivo
    (dominio vs social) y el scope gate pasivo (fail-closed sobre `collectors`)."""
    from app.collectors.registry import all_collectors, all_social_collectors, is_passive_name
    from app.core.scanner import run_rescan, spawn

    chosen = list(dict.fromkeys(payload.collectors or []))
    if chosen:
        activos = [n for n in chosen if not is_passive_name(n)]
        if activos:
            raise HTTPException(403, f"Re-ejecución por fuentes es solo pasiva; rechazadas: {', '.join(activos)}")

    passive = [c.name for c in all_collectors() if c.is_available()]
    social = [c.name for c in all_social_collectors() if c.is_available()]

    results: list[dict] = []
    jobs: list[tuple[str, int, str, list[str]]] = []
    async with get_session() as session:
        # Resolver el conjunto de dominios a re-ejecutar.
        if payload.all:
            target_ids = [i["domain_id"] for i in await _incomplete_scans(session)]
        else:
            target_ids = list(payload.domain_ids or [])
            if payload.scan_ids:
                extra = (await session.execute(
                    select(Scan.domain_id).where(Scan.id.in_(payload.scan_ids))
                )).scalars().all()
                target_ids.extend(extra)
        target_ids = list(dict.fromkeys(target_ids))   # dedupe, preserva orden

        for did in target_ids:
            d = await session.get(Domain, did)
            if not d:
                continue
            client = await session.get(Client, d.client_id)
            client_name = client.name if client else None
            running = (await session.execute(
                select(Scan).where(Scan.domain_id == did, Scan.status.in_(["queued", "running"]))
            )).scalars().first()
            if running:
                results.append({"target": d.domain, "domain": d.domain, "domain_id": did,
                                "client_id": d.client_id, "client_name": client_name,
                                "scan_id": running.id, "status": "ya en curso"})
                continue
            base = social if d.target_type == "social" else passive
            cols = [c for c in chosen if c in base] if (chosen and d.target_type != "social") else base
            if not cols:
                cols = base
            scan = Scan(id=str(uuid.uuid4()), domain_id=did, mode="passive", status="queued")
            session.add(scan)
            await session.flush()
            jobs.append((scan.id, did, d.domain, cols))
            results.append({"target": d.domain, "domain": d.domain, "domain_id": did,
                            "client_id": d.client_id, "client_name": client_name,
                            "scan_id": scan.id, "status": "en cola"})

    if jobs:
        spawn(run_rescan(jobs))
    return results


# ── Duplicados de dominio: detección + fusión ─────────────────────────────────

@router.get("/duplicates", response_model=DuplicatesResponse)
async def list_duplicates() -> dict:
    """Detecta dominios DUPLICADOS: mismo dominio normalizado (maneja www./path en
    datos viejos) en distintos registros. Cada grupo trae sus miembros con el canónico
    (el más viejo)."""
    async with get_session() as session:
        groups = await find_duplicate_groups(session)
    mergeable = sum(1 for g in groups for m in g["members"] if m["mergeable"])
    return {"groups": groups, "mergeable_domains": mergeable}


@router.post("/duplicates/merge", response_model=MergeDuplicatesResult)
async def merge_duplicates() -> dict:
    """Fusiona los duplicados hacia el más viejo (canónico), SIN perder datos: mueve
    scans/findings/entities, une las notas del cliente vacío y lo borra."""
    async with get_session() as session:
        return await merge_all_duplicates(session)


@router.post("/rescan", response_model=list[BulkScanResult], status_code=202)
async def rescan(payload: RescanRequest) -> list[dict]:
    """Re-escaneo de dominios EXISTENTES. Sin `domain_ids` (o vacio) re-escanea
    TODOS los dominios; con la lista, solo los indicados. Crea un nuevo Scan por
    dominio (snapshot fresco -> el diff marca que cambio). Salta los dominios que
    ya tienen un escaneo en curso para no duplicar."""
    from app.collectors.registry import all_collectors, all_social_collectors, is_passive_name
    from app.core.scanner import run_rerun_bulk, run_rescan, spawn

    passive = [c.name for c in all_collectors() if c.is_available()]
    social = [c.name for c in all_social_collectors() if c.is_available()]

    results: list[dict] = []
    jobs: list[tuple[str, int, str, list[str]]] = []
    requested = set(payload.domain_ids or [])

    # Fuentes elegidas (si vienen). Scope gate fail-closed: solo pasivas, en ambos modos.
    chosen = list(dict.fromkeys(payload.collectors or []))
    if chosen:
        activos = [n for n in chosen if not is_passive_name(n)]
        if activos:
            raise HTTPException(403, f"Re-escaneo por fuentes es solo pasivo; rechazadas: {', '.join(activos)}")

    # ── ALCANCE DE FUENTES PARCIAL (MERGEA) ─────────────────────────────────────
    # Con `collectors` y partial=True, NO se crea una fila nueva: se re-corren solo esas
    # fuentes sobre el ÚLTIMO scan completado de cada dominio y se MERGEA (las otras
    # categorías quedan intactas).
    if chosen and payload.partial:
        names = chosen
        rerun_jobs: list[tuple[str, list[str]]] = []
        async with get_session() as session:
            q = select(Domain)
            if requested:
                q = q.where(Domain.id.in_(requested))
            for d in (await session.execute(q)).scalars().all():
                client = await session.get(Client, d.client_id)
                client_name = client.name if client else None
                running = (await session.execute(
                    select(Scan).where(Scan.domain_id == d.id, Scan.status.in_(["queued", "running"]))
                )).scalars().first()
                if running:
                    results.append({"target": d.domain, "domain": d.domain, "domain_id": d.id,
                                    "client_id": d.client_id, "client_name": client_name,
                                    "scan_id": running.id, "status": "ya en curso"})
                    continue
                last_done = (await session.execute(
                    select(Scan).where(Scan.domain_id == d.id, Scan.status == "done")
                    .order_by(Scan.started_at.desc())
                )).scalars().first()
                if not last_done:
                    results.append({"target": d.domain, "domain": d.domain, "domain_id": d.id,
                                    "client_id": d.client_id, "client_name": client_name,
                                    "scan_id": None, "status": "sin escaneo previo (omitido)"})
                    continue
                rerun_jobs.append((last_done.id, names))
                results.append({"target": d.domain, "domain": d.domain, "domain_id": d.id,
                                "client_id": d.client_id, "client_name": client_name,
                                "scan_id": last_done.id, "status": "en cola (parcial)"})
        if rerun_jobs:
            spawn(run_rerun_bulk(rerun_jobs))
        return results

    async with get_session() as session:
        q = select(Domain)
        if requested:
            q = q.where(Domain.id.in_(requested))
        domains = (await session.execute(q)).scalars().all()

        for d in domains:
            client = await session.get(Client, d.client_id)
            client_name = client.name if client else None
            # Saltar si ya hay un escaneo en curso (en cola o corriendo) para este dominio
            running = (await session.execute(
                select(Scan).where(Scan.domain_id == d.id, Scan.status.in_(["queued", "running"]))
            )).scalars().first()
            if running:
                results.append({"target": d.domain, "domain": d.domain, "domain_id": d.id,
                                "client_id": d.client_id, "client_name": client_name,
                                "scan_id": running.id, "status": "ya en curso"})
                continue

            # Escaneo NUEVO completo. Si el usuario eligió fuentes (chosen) y no es
            # social, corre solo esas (intersección con las disponibles); si no, todas.
            base = social if d.target_type == "social" else passive
            collectors = [c for c in chosen if c in base] if (chosen and d.target_type != "social") else base
            if not collectors:
                collectors = base
            scan = Scan(id=str(uuid.uuid4()), domain_id=d.id, mode="passive", status="queued")
            session.add(scan)
            await session.flush()
            jobs.append((scan.id, d.id, d.domain, collectors))
            results.append({"target": d.domain, "domain": d.domain, "domain_id": d.id,
                            "client_id": d.client_id, "client_name": client_name,
                            "scan_id": scan.id, "status": "en cola"})

    if jobs:
        spawn(run_rescan(jobs))
    return results
