"""Deduplicación de dominios: prevención (reusar el existente) + detección y fusión.

PREVENCIÓN: antes de crear un Domain, `find_existing_domain` busca uno con el mismo
dominio NORMALIZADO; si existe, el caller reúsa ese en vez de duplicar.

DETECCIÓN: `find_duplicate_groups` agrupa todos los dominios por su forma normalizada
(maneja datos viejos sin normalizar, p.ej. www.x y x). Un grupo con >1 miembro =
duplicado.

FUSIÓN: `merge_domains` mueve TODO (scans, findings, entities/edges) del duplicado al
canónico (el más viejo por created_at) re-apuntando las FK, sin perder datos. Entities
y edges cuelgan del scan (scan_id), así que se mueven solos al re-apuntar los scans.
Los findings se mueven; si chocan por fingerprint (mismo dominio), se fusiona el par
(se extiende first/last_seen y se re-apuntan los scan_findings). Si el cliente del
duplicado queda vacío, se unen sus notas al canónico y se borra.
"""
from __future__ import annotations

from datetime import datetime as _dt

from sqlalchemy import delete, func, select, update

from app.core.domain_utils import InvalidDomainError, normalize_domain
from storage.models import Client, Domain, Finding, Scan, ScanFinding

_MIN = _dt.min


def norm_for_compare(domain: str) -> str:
    """Forma normalizada para comparar (sin www., apex). Si no normaliza (dato raro),
    cae a lowercase/trim para igual poder agrupar."""
    try:
        return normalize_domain(domain)
    except InvalidDomainError:
        return (domain or "").strip().lower()


def _older(a: Domain, b: Domain) -> bool:
    """True si a es más viejo que b (por created_at, desempate por id)."""
    ca, cb = a.created_at or _MIN, b.created_at or _MIN
    if ca != cb:
        return ca < cb
    return (a.id or 0) < (b.id or 0)


# ── Prevención ────────────────────────────────────────────────────────────────

async def find_existing_domain(session, normalized: str) -> Domain | None:
    """El Domain (target_type='domain') con ese dominio normalizado, o None. Si hay
    varios, devuelve el MÁS VIEJO (canónico)."""
    rows = (await session.execute(
        select(Domain).where(
            Domain.domain == normalized,
            Domain.target_type == "domain",
        ).order_by(Domain.created_at.asc(), Domain.id.asc())
    )).scalars().all()
    return rows[0] if rows else None


# ── Detección ─────────────────────────────────────────────────────────────────

async def _scan_counts(session) -> dict[int, int]:
    rows = (await session.execute(
        select(Scan.domain_id, func.count()).group_by(Scan.domain_id)
    )).all()
    return {did: n for did, n in rows}


async def find_duplicate_groups(session) -> list[dict]:
    """Grupos de dominios que normalizan al mismo valor (>1 miembro). Cada miembro trae
    su cliente, fecha, nº de scans, y flags: is_canonical (el más viejo del grupo) y
    mergeable (se fusionaría al canónico)."""
    rows = (await session.execute(
        select(Domain, Client).join(Client, Domain.client_id == Client.id)
        .where(Domain.target_type == "domain")
    )).all()
    counts = await _scan_counts(session)

    grouped: dict[str, list[tuple[Domain, Client]]] = {}
    for dom, client in rows:
        grouped.setdefault(norm_for_compare(dom.domain), []).append((dom, client))

    out: list[dict] = []
    for key, members in grouped.items():
        if len(members) < 2:
            continue
        # canónico = el más viejo del grupo
        canon = members[0][0]
        for dom, _c in members[1:]:
            if _older(dom, canon):
                canon = dom
        member_dicts = []
        for dom, client in sorted(members, key=lambda m: (m[0].created_at or _MIN, m[0].id)):
            is_canon = dom is canon
            member_dicts.append({
                "domain_id": dom.id, "domain": dom.domain,
                "client_id": client.id, "client_name": client.name,
                "created_at": dom.created_at,
                "scans": counts.get(dom.id, 0),
                "is_canonical": is_canon, "mergeable": not is_canon,
            })
        out.append({"normalized": key, "members": member_dicts})
    # grupos con más duplicados primero
    out.sort(key=lambda g: -len(g["members"]))
    return out


# ── Fusión ────────────────────────────────────────────────────────────────────

async def merge_domains(session, canonical_id: int, dup_id: int) -> dict:
    """Fusiona el dominio `dup_id` en `canonical_id`: mueve scans/findings/entities,
    une el cliente si queda vacío, borra el duplicado. Devuelve {client_removed: bool}."""
    if canonical_id == dup_id:
        return {"client_removed": False}

    canon = await session.get(Domain, canonical_id)
    dup = await session.get(Domain, dup_id)
    if canon is None or dup is None:
        return {"client_removed": False}
    canon_client_id, dup_client_id = canon.client_id, dup.client_id

    # 1) Mover los scans (entities/edges cuelgan del scan_id -> se mueven solos)
    await session.execute(
        update(Scan).where(Scan.domain_id == dup_id).values(domain_id=canonical_id)
    )

    # 2) Mover/fusionar findings (uq por (domain_id, fingerprint) -> manejar choques)
    dup_findings = (await session.execute(
        select(Finding).where(Finding.domain_id == dup_id)
    )).scalars().all()
    canon_by_fp = {
        f.fingerprint: f for f in (await session.execute(
            select(Finding).where(Finding.domain_id == canonical_id)
        )).scalars().all()
    }
    for df in dup_findings:
        cf = canon_by_fp.get(df.fingerprint)
        if cf is None:
            # sin choque: mover el finding al canónico
            await session.execute(
                update(Finding).where(Finding.id == df.id).values(domain_id=canonical_id)
            )
            canon_by_fp[df.fingerprint] = df
            continue
        # choque: re-apuntar los scan_findings del duplicado al finding canónico
        sfs = (await session.execute(
            select(ScanFinding).where(ScanFinding.finding_id == df.id)
        )).scalars().all()
        for sf in sfs:
            dupe = (await session.execute(
                select(ScanFinding.id).where(
                    ScanFinding.scan_id == sf.scan_id, ScanFinding.finding_id == cf.id)
            )).scalar()
            if dupe:
                await session.execute(delete(ScanFinding).where(ScanFinding.id == sf.id))
            else:
                await session.execute(
                    update(ScanFinding).where(ScanFinding.id == sf.id).values(finding_id=cf.id)
                )
        # extender la ventana temporal y tomar el estado/scan más reciente
        vals = {
            "first_seen": min(cf.first_seen, df.first_seen),
            "last_seen": max(cf.last_seen, df.last_seen),
        }
        if df.last_seen > cf.last_seen:
            vals["last_scan_id"] = df.last_scan_id
            vals["status"] = df.status
        await session.execute(update(Finding).where(Finding.id == cf.id).values(**vals))
        await session.execute(delete(Finding).where(Finding.id == df.id))

    # 3) Borrar el dominio duplicado (ya vacío de scans/findings)
    await session.execute(delete(Domain).where(Domain.id == dup_id))

    # 4) Si el cliente del duplicado quedó SIN dominios y es distinto del canónico,
    #    unir sus notas al canónico y borrarlo.
    client_removed = False
    if dup_client_id != canon_client_id:
        remaining = (await session.execute(
            select(func.count()).select_from(Domain).where(Domain.client_id == dup_client_id)
        )).scalar()
        if remaining == 0:
            await _merge_client_metadata(session, canon_client_id, dup_client_id)
            await session.execute(delete(Client).where(Client.id == dup_client_id))
            client_removed = True
    return {"client_removed": client_removed}


async def _merge_client_metadata(session, canon_id: int, dup_id: int) -> None:
    """Une las notas del cliente duplicado en el canónico, sin perder nada (notas
    concatenadas)."""
    canon = await session.get(Client, canon_id)
    dup = await session.get(Client, dup_id)
    if canon is None or dup is None:
        return
    if dup.notes and dup.notes.strip() and (dup.notes.strip() not in (canon.notes or "")):
        prefix = (canon.notes + "\n\n") if (canon.notes and canon.notes.strip()) else ""
        canon.notes = f"{prefix}[fusionado de '{dup.name}'] {dup.notes.strip()}"
    await session.flush()


async def merge_all_duplicates(session) -> dict:
    """Fusiona automáticamente todos los duplicados hacia el más viejo de cada grupo.
    Devuelve un resumen."""
    groups = await find_duplicate_groups(session)
    groups_merged = 0
    domains_merged = 0
    clients_removed = 0

    for g in groups:
        ms = g["members"]
        if len(ms) < 2:
            continue
        canonical = next((m["domain_id"] for m in ms if m["is_canonical"]), ms[0]["domain_id"])
        merged_here = 0
        for m in ms:
            if m["domain_id"] == canonical:
                continue
            res = await merge_domains(session, canonical, m["domain_id"])
            domains_merged += 1
            merged_here += 1
            if res.get("client_removed"):
                clients_removed += 1
        if merged_here:
            groups_merged += 1

    return {
        "groups_merged": groups_merged,
        "domains_merged": domains_merged,
        "clients_removed": clients_removed,
    }
