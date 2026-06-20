"""Analisis y normalizacion de hallazgos para los reportes (teaser y completo).

Centraliza las reglas de HONESTIDAD y CALIDAD de datos:
  - Severidad: el conteo principal es de hallazgos ACCIONABLES (alta+media+baja).
    Los 'info' se cuentan aparte como "indicadores informativos".
  - Deduplicacion/agrupacion: certificados TLS compartidos -> 1 grupo; rutas de
    Wayback -> 1 grupo; subdominios -> 1 grupo; dorks -> 1 grupo; etc.
  - Historico vs activo: lo proveniente de Wayback se marca "historico (requiere
    verificacion)"; nunca se afirma exposicion activa solo por un archivo historico.

Tanto el PDF como el HTML/teaser consumen este modulo, para que conteos y
afirmaciones sean consistentes y conservadores.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.export import remediation
from app.export.grammar import fix_accents, fix_text
from storage.models import Finding

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def fmt_doc_dates(scan_started: datetime | None, verified_until: datetime | None,
                  fmt: str = "%d/%m/%Y") -> str:
    """Etiqueta de fecha del documento. Los DATOS son los activos ACUMULADOS del target; la
    fecha es un rango HONESTO de escaneos REALES: 'Investigado: X · Última verificación: Y'
    (o solo 'Investigado: X' si no hubo una verificación posterior). Sin texto libre."""
    if not scan_started:
        return ""
    inv = scan_started.strftime(fmt)
    if verified_until and verified_until.date() > scan_started.date():
        return f"Investigado: {inv} · Última verificación: {verified_until.strftime(fmt)}"
    return f"Investigado: {inv}"
SEV_LABEL = {"high": "Alta", "medium": "Media", "low": "Baja", "info": "Info"}
# Prioridad de categoria por valor comercial/persuasivo (menor = primero)
_CAT_PRIORITY = {"brand": 0, "email": 1, "exposure": 2, "tech": 3, "dns": 4,
                 "infra": 5, "subdomain": 6, "archive": 7}


@dataclass
class Item:
    """Un hallazgo o grupo de hallazgos listo para mostrar en un reporte."""
    key: str
    category: str
    severity: str
    title: str
    impact: str            # impacto en lenguaje de negocio (claro, sin tecnicismos)
    count: int = 1
    historical: bool = False
    members: list[Finding] = field(default_factory=list)
    # Enriquecimiento para el informe PAGADO (se completa en analyze())
    effort: str = "medio"          # esfuerzo de arreglo: bajo | medio | alto
    remediation: str = ""          # cómo se arregla (biblioteca de remediación)
    reference: str | None = None   # CVE / enlace
    where: list[str] = field(default_factory=list)  # dónde exacto: host / IP / URL


@dataclass
class Changes:
    """Diff contra el informe anterior (producto de Monitoreo recurrente)."""
    new_items: list["Item"]        # nuevos hallazgos accionables (agrupados)
    resolved: list[Finding]        # resueltos CONFIRMADOS: la fuente re-corrió OK y ya no está
    unverified: list[Finding]      # desaparecieron pero su fuente NO corrió OK (no confirmable)
    new_count: int                 # nuevos (findings)
    resolved_count: int
    unverified_count: int
    persistent_count: int


@dataclass
class Analysis:
    actionable: list[Item]      # alta+media+baja (deduplicado)
    informational: list[Item]   # info
    sev_counts: dict[str, int]  # conteo de ITEMS accionables por severidad
    actionable_total: int       # cantidad de hallazgos accionables (items)
    info_total: int             # cantidad de indicadores informativos (items)
    areas: list[tuple[str, int, str]]  # (label_area, count_items, peor_severidad)
    highlights: list[Item]      # 2-3 solidos y verificables hoy (para el teaser)


def scrub_analysis(a: "Analysis", anon) -> None:
    """Anonimiza IN PLACE los textos de los Items de TERCEROS para el informe PAGADO.
    Cubre de una sola pasada todos los lugares donde se renderiza un Item (tabla,
    título de la ficha, plan, "por dónde empezar", resumen, riesgos, informativos),
    sin tener que perseguir cada sitio de render. NO toca la categoría 'brand' (marca /
    typosquat, que deben verse). No muta los Finding (ORM): solo strings del Item.
    Idempotente: re-anonimizar un texto ya anonimizado no cambia nada."""
    if anon is None:
        return
    seen: set[int] = set()
    for bucket in (a.actionable, a.informational, a.highlights):
        for it in bucket:
            if id(it) in seen or it.category == "brand":
                continue
            seen.add(id(it))
            it.title = anon.scrub(it.title)
            it.impact = anon.scrub(it.impact)
            if it.where:
                it.where = [anon.scrub(w) for w in it.where]


def _no_emdash(s: str) -> str:
    """Reemplaza guiones em-dash por guion normal (salida pública sin em-dash)."""
    return (s or "").replace("—", "-")


_AREA_LABEL = {
    "brand": "Suplantación de marca",
    "email": "Seguridad de correo",
    "exposure": "Exposición de archivos / paneles",
    "reputation": "Reputación / Inteligencia de amenazas",
    "tech": "Tecnología y versiones",
    "dns": "Configuración DNS",
    "infra": "Infraestructura / IPs",
    "subdomain": "Subdominios y activos",
    "archive": "Histórico (Wayback)",
}


def area_of(f: Finding) -> str:
    """Área de exposición para AGRUPAR/etiquetar el panorama. Normalmente = categoría,
    pero la REPUTACIÓN / threat-intel (source=reputation) NO es 'exposición de archivos /
    paneles': es inteligencia de amenazas (el dominio está marcado como malicioso). Se le
    da su propia área para que no se mezcle con archivos/paneles ni quede escondida."""
    if (f.source or "") == "reputation" or (f.fingerprint or "").startswith("exposure|reputation|"):
        return "reputation"
    return f.category


def _classify(f: Finding) -> tuple[str, str, bool]:
    """Devuelve (group_key, titulo_grupo, historical) para un hallazgo.
    group_key 'ind:...' = se muestra individual (no se agrupa)."""
    fp = (f.fingerprint or "").lower()
    cat = f.category
    if fp.startswith("brand|typosquat_group|"):
        # Ya viene AGRUPADO por el collector (un hallazgo por nombre base, severidad
        # calibrada por armado): se muestra individual con su propio título.
        return f"ind:{f.fingerprint}", f.title, False
    if fp.startswith("brand|typosquat|") or cat == "brand":
        return "g:typosquat", "Dominios parecidos registrados (posible suplantación)", False
    if fp.startswith("infra|shared_cert|"):
        return "g:shared_cert", "Infraestructura compartida (certificado TLS)", False
    if fp.startswith("infra|shared_ip|"):
        return "g:shared_ip", "Dominios alojados en la misma IP", False
    if fp.startswith("infra|ip|"):
        return "g:ips", "Servidores / direcciones IP identificados", False
    # CVE potenciales por versión: legacy (una línea por CVE, infra|cve|{ip}|{cve}) se
    # AGRUPA por IP. Los nuevos ya vienen resumidos (infra|cve_potential|, infra|kev|,
    # tech|kev|) -> individuales.
    if fp.startswith("infra|cve|"):
        parts = fp.split("|")
        ip = parts[2] if len(parts) > 2 else ""
        return f"g:cve_pot|{ip}", "CVE potenciales asociadas a la versión (requieren verificación)", False
    if fp.startswith("tech|cve|"):
        return "g:cve_tech", "CVE potenciales en la versión del software web (requieren verificación)", False
    if cat == "archive":
        # Históricos que PARECÍAN sensibles (backup/.env/panel...) pero hoy no responden
        # o no se pudieron confirmar: van aparte, como "requieren verificación", NO como
        # exposición activa. Los confirmados-vivos llegan como category=exposure (cuentan).
        if fp.startswith("archive|wayback_sensitive_hist|"):
            return ("g:archive_sensitive_hist",
                    "Históricos que parecían sensibles (Wayback) — requieren verificación", True)
        if f.severity in ("high", "medium"):
            return "g:archive_sensitive", "Archivos históricos potencialmente sensibles (Wayback)", True
        return "g:archive_info", "Rutas históricas indexadas (Wayback)", True
    if cat == "subdomain":
        return "g:subdomains", "Subdominios y sub-activos descubiertos", False
    if f.source == "dork_generator":
        return "g:dorks", "Búsquedas sugeridas (dorks) para revisión manual", False
    # individual
    return f"ind:{f.fingerprint or f.title}", f.title, False


def _impact(item_key: str, sample: Finding) -> str:
    """Impacto en lenguaje claro y directo (que es / por que importa)."""
    fp = (sample.fingerprint or "").lower()
    cat = sample.category
    GROUP = {
        "g:typosquat": "Hay dominios muy parecidos al del objetivo registrados por terceros: pueden usarse para phishing a sus clientes, facturas falsas y suplantación de marca.",
        "g:shared_cert": "Hay infraestructura (servidores/dominios) que comparte certificado con el objetivo: amplía la superficie y puede pertenecer a terceros gestionados por el mismo proveedor.",
        "g:shared_ip": "Hay dominios alojados en la misma dirección IP que el objetivo; pueden ser del cliente o de terceros (riesgo de 'efecto vecino').",
        "g:ips": "Direcciones IP y servidores públicos identificados como parte de la superficie expuesta.",
        "g:archive_sensitive": "El buscador de archivo (Wayback) conserva rutas que parecen sensibles (backups, config, paneles). HISTÓRICO: requiere verificar si siguen accesibles hoy.",
        "g:archive_sensitive_hist": "Rutas que ALGUNA VEZ parecieron sensibles (backups, config, paneles) según Wayback, pero que HOY no responden o no se pudieron confirmar. HISTÓRICO: inventario para verificación manual, no exposición activa. Las que SÍ siguen accesibles se listan aparte como hallazgo activo.",
        "g:archive_info": "Rutas del sitio indexadas históricamente en Wayback. HISTÓRICO: inventario, no implica exposición activa.",
        "g:subdomains": "Subdominios y activos descubiertos: superficie de ataque; conviene confirmar que todos están gestionados y vigentes.",
        "g:dorks": "Búsquedas preparadas para revisar manualmente qué documentos o paneles del objetivo aparecen indexados en buscadores.",
    }
    if fp.startswith("brand|typosquat_group|"):
        # El propio hallazgo ya explica "registrado" vs "activo/armado".
        return (sample.description or "Dominios parecidos registrados por terceros.")[:400]
    if item_key.startswith("g:cve_pot") or item_key == "g:cve_tech":
        return ("CVE asociadas a la versión detectada del software. Son POSIBLES, no "
                "confirmadas: la mayoría se mitiga con parches backporteados, función no "
                "activa o configuración. Requieren verificación; no implican que el sistema "
                "esté comprometido. Las que sí importan (CISA KEV) se listan aparte.")
    if item_key in GROUP:
        return GROUP[item_key]
    # individuales por tipo
    if cat == "brand" or "typosquat" in fp:
        return "Un dominio muy parecido al del objetivo está registrado por un tercero: puede usarse para phishing a clientes, facturas falsas y suplantación de marca."
    if "breach" in fp:
        return "Credenciales asociadas al dominio aparecen en filtraciones de datos públicas (riesgo de robo de cuentas y phishing dirigido)."
    if cat == "email":
        return "La configuración de correo permite (total o parcialmente) que terceros envíen mensajes haciéndose pasar por la organización."
    if cat == "tech":
        return "Se expone tecnología con vulnerabilidades conocidas o sin soporte del fabricante."
    if cat == "dns":
        return (sample.description or "Debilidad en la configuración DNS que reduce la protección del dominio.")[:400]
    if cat == "exposure":
        # http_headers y similares ya traen descripción en lenguaje claro
        return (sample.description or "Se detectó una exposición de configuración o de seguridad en el sitio.")[:400]
    # fallback: usar la descripcion del hallazgo
    return (sample.description or sample.title or "Exposición de seguridad detectada.")[:400]


def analyze(findings: list[Finding]) -> Analysis:
    groups: dict[str, Item] = {}
    for f in findings:
        key, title, historical = _classify(f)
        it = groups.get(key)
        if it is None:
            groups[key] = Item(
                key=key, category=f.category, severity=f.severity,
                title=title, impact="", count=1, historical=historical, members=[f],
            )
        else:
            it.count += 1
            it.members.append(f)
            if _SEV_RANK[f.severity] < _SEV_RANK[it.severity]:
                it.severity = f.severity   # peor severidad del grupo

    # Titulos con conteo para grupos, impacto, y enriquecimiento de remediación
    for it in groups.values():
        if it.key.startswith("g:") and it.count > 1:
            it.title = f"{it.title}: {it.count}"
        it.impact = _impact(it.key, it.members[0])
        # Saneo de guiones em-dash en texto que llega de los collectors (salida pública)
        it.title = _no_emdash(it.title)
        it.impact = _no_emdash(it.impact)
        # Ortografía + concordancia de número en TODO el texto generado: repone tildes y
        # ajusta singular/plural según el conteo real. Idempotente; corrige también los
        # hallazgos YA guardados (sin re-escanear), porque pasa en cada render del reporte.
        it.title = fix_text(it.title)
        it.impact = fix_text(it.impact)
        # Representante: el miembro con recommendation propia, o el primero
        rep = next((m for m in it.members if (m.recommendation or "").strip()), it.members[0])
        it.remediation = fix_accents(remediation.recommendation_text(rep))
        it.effort = remediation.effort_for(rep)
        it.reference = remediation.reference_for(rep)
        seen_w: set[str] = set()
        for m in it.members:
            w = remediation.where_of(m)
            if w and w not in seen_w:
                seen_w.add(w)
                it.where.append(w)

    items = list(groups.values())

    def _sort(arr: list[Item]) -> list[Item]:
        return sorted(arr, key=lambda i: (_SEV_RANK[i.severity],
                                          _CAT_PRIORITY.get(i.category, 9), -i.count))

    actionable = _sort([i for i in items if i.severity != "info"])
    informational = _sort([i for i in items if i.severity == "info"])

    sev_counts = {"high": 0, "medium": 0, "low": 0}
    for i in actionable:
        sev_counts[i.severity] = sev_counts.get(i.severity, 0) + 1

    # Areas de exposicion (panorama): peor severidad e items por AREA (la reputacion/
    # threat-intel es su propia area, no 'exposicion de archivos / paneles').
    area_map: dict[str, list[Item]] = {}
    for i in items:
        area_map.setdefault(area_of(i.members[0]) if i.members else i.category, []).append(i)
    areas: list[tuple[str, int, str]] = []
    for ak, its in area_map.items():
        worst = min((i.severity for i in its), key=lambda s: _SEV_RANK[s])
        areas.append((_AREA_LABEL.get(ak, ak), len(its), worst))
    areas.sort(key=lambda a: (_SEV_RANK[a[2]], -a[1]))

    # Highlights para el teaser: PRIMERO todas las severidades ALTAS (una alta nunca queda
    # oculta detras de una media/baja), con reputacion/threat-intel al frente por impacto
    # comercial. Luego, si queda cupo, una por AREA (media/baja) para mostrar amplitud.
    non_hist = [i for i in actionable if not i.historical]
    highs = sorted(
        [i for i in non_hist if i.severity == "high"],
        key=lambda i: 0 if (i.members and area_of(i.members[0]) == "reputation") else 1,
    )
    highlights: list[Item] = list(highs)
    seen_area: set[str] = {area_of(i.members[0]) if i.members else i.category for i in highs}
    cap = max(3, len(highs))
    for i in non_hist:
        if len(highlights) >= cap:
            break
        if i.severity == "high":
            continue
        ak = area_of(i.members[0]) if i.members else i.category
        if ak in seen_area:
            continue
        seen_area.add(ak)
        highlights.append(i)

    return Analysis(
        actionable=actionable,
        informational=informational,
        sev_counts=sev_counts,
        actionable_total=len(actionable),
        info_total=len(informational),
        areas=areas,
        highlights=highlights,
    )


def compute_changes(current: list[Finding], previous: list[Finding],
                    ok_sources: set[str] | None = None) -> Changes:
    """Diff por fingerprint entre el scan actual y el anterior, para el monitoreo:
    qué apareció NUEVO, qué se RESOLVIÓ, qué quedó SIN VERIFICAR y cuántos PERSISTEN.

    Endurecimiento del 'resuelto' (anti falso positivo): un hallazgo que desaparece
    se da por RESUELTO solo si la fuente que lo detecta (Finding.source) volvió a
    correr OK en el scan actual (`ok_sources`). Si su fuente falló o no corrió, su
    ausencia NO es confirmable y va a SIN VERIFICAR (no afirmamos que lo arreglaron).
    Si `ok_sources` es None, se mantiene el comportamiento previo (todo lo ausente
    cuenta como resuelto)."""
    from app.core.diff import CARRIED, collector_of_source
    # 'cur' = lo GENUINAMENTE visto este scan: EXCLUYE los arrastrados (carry-over). Un
    # arrastrado no confirma presencia; si lo dejáramos en 'cur', su ausencia nunca podría
    # caer en "Sin verificar" (era el bug: ese bucket quedaba siempre vacío).
    cur = {f.fingerprint: f for f in current if getattr(f, "status", "") != CARRIED}
    prev = {f.fingerprint: f for f in previous}
    new_f = [f for fp, f in cur.items() if fp not in prev]
    gone = [f for fp, f in prev.items() if fp not in cur]
    persistent = sum(1 for fp in cur if fp in prev)
    new_items = analyze(new_f).actionable if new_f else []
    gone_act = [f for f in gone if f.severity != "info"]

    if ok_sources is None:
        resolved, unverified = gone_act, []
    else:
        # alias source->collector (internetdb/reverse_ip -> ip_intel) para no clasificar mal
        resolved = [f for f in gone_act if collector_of_source(f.source) in ok_sources]
        unverified = [f for f in gone_act if collector_of_source(f.source) not in ok_sources]

    return Changes(
        new_items=new_items,
        resolved=resolved,
        unverified=unverified,
        new_count=len(new_f),
        resolved_count=len(resolved),
        unverified_count=len(unverified),
        persistent_count=persistent,
    )
