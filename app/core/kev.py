"""CISA KEV (Known Exploited Vulnerabilities) — catálogo gratuito de CVE que se
explotan ACTIVAMENTE en la vida real.

Sirve para PRIORIZAR: un CVE en KEV importa de verdad; uno inferido por versión y
sin KEV suele ser ruido (parche backporteado, función no activa, mitigado por
configuración). Lo usamos para elevar los KEV y degradar el resto a "potencial".

Fuente: https://www.cisa.gov/.../known_exploited_vulnerabilities.json (sin key, gratis).
Cache en disco con TTL; si la red falla, se usa el cache (aunque esté vencido) o un
set vacío. Nunca rompe el scan ni cuesta dinero.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx

from config import settings

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
_CACHE = settings.data_dir / "kev_cache.json"
_TTL = timedelta(days=7)
_mem: set[str] | None = None   # cache en memoria del proceso


def _read_cache() -> tuple[set[str], datetime | None]:
    try:
        with open(_CACHE, encoding="utf-8") as f:
            d = json.load(f)
        cves = {str(c).upper() for c in d.get("cves", [])}
        ts = d.get("fetched_at")
        when = datetime.fromisoformat(ts) if ts else None
        return cves, when
    except Exception:
        return set(), None


def _write_cache(cves: set[str]) -> None:
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        with open(_CACHE, "w", encoding="utf-8") as f:
            json.dump({"fetched_at": datetime.now(timezone.utc).isoformat(),
                       "cves": sorted(cves)}, f)
    except Exception:
        pass   # el cache es best-effort


def kev_cached() -> set[str]:
    """Set de CVE-IDs KEV desde memoria o disco, SIN red. Vacío si no hay cache.
    Lo usan las capas síncronas (report_data) y como fallback."""
    global _mem
    if _mem is not None:
        return _mem
    cves, _ = _read_cache()
    _mem = cves
    return cves


async def refresh_kev(client: httpx.AsyncClient) -> set[str]:
    """Devuelve el set KEV, refrescando el cache si está vencido. NUNCA lanza:
    ante fallo de red usa el cache (aunque esté vencido) o un set vacío."""
    global _mem
    cves, when = _read_cache()
    fresh = when is not None and (datetime.now(timezone.utc) - when) < _TTL
    if cves and fresh:
        _mem = cves
        return cves
    try:
        r = await client.get(KEV_URL, timeout=30, follow_redirects=True)
        if r.status_code < 400:
            data = r.json()
            new = {str(v.get("cveID", "")).upper()
                   for v in data.get("vulnerabilities", []) if v.get("cveID")}
            if new:
                _write_cache(new)
                _mem = new
                return new
    except Exception:
        pass
    _mem = cves
    return cves   # fallback al cache vencido o vacío


def is_kev(cve: str, kev: set[str] | None = None) -> bool:
    s = kev if kev is not None else kev_cached()
    return (cve or "").upper() in s
