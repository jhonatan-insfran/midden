"""Favicon hash pivot — calcula el hash del favicon (estilo Shodan) y, si hay
key de Shodan, pivota para hallar otros hosts con el mismo favicon.

El hash del favicon es una huella del activo: dos hosts con el mismo favicon
suelen pertenecer al mismo dueno o usar el mismo stack. Shodan/FOFA indexan ese
hash (`http.favicon.hash:`), permitiendo descubrir infraestructura relacionada.

Alcance honesto:
  - SIN key: calculamos y reportamos el hash + la query lista para buscar a mano.
  - CON `shodan_api_key`: hacemos el pivote real y listamos los hosts coincidentes.

100% pasivo: solo se descarga el favicon publico del objetivo (su propio activo)
y se consulta la base de Shodan; no se escanea al objetivo.
"""
from __future__ import annotations

import base64
import re

import httpx
import mmh3

from app.collectors.base import BaseCollector, FindingData, normalize_cert_name
from config import settings

MAX_PIVOT_HOSTS = 25
_LINK_ICON_RE = re.compile(
    r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*href=["\']([^"\']+)["\']', re.I
)


def _favicon_hash(content: bytes) -> int:
    """Hash mmh3 del favicon en base64 (mismo algoritmo que usa Shodan)."""
    b64 = base64.encodebytes(content)
    return mmh3.hash(b64)


class FaviconPivotCollector(BaseCollector):
    name = "favicon_pivot"
    category = "infra"
    requires_key = None       # el hash funciona sin key; el pivote usa shodan_api_key si existe
    request_timeout = 15.0
    use_cache = False         # el favicon es binario; no pasa por el cache de texto

    async def _fetch_favicon(self, domain: str, client: httpx.AsyncClient) -> bytes | None:
        # 1. /favicon.ico directo
        for url in (f"https://{domain}/favicon.ico", f"http://{domain}/favicon.ico"):
            try:
                r = await client.get(url, timeout=self.request_timeout, follow_redirects=True)
                if r.status_code < 400 and r.content:
                    return r.content
            except httpx.HTTPError:
                continue
        # 2. <link rel="icon"> en la homepage
        for url in (f"https://{domain}", f"http://{domain}"):
            try:
                r = await client.get(url, timeout=self.request_timeout, follow_redirects=True)
            except httpx.HTTPError:
                continue
            if r.status_code >= 400 or not r.text:
                continue
            m = _LINK_ICON_RE.search(r.text)
            if m:
                href = m.group(1)
                if href.startswith("//"):
                    href = "https:" + href
                elif href.startswith("/"):
                    href = f"https://{domain}{href}"
                elif not href.startswith("http"):
                    href = f"https://{domain}/{href}"
                try:
                    rr = await client.get(href, timeout=self.request_timeout, follow_redirects=True)
                    if rr.status_code < 400 and rr.content:
                        return rr.content
                except httpx.HTTPError:
                    pass
            break
        return None

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        content = await self._fetch_favicon(domain, client)
        if not content:
            return []

        h = _favicon_hash(content)
        findings: list[FindingData] = [FindingData(
            category="infra",
            source=self.name,
            severity="info",
            title=f"Hash de favicon: {h}",
            description=(
                "Huella mmh3 del favicon del sitio (mismo algoritmo que Shodan). "
                "Sirve para encontrar otros hosts del mismo dueno o stack que comparten "
                "este favicon, usando la query de Shodan/FOFA."
            ),
            evidence=f"http.favicon.hash:{h}",
            recommendation=(
                "Buscar 'http.favicon.hash:{h}' en Shodan/FOFA para descubrir otros "
                "activos relacionados. Configurar SHODAN_API_KEY automatiza este pivote."
            ).format(h=h),
            fingerprint=f"infra|favicon|{h}",
        )]

        # Pivote real solo si hay key de Shodan
        if settings.shodan_api_key:
            try:
                data = await self.get(
                    client, "https://api.shodan.io/shodan/host/search",
                    params={"key": settings.shodan_api_key, "query": f"http.favicon.hash:{h}"},
                    expect="json",
                )
            except Exception as exc:
                self._log.info("favicon_pivot: shodan fallo: %s", exc)
                data = None
            matches = (data or {}).get("matches", []) if isinstance(data, dict) else []
            seen: set[str] = set()
            for m in matches[:MAX_PIVOT_HOSTS]:
                ip = str(m.get("ip_str") or "").strip()
                hostnames = m.get("hostnames") or []
                label = normalize_cert_name(hostnames[0]) if hostnames else None
                target = label or ip
                if not target or target in seen or target == domain:
                    continue
                seen.add(target)
                findings.append(FindingData(
                    category="infra",
                    source=self.name,
                    severity="low",
                    title=f"Mismo favicon: {target}",
                    description=(
                        "Este host comparte el hash de favicon con el objetivo (segun "
                        "Shodan). Es un pivote: probable infraestructura del mismo dueno "
                        "o que usa el mismo stack/plantilla."
                    ),
                    evidence=f"{target} (IP {ip}) — http.favicon.hash:{h}",
                    recommendation=(
                        "Confirmar si el host pertenece al cliente. Si es asi, sumarlo al alcance."
                    ),
                    fingerprint=f"infra|favicon_match|{target}",
                ))

        return findings
