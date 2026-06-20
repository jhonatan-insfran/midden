"""Dominios relacionados — URLs/dominios que enlaza la propia web del objetivo.

Objetivo: descubrir otras webs de la misma organización (o terceros asociados)
enlazadas desde el sitio, p.ej. techenterprise.com.py -> tportal.com.py.

Dos fuentes, ambas pasivas:
  1. Homepage del objetivo: se hace un GET a su página pública (igual que
     http_headers/tech_fingerprint/well_known) y se parsean los enlaces <a href>.
     Funciona SIN API key.
  2. urlscan.io (opcional): si hay URLSCAN_API_KEY configurada, se consultan los
     dominios enlazados que urlscan ya observó en scans públicos. El endpoint de
     resultado de urlscan exige key (responde 403 sin ella), por eso es opcional.

IMPORTANTE: solo cuenta como "dominio relacionado" un enlace ABSOLUTO a OTRO host
real (con TLD válido). Los enlaces RELATIVOS (contacto.php, /historia) son páginas
del mismo sitio, no dominios de terceros: se listan aparte como enlaces internos
(informativo, con la URL del propio objetivo) y NO se recomienda escanearlos.

Descarta redes sociales, CDN y trackers genéricos. Cada dominio relacionado real se
reporta con un botón "Escanear" en la UI para sumarlo al cliente como nuevo objetivo.
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, FindingData, is_under, normalize_cert_name
from app.core.domain_utils import looks_like_domain
from config import settings

SEARCH_URL = "https://urlscan.io/api/v1/search/"
RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"
MAX_DOMAINS = 12
MAX_INTERNAL_SHOWN = 15

# Redes sociales, CDN, analytics y genéricos que NO son "otra web de la empresa"
_IGNORE = {
    "facebook.com", "fbcdn.net", "instagram.com", "twitter.com", "x.com", "t.co",
    "youtube.com", "youtu.be", "ytimg.com", "linkedin.com", "licdn.com",
    "whatsapp.com", "wa.me", "t.me", "telegram.org", "tiktok.com", "pinterest.com",
    "google.com", "google-analytics.com", "googletagmanager.com", "googleapis.com",
    "gstatic.com", "googlesyndication.com", "googleadservices.com", "doubleclick.net",
    "recaptcha.net", "cloudflare.com", "cloudflareinsights.com", "cloudfront.net",
    "jsdelivr.net", "cdnjs.cloudflare.com", "jquery.com", "bootstrapcdn.com",
    "fontawesome.com", "unpkg.com", "gravatar.com", "wp.com", "w3.org", "schema.org",
    "wordpress.org", "gmpg.org", "googleusercontent.com", "bing.com", "office.com",
    "microsoft.com", "azureedge.net", "hotjar.com", "maps.google.com", "goo.gl",
}

_SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "sms:", "whatsapp:")


def _ignored(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in _IGNORE)


def _abs_host(href: str) -> str | None:
    """Host de un href ABSOLUTO (http(s):// o //host/...). Devuelve None para enlaces
    RELATIVOS (rutas/archivos del propio sitio), anclas, mailto, tel, etc. — que es
    justo lo que antes se confundía con un dominio."""
    s = (href or "").strip()
    if not s or s[0] in "#?":
        return None
    if s.startswith("//"):
        s = "https:" + s
    pr = urlparse(s)
    if pr.scheme not in ("http", "https") or not pr.netloc:
        return None
    netloc = pr.netloc.split("@")[-1].split(":")[0].lower()
    return normalize_cert_name(netloc)


def _internal_path(href: str, domain: str) -> str | None:
    """Ruta interna (del MISMO sitio) a la que apunta un href, o None si es externa
    u otro esquema. Cubre enlaces relativos (contacto.php, /historia) y absolutos al
    propio host/subdominio."""
    s = (href or "").strip()
    if not s or s[0] in "#?" or s.lower().startswith(_SKIP_SCHEMES):
        return None
    raw = "https:" + s if s.startswith("//") else s
    pr = urlparse(raw)
    if pr.scheme in ("http", "https"):
        if not pr.netloc:
            return None
        host = normalize_cert_name(pr.netloc.split("@")[-1].split(":")[0].lower())
        if not host or not is_under(host, domain):   # otro sitio -> no es interno
            return None
        path = pr.path or "/"
    elif pr.scheme:
        return None                                   # mailto/tel/etc.
    else:
        path = pr.path or ""                          # relativo: el href ES la ruta
    path = (path + (f"?{pr.query}" if pr.query else "")).strip()
    if not path or path == "/":
        return None
    return path if path.startswith("/") else "/" + path


class UrlscanCollector(BaseCollector):
    name = "urlscan"
    category = "infra"
    requires_key = None          # funciona sin key (parseo de homepage); urlscan es opcional
    request_timeout = 20.0

    def _is_external_domain(self, host: str | None, domain: str) -> bool:
        """True si `host` es un dominio de TERCEROS real (no el objetivo ni un
        subdominio suyo, no genérico, con TLD válido)."""
        return bool(
            host and not is_under(host, domain) and not domain.endswith("." + host)
            and not _ignored(host) and looks_like_domain(host)
        )

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        external: dict[str, str] = {}   # host de tercero -> fuente (homepage / urlscan)
        internal: set[str] = set()      # rutas internas del propio sitio

        # 1. Enlaces en la homepage del objetivo (sin key)
        for url in (f"https://{domain}", f"http://{domain}"):
            try:
                r = await client.get(url, timeout=self.request_timeout, follow_redirects=True)
            except httpx.HTTPError:
                continue
            if r.status_code >= 400 or not r.text:
                continue
            soup = BeautifulSoup(r.text[:400_000], "lxml")
            for a in soup.find_all("a", href=True):
                raw = (a.get("href") or "").strip()
                if not raw:
                    continue
                host = _abs_host(raw)
                if self._is_external_domain(host, domain):
                    external.setdefault(host, "homepage")
                else:
                    p = _internal_path(raw, domain)
                    if p:
                        internal.add(p)
            break

        # 2. urlscan.io (solo si hay key; su result API exige autenticación)
        if settings.urlscan_api_key:
            try:
                data = await self.get(
                    client, SEARCH_URL, params={"q": f"domain:{domain}", "size": 10},
                    headers={"API-Key": settings.urlscan_api_key}, expect="json",
                )
                results = (data or {}).get("results", []) if isinstance(data, dict) else []
                uuid = results[0].get("_id") if results else None
                if uuid:
                    res = await self.get(client, RESULT_URL.format(uuid=uuid),
                                         headers={"API-Key": settings.urlscan_api_key}, expect="json")
                    lists = (res or {}).get("lists") or {}
                    for h in list(lists.get("linkDomains") or []) + list(lists.get("domains") or []):
                        host = normalize_cert_name(str(h))
                        if self._is_external_domain(host, domain):
                            external.setdefault(host, "urlscan")
            except Exception as exc:
                self._log.info("urlscan: enriquecimiento falló: %s", exc)

        findings: list[FindingData] = []

        # Dominios relacionados REALES (de terceros) — con botón "Escanear" en la UI
        for host, src in sorted(external.items())[:MAX_DOMAINS]:
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="low",
                title=f"Dominio relacionado encontrado: {host}",
                description=(
                    f"El sitio del objetivo enlaza al dominio {host} (fuente: {src}). "
                    "Puede ser otra web de la misma organización, un portal asociado o un tercero. "
                    "Si pertenece al cliente, conviene sumarlo al alcance y escanearlo."
                ),
                evidence=f"{host} (via {src})",
                recommendation=(
                    "Confirmar si el dominio pertenece al cliente. Si es así, agregarlo como "
                    "objetivo y escanearlo con el botón 'Escanear'."
                ),
                fingerprint=f"infra|linked|{host}",
            ))

        # Enlaces internos (rutas del propio sitio) — informativo, con la URL original.
        # NO son dominios de terceros: se muestran como evidencia, sin recomendar escaneo.
        if internal:
            paths = sorted(internal)
            sample = paths[:MAX_INTERNAL_SHOWN]
            more = f" (+{len(paths) - len(sample)} más)" if len(paths) > len(sample) else ""
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="info",
                title=f"Enlaces internos del sitio: {len(paths)}",
                description=(
                    f"Al leer la homepage de {domain} se encontraron {len(paths)} enlaces internos "
                    "(páginas y archivos del propio sitio, p.ej. contacto.php, historia.php). Son "
                    "rutas dentro del mismo dominio del objetivo, no webs de terceros: NO requieren "
                    "escanearse por separado. Se listan como evidencia de los enlaces hallados."
                ),
                evidence=f"https://{domain}/ -> " + ", ".join(sample) + more,
                fingerprint=f"infra|internal_links|{domain}",
            ))

        return findings
