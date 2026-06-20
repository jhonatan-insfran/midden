"""Deteccion de subdomain takeover (fase 2 del scan).

Un subdominio es vulnerable a takeover cuando su CNAME apunta a un servicio de
terceros (S3, GitHub Pages, Heroku, etc.) que ya NO esta reclamado: cualquiera
puede registrar ese recurso y servir contenido bajo el subdominio del cliente.

Pasivo: solo resuelve DNS (CNAME) y hace un GET al propio activo publico del
subdominio (igual que http_headers), comparando contra firmas conocidas de
"recurso no reclamado". No escanea ni fuzzea al objetivo.

Lista de firmas: subset curado de can-i-take-over-xyz / subjack.
"""
from __future__ import annotations

import asyncio
import logging

import dns.asyncresolver
import httpx

from app.collectors.base import FindingData

logger = logging.getLogger(__name__)

MAX_HOSTS = 80            # cuantos hosts evaluamos como maximo
CONCURRENCY = 8

# servicio -> (patrones de CNAME, firmas de "no reclamado" en el body)
FINGERPRINTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "GitHub Pages": (
        ("github.io",),
        ("There isn't a GitHub Pages site here.",
         "For root URLs (like http://example.com/) you must provide an index.html file"),
    ),
    "AWS S3": (
        ("amazonaws.com",),
        ("NoSuchBucket", "The specified bucket does not exist"),
    ),
    "Heroku": (
        ("herokuapp.com", "herokudns.com", "herokussl.com"),
        ("No such app", "herokucdn.com/error-pages/no-such-app.html"),
    ),
    "Microsoft Azure": (
        ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
         "trafficmanager.net", "blob.core.windows.net", "azureedge.net"),
        ("404 Web Site not found", "The resource you are looking for has been removed"),
    ),
    "Shopify": (
        ("myshopify.com",),
        ("Sorry, this shop is currently unavailable",
         "Only one step left!"),
    ),
    "Fastly": (
        ("fastly.net",),
        ("Fastly error: unknown domain",),
    ),
    "Bitbucket": (
        ("bitbucket.io",),
        ("Repository not found",),
    ),
    "Pantheon": (
        ("pantheonsite.io",),
        ("The gods are wise, but do not know of the site which you seek.",),
    ),
    "Tumblr": (
        ("domains.tumblr.com",),
        ("Whatever you were looking for doesn't currently exist at this address.",),
    ),
    "Zendesk": (
        ("zendesk.com",),
        ("Help Center Closed",),
    ),
    "Surge.sh": (
        ("surge.sh",),
        ("project not found",),
    ),
    "Ghost": (
        ("ghost.io",),
        ("The thing you were looking for is no longer here, or never was",),
    ),
    "Readthedocs": (
        ("readthedocs.io",),
        ("unknown to Read the Docs",),
    ),
    "Wordpress": (
        ("wordpress.com",),
        ("Do you want to register",),
    ),
}


async def _resolve_cname(host: str) -> str | None:
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 5.0
        resolver.lifetime = 8.0
        ans = await resolver.resolve(host, "CNAME")
        return str(ans[0].target).rstrip(".").lower()
    except Exception:
        return None


def _service_for(cname: str) -> str | None:
    for service, (patterns, _sigs) in FINGERPRINTS.items():
        if any(p in cname for p in patterns):
            return service
    return None


async def check_takeovers(
    domain: str,
    hostnames: set[str],
    client: httpx.AsyncClient,
) -> list[FindingData]:
    """Evalua cada host: si su CNAME apunta a un servicio fingerprintable, busca
    la firma de 'recurso no reclamado' en su respuesta HTTP."""
    hosts = sorted({h.strip().lower() for h in hostnames if h and h.strip()})[:MAX_HOSTS]
    sem = asyncio.Semaphore(CONCURRENCY)
    findings: list[FindingData] = []

    async def _one(host: str) -> FindingData | None:
        async with sem:
            cname = await _resolve_cname(host)
            if not cname:
                return None
            service = _service_for(cname)
            if not service:
                return None
            # CNAME apunta a un servicio conocido: revisar el body por la firma
            signatures = FINGERPRINTS[service][1]
            body = ""
            for scheme in ("https", "http"):
                try:
                    r = await client.get(f"{scheme}://{host}", timeout=15.0,
                                         follow_redirects=True)
                    body = r.text or ""
                    break
                except httpx.HTTPError:
                    continue
            matched = any(sig.lower() in body.lower() for sig in signatures)
            if matched:
                return FindingData(
                    category="infra",
                    source="subdomain_takeover",
                    severity="high",
                    title=f"Subdominio vulnerable a takeover: {host}",
                    description=(
                        f"El subdominio {host} apunta (CNAME) a {service} ({cname}), "
                        f"pero ese recurso ya no esta reclamado: la respuesta contiene la "
                        f"firma de '{service} sin reclamar'. Un atacante puede registrar el "
                        f"recurso y servir contenido bajo el dominio del cliente "
                        f"(phishing, robo de cookies/sesiones, dano de marca)."
                    ),
                    evidence=f"{host} -> CNAME {cname} ({service}) — recurso no reclamado",
                    recommendation=(
                        f"Eliminar el registro CNAME de {host} si ya no se usa, o reclamar "
                        f"el recurso en {service} de inmediato. Es una toma de control de subdominio."
                    ),
                    fingerprint=f"infra|takeover|{host}",
                )
            # CNAME a servicio conocido pero sin firma confirmada: revisar igual
            return FindingData(
                category="infra",
                source="subdomain_takeover",
                severity="medium",
                title=f"CNAME a servicio externo (revisar takeover): {host}",
                description=(
                    f"El subdominio {host} apunta (CNAME) a {service} ({cname}). No se "
                    f"confirmo una firma de recurso no reclamado, pero los CNAME colgantes "
                    f"hacia servicios de terceros son el vector clasico de subdomain takeover."
                ),
                evidence=f"{host} -> CNAME {cname} ({service})",
                recommendation=(
                    f"Confirmar que el recurso en {service} sigue activo y bajo control del "
                    f"cliente. Si no se usa, eliminar el CNAME."
                ),
                fingerprint=f"infra|takeover_review|{host}",
            )

    results = await asyncio.gather(*[_one(h) for h in hosts])
    findings = [r for r in results if r is not None]
    logger.info("takeover: %d hallazgos sobre %d hosts", len(findings), len(hosts))
    return findings
