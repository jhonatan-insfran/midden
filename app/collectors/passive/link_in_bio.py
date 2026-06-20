"""Link in Bio — Sigue URLs de bio hasta encontrar un dominio web real.

Procesa las URLs detectadas por og_tags_social (biolinkss, URLs en bio)
y las sigue con redirects para encontrar el dominio real final.

Si encuentra un dominio propio → retorna hallazgo `domain_found`
para que el operador pueda lanzar un scan Tipo A sobre ese dominio.

Hallazgos típicos:
  - Linktree con link a WordPress 5.x sin actualizar
  - Dominio personal con panel de admin expuesto
  - Dominio con certificado vencido
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx

from app.collectors.base import BaseCollector, FindingData

# Dominios de plataformas sociales a ignorar
_SOCIAL_IGNORE = {
    "instagram.com", "facebook.com", "twitter.com", "x.com",
    "tiktok.com", "youtube.com", "linkedin.com", "whatsapp.com",
    "wa.me", "t.me", "fb.me", "bit.ly", "t.co",
}

# Servicios de bio-link a seguir para encontrar el dominio real
_BIOLINK_PLATFORMS = {
    "linktr.ee", "linktree.com", "beacons.ai", "bio.link", "carrd.co",
    "taplink.cc", "campsite.bio", "snipfeed.co", "shorby.com",
}


def _is_real_domain(host: str) -> bool:
    host = host.lower().lstrip("www.")
    return bool(host) and not any(
        host == s or host.endswith("." + s)
        for s in _SOCIAL_IGNORE | _BIOLINK_PLATFORMS
    )


def _extract_handle(domain: str) -> str:
    parts = domain.split("|")
    return (parts[1].strip() if len(parts) > 1 else parts[0].strip()).lstrip("@")


async def _follow_to_domain(url: str, client: httpx.AsyncClient) -> str | None:
    """Sigue redirects de una URL y retorna el dominio final si es propio."""
    try:
        resp = await client.get(url, follow_redirects=True, timeout=12)
        final_url = str(resp.url)
        host = urlparse(final_url).netloc.lstrip("www.")
        if host and _is_real_domain(host):
            return host
    except Exception:
        pass
    return None


class LinkInBioCollector(BaseCollector):
    """Sigue URLs de bio de redes sociales hasta descubrir dominios reales."""

    name = "link_in_bio"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 1.5

    @classmethod
    def is_available(cls) -> bool:
        return True

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        handle = _extract_handle(domain)
        if not handle:
            return []

        findings: list[FindingData] = []
        candidates = [
            f"https://linktr.ee/{handle}",
            f"https://bio.link/{handle}",
            f"https://beacons.ai/{handle}",
        ]

        seen_domains: set[str] = set()

        for url in candidates:
            real_domain = await _follow_to_domain(url, client)
            if real_domain and real_domain not in seen_domains:
                seen_domains.add(real_domain)
                findings.append(FindingData(
                    category="exposure",
                    severity="info",
                    title=f"Dominio real descubierto via bio-link: {real_domain}",
                    description=(
                        f"Siguiendo el enlace de bio-link '{url}' se llegó al dominio: **{real_domain}**\n\n"
                        "Este dominio puede ser analizado con los collectors de infraestructura (Tipo A) "
                        "para obtener información completa: certificados SSL, subdominios, tecnologías, etc."
                    ),
                    evidence=f"domain_found:{real_domain}|via:{url}",
                    source=self.name,
                    recommendation=(
                        f"Agregar '{real_domain}' como objetivo Tipo A para este cliente y "
                        "lanzar un escaneo pasivo completo."
                    ),
                ))

        self._log.info(
            "link_in_bio: %d dominios descubiertos para '@%s'", len(findings), handle
        )
        return findings
