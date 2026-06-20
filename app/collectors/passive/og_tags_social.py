"""OG Tags Social — Extrae meta-tags Open Graph de perfiles públicos.

Hace fetch de los perfiles públicos de Instagram y Facebook y parsea
los meta-tags OG (og:title, og:description, og:url, og:image).

Estos meta-tags son expuestos por las plataformas para previews de
WhatsApp/Telegram/Discord y son estables, resistentes a anti-bot,
y no requieren sesión.

Hallazgos típicos:
  - Bio con email o teléfono personal expuesto
  - Link en bio a dominio web real (→ activa link_in_bio)
  - Categoría de negocio y nombre real distinto al comercial
  - Imagen de portada con información sensible visible
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, FindingData

# Regex para detectar emails y teléfonos en texto libre
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_PHONE_RE = re.compile(r"(?:\+?595|0)[\s\-]?(?:9\d{8}|21\d{6}|\d{7,9})")

# Plataformas de bio-links conocidas (link_in_bio las procesará)
_BIOLINK_PLATFORMS = {
    "linktr.ee", "linktree.com", "beacons.ai", "bio.link", "carrd.co",
    "taplink.cc", "campsite.bio", "snipfeed.co", "shorby.com",
}


def _extract_handle(domain: str) -> str:
    """Extrae el handle social de la cadena de objetivo."""
    parts = domain.split("|")
    handle = parts[1].strip() if len(parts) > 1 else parts[0].strip()
    return handle.lstrip("@").strip()


def _is_biolink(url: str) -> bool:
    """Verifica si una URL es un servicio de bio-link conocido."""
    try:
        host = urlparse(url).netloc.lower().lstrip("www.")
        return any(host == p or host.endswith("." + p) for p in _BIOLINK_PLATFORMS)
    except Exception:
        return False


def _is_real_domain(url: str) -> bool:
    """Verifica si la URL apunta a un dominio web real (no red social ni biolink)."""
    social_domains = {
        "instagram.com", "facebook.com", "twitter.com", "x.com",
        "tiktok.com", "youtube.com", "linkedin.com", "whatsapp.com",
        "wa.me", "t.me", "linktr.ee", "linktree.com",
    }
    try:
        host = urlparse(url).netloc.lower().lstrip("www.")
        return bool(host) and not any(host == s or host.endswith("." + s) for s in social_domains)
    except Exception:
        return False


async def _fetch_og(url: str, client: httpx.AsyncClient, collector_name: str) -> dict:
    """Hace fetch de una URL y extrae los meta-tags OG con BeautifulSoup."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (compatible; TelegramBot/1.0; +https://core.telegram.org/bots/webhooks)"
        ),
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "es-PY,es;q=0.9,en;q=0.8",
    }
    try:
        resp = await client.get(url, headers=headers, follow_redirects=True, timeout=15)
        if resp.status_code != 200:
            return {}
        soup = BeautifulSoup(resp.text, "lxml")
        og: dict[str, str] = {}
        for tag in soup.find_all("meta"):
            prop = tag.get("property", "") or tag.get("name", "")
            content = tag.get("content", "")
            if prop.startswith("og:") and content:
                og[prop] = content
        # También extraer links del head para detectar canonical/domain
        for link in soup.find_all("link", rel="canonical"):
            og["canonical"] = link.get("href", "")
        return og
    except Exception as exc:
        return {}


class OgTagsSocialCollector(BaseCollector):
    """Extrae meta-tags OG de perfiles públicos de Instagram y Facebook."""

    name = "og_tags_social"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 2.0   # Espaciado entre requests

    @classmethod
    def is_available(cls) -> bool:
        return True

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        handle = _extract_handle(domain)
        if not handle:
            self._log.info("og_tags_social: no hay handle en el objetivo '%s'", domain)
            return []

        findings: list[FindingData] = []
        platforms = [
            ("Instagram", f"https://www.instagram.com/{handle}/"),
            ("Facebook", f"https://www.facebook.com/{handle}/"),
        ]

        blocked: list[str] = []
        for platform, url in platforms:
            og = await _fetch_og(url, client, self.name)
            if not og:
                self._log.info("og_tags_social: sin datos OG de %s para @%s", platform, handle)
                blocked.append(platform)
                continue

            title = og.get("og:title", "")
            description = og.get("og:description", "")
            og_url = og.get("og:url", "")
            image = og.get("og:image", "")
            canonical = og.get("canonical", "")

            full_text = f"{title} {description}"

            # --- Hallazgo principal: perfil encontrado ---
            if title:
                findings.append(FindingData(
                    category="exposure",
                    severity="info",
                    title=f"Perfil {platform}: {title}",
                    description=(
                        f"Plataforma: {platform}\n"
                        f"URL: {url}\n"
                        f"Bio/Descripción: {description[:500] if description else 'No disponible'}"
                    ),
                    evidence=f"og:title={title} | og:url={og_url or url}",
                    source=self.name,
                    recommendation=f"Revisar el perfil de {platform} en busca de información sensible expuesta.",
                ))

            # --- Detectar emails en bio ---
            emails = _EMAIL_RE.findall(full_text)
            for email in set(emails):
                findings.append(FindingData(
                    category="exposure",
                    severity="medium",
                    title=f"Email expuesto en bio de {platform}",
                    description=(
                        f"Se encontró una dirección de email '{email}' expuesta "
                        f"públicamente en el perfil de {platform}."
                    ),
                    evidence=f"Email: {email} — Fuente: {url}",
                    source=self.name,
                    recommendation=(
                        "Evaluar si la exposición de este email representa un riesgo "
                        "(phishing, spam, enumeración de cuentas)."
                    ),
                ))

            # --- Detectar teléfonos en bio ---
            phones = _PHONE_RE.findall(full_text)
            for phone in set(phones):
                findings.append(FindingData(
                    category="exposure",
                    severity="low",
                    title=f"Teléfono expuesto en bio de {platform}",
                    description=(
                        f"Se encontró el teléfono '{phone}' expuesto en el perfil de {platform}."
                    ),
                    evidence=f"Teléfono: {phone} — Fuente: {url}",
                    source=self.name,
                    recommendation="El número de teléfono expuesto puede usarse para ataques de vishing o SIM swapping.",
                ))

            # --- Detectar link a dominio real en bio ---
            for check_url in [og_url, canonical, description]:
                if check_url and _is_real_domain(check_url):
                    domain_found = urlparse(check_url).netloc.lstrip("www.")
                    findings.append(FindingData(
                        category="exposure",
                        severity="info",
                        title=f"Dominio web detectado en perfil {platform}",
                        description=(
                            f"El perfil de {platform} enlaza a un dominio web: {domain_found}\n"
                            f"URL completa: {check_url}\n\n"
                            "Este dominio puede ser escaneado con los collectors de dominio (Tipo A) "
                            "para obtener información de infraestructura completa."
                        ),
                        evidence=f"domain_found:{domain_found}|url:{check_url}",
                        source=self.name,
                        recommendation=(
                            f"Lanzar un escaneo de dominio Tipo A sobre '{domain_found}' "
                            "para obtener análisis completo de infraestructura, certificados, "
                            "subdominios y tecnologías."
                        ),
                    ))
                    break

            # --- Detectar servicio de bio-link ---
            for check_url in [og_url, canonical]:
                if check_url and _is_biolink(check_url):
                    findings.append(FindingData(
                        category="exposure",
                        severity="info",
                        title=f"Servicio de bio-link detectado ({platform})",
                        description=(
                            f"El perfil de {platform} usa un servicio de bio-link: {check_url}\n"
                            "Estos servicios suelen contener links adicionales incluyendo posibles dominios propios."
                        ),
                        evidence=f"biolink:{check_url}",
                        source=self.name,
                        recommendation="El collector 'link_in_bio' procesará este enlace para extraer dominios reales.",
                    ))
                    break

        # Si IG/FB no devolvieron datos (cada vez mas comun: exigen login para
        # ver perfiles), dejarlo explicito en vez de no reportar nada.
        if blocked and not findings:
            findings.append(FindingData(
                category="exposure",
                severity="info",
                title=f"Perfil social no accesible sin login ({', '.join(blocked)})",
                description=(
                    f"No se pudieron leer los meta-tags publicos de @{handle} en "
                    f"{', '.join(blocked)}. Estas plataformas suelen exigir inicio de "
                    "sesion para ver perfiles, por lo que el OSINT pasivo no puede "
                    "extraer la bio automaticamente. Es una limitacion de la plataforma, "
                    "no un error del escaneo."
                ),
                evidence=f"handle:@{handle}|plataformas_sin_datos:{', '.join(blocked)}",
                source=self.name,
                recommendation=(
                    "Revisar el perfil manualmente con los dorks generados, o usar el "
                    "handle/email en las otras fuentes (maigret, holehe)."
                ),
            ))

        self._log.info(
            "og_tags_social: %d hallazgos para handle '@%s'", len(findings), handle
        )
        return findings
