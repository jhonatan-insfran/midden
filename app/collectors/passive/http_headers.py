"""HTTP Headers Security — Análisis de cabeceras de seguridad del sitio web.

Un simple GET al sitio objetivo revela qué cabeceras de seguridad están
ausentes. Es uno de los hallazgos más fáciles de comunicar a un cliente
no técnico y está presente en la mayoría de los sitios de Latam.

100% pasivo: es el mismo request que haría cualquier navegador web.
Sin key, sin registro, sin costo.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData

# Cabeceras de seguridad que buscamos, ordenadas por impacto comercial
SECURITY_HEADERS: list[tuple[str, str, str, str, str]] = [
    # (header_name, severity, titulo, mensaje_vendible, recomendacion)
    (
        "strict-transport-security",
        "medium",
        "HSTS ausente — tráfico interceptable",
        "El sitio no obliga conexiones cifradas. El tráfico puede ser interceptado "
        "en redes WiFi públicas (hoteles, aeropuertos, cafeterías).",
        "Publicar el header 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    (
        "x-frame-options",
        "medium",
        "Protección Clickjacking ausente",
        "El sitio puede ser incrustado en páginas maliciosas para engañar a usuarios "
        "y robar sus clics o credenciales (ataque clickjacking).",
        "Agregar 'X-Frame-Options: SAMEORIGIN' o usar Content-Security-Policy con frame-ancestors.",
    ),
    (
        "x-content-type-options",
        "low",
        "MIME Sniffing no bloqueado",
        "El navegador puede interpretar archivos subidos como scripts ejecutables "
        "aunque no lo sean (MIME confusion attack).",
        "Agregar 'X-Content-Type-Options: nosniff'.",
    ),
    (
        "referrer-policy",
        "low",
        "Política de Referrer no configurada",
        "Las URLs internas (incluyendo posibles rutas sensibles) son enviadas "
        "a sitios externos cuando el usuario hace clic en un enlace.",
        "Agregar 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
    (
        "permissions-policy",
        "low",
        "Política de permisos del navegador no configurada",
        "El sitio no limita el acceso a APIs del navegador (cámara, micrófono, "
        "geolocalización) para scripts de terceros.",
        "Agregar 'Permissions-Policy' para restringir el acceso a APIs sensibles.",
    ),
]

# Server headers que revelan información de tecnología (severidad info/low)
REVEALING_HEADERS = ("server", "x-powered-by", "x-aspnet-version",
                     "x-aspnetmvc-version", "x-generator")


class HttpHeadersCollector(BaseCollector):
    name = "http_headers"
    category = "exposure"
    # Un solo request al objetivo; timeout conservador
    request_timeout = 15.0
    # Sin reintentos agresivos: si el sitio no responde, no forzar
    max_retries = 2

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []

        # Intentar HTTPS primero, HTTP como fallback
        response = None
        used_url = f"https://{domain}"
        for url in (f"https://{domain}", f"http://{domain}"):
            try:
                r = await client.get(
                    url,
                    timeout=self.request_timeout,
                    follow_redirects=True,
                )
                response = r
                used_url = url
                break
            except httpx.HTTPError:
                continue

        if response is None:
            return []

        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        # ── 1. Cabeceras de seguridad ausentes ────────────────────────────────
        for header, severity, title, description, recommendation in SECURITY_HEADERS:
            if header not in headers_lower:
                findings.append(FindingData(
                    category="exposure",
                    source=self.name,
                    severity=severity,
                    title=title,
                    description=description,
                    evidence=f"Header '{header}' ausente en {used_url}",
                    recommendation=recommendation,
                    fingerprint=f"exposure|header_missing|{header}|{domain}",
                ))

        # ── 2. Headers que revelan versión de tecnología ───────────────────────
        for h in REVEALING_HEADERS:
            val = headers_lower.get(h)
            if val:
                has_version = any(c.isdigit() for c in val)
                findings.append(FindingData(
                    category="tech",
                    source=self.name,
                    severity="low" if has_version else "info",
                    title=f"Header '{h}' expone tecnología: {val[:80]}",
                    description=(
                        f"El servidor revela el nombre {'y versión ' if has_version else ''}"
                        f"de su software en la cabecera HTTP '{h}'. "
                        "Esto facilita la identificación de versiones con vulnerabilidades conocidas."
                    ),
                    evidence=f"{h}: {val}",
                    recommendation=(
                        f"Eliminar o suprimir el header '{h}' para no revelar "
                        "información de la plataforma a atacantes."
                    ),
                    fingerprint=f"tech|header_reveal|{h}|{domain}",
                ))

        # ── 3. CSP ausente (análisis separado, más matiz) ─────────────────────
        if "content-security-policy" not in headers_lower:
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity="low",
                title="Content Security Policy (CSP) ausente",
                description=(
                    "Sin CSP, el sitio es más vulnerable a ataques de inyección de scripts "
                    "(XSS). Scripts maliciosos inyectados pueden robar sesiones de usuarios."
                ),
                evidence=f"Header 'content-security-policy' ausente en {used_url}",
                recommendation=(
                    "Implementar una política CSP restrictiva. Empezar con "
                    "'Content-Security-Policy: default-src \\'self\\''."
                ),
                fingerprint=f"exposure|header_missing|content-security-policy|{domain}",
            ))

        return findings
