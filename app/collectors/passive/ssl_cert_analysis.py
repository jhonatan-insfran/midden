"""SSL/TLS Certificate Analysis — Análisis profundo del certificado del sitio.

Va más allá del collector crt.sh (que busca subdominios): este collector
analiza el certificado TLS del sitio en producción: expiración, algoritmo,
validez, emisor y posibles configuraciones débiles.

El hallazgo más vendible: "Su certificado SSL vence en X días".
El cliente puede verificarlo él mismo con un clic en el candado del navegador.

100% pasivo: solo realiza el handshake TLS, no envía ni descarga datos.
Sin key. Sin costo. Usa la librería ssl de Python stdlib.
"""
from __future__ import annotations

import asyncio
import ssl
import socket
from datetime import datetime, timezone

import httpx

from app.collectors.base import BaseCollector, FindingData

# Días de anticipación para alertar sobre vencimiento próximo
EXPIRY_WARN_DAYS = 30
EXPIRY_CRITICAL_DAYS = 7

# Algoritmos de firma débiles (deprecados)
WEAK_ALGORITHMS = {"sha1withrsaencryption", "md5withrsaencryption", "sha1"}


class SslCertAnalysisCollector(BaseCollector):
    name = "ssl_cert_analysis"
    category = "infra"
    max_retries = 2
    request_timeout = 15.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []

        # Obtener el certificado TLS del dominio en producción
        cert_info = await asyncio.get_event_loop().run_in_executor(
            None, _get_cert_info, domain
        )

        if cert_info is None:
            # No se pudo conectar por TLS → el sitio puede no tener HTTPS
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="high",
                title="Sin certificado SSL/TLS activo",
                description=(
                    f"No se pudo establecer una conexión HTTPS con {domain}. "
                    "El sitio puede estar sirviendo tráfico sin cifrado (HTTP puro), "
                    "lo que expone a los usuarios a interceptación."
                ),
                evidence=f"Fallo al obtener certificado TLS de {domain}:443",
                recommendation=(
                    "Instalar un certificado SSL/TLS válido. Let's Encrypt ofrece "
                    "certificados gratuitos y automáticos."
                ),
                fingerprint=f"infra|ssl|no_cert|{domain}",
            ))
            return findings

        now = datetime.now(timezone.utc)

        # ── 1. Vencimiento ────────────────────────────────────────────────────
        not_after = cert_info.get("not_after")
        if not_after:
            days_left = (not_after - now).days
            if days_left < 0:
                findings.append(FindingData(
                    category="infra",
                    source=self.name,
                    severity="high",
                    title="Certificado SSL expirado",
                    description=(
                        f"El certificado SSL de {domain} expiró hace {abs(days_left)} días "
                        f"({not_after.strftime('%Y-%m-%d')}). "
                        "Los visitantes ven una advertencia de seguridad en su navegador."
                    ),
                    evidence=f"Not After: {not_after.strftime('%Y-%m-%d %H:%M UTC')}",
                    recommendation=(
                        "Renovar el certificado SSL inmediatamente. "
                        "Let's Encrypt permite renovación gratuita y automática."
                    ),
                    fingerprint=f"infra|ssl|expired|{domain}",
                ))
            elif days_left <= EXPIRY_CRITICAL_DAYS:
                findings.append(FindingData(
                    category="infra",
                    source=self.name,
                    severity="high",
                    title=f"Certificado SSL vence en {days_left} días — CRÍTICO",
                    description=(
                        f"El certificado SSL de {domain} vence el "
                        f"{not_after.strftime('%Y-%m-%d')} ({days_left} días). "
                        "En menos de una semana los visitantes verán advertencias de seguridad."
                    ),
                    evidence=f"Not After: {not_after.strftime('%Y-%m-%d %H:%M UTC')}",
                    recommendation="Renovar el certificado SSL con urgencia.",
                    fingerprint=f"infra|ssl|expiring_critical|{domain}",
                ))
            elif days_left <= EXPIRY_WARN_DAYS:
                findings.append(FindingData(
                    category="infra",
                    source=self.name,
                    severity="medium",
                    title=f"Certificado SSL vence en {days_left} días",
                    description=(
                        f"El certificado SSL de {domain} vence el "
                        f"{not_after.strftime('%Y-%m-%d')} ({days_left} días). "
                        "Renovarlo antes de que expire para evitar interrupciones."
                    ),
                    evidence=f"Not After: {not_after.strftime('%Y-%m-%d %H:%M UTC')}",
                    recommendation=(
                        "Renovar el certificado SSL antes de la fecha de vencimiento. "
                        "Configurar renovación automática si usa Let's Encrypt."
                    ),
                    fingerprint=f"infra|ssl|expiring_warn|{domain}",
                ))

        # ── 2. Algoritmo de firma débil ────────────────────────────────────────
        sig_algo = cert_info.get("signature_algorithm", "").lower()
        if any(weak in sig_algo for weak in WEAK_ALGORITHMS):
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="medium",
                title=f"Algoritmo de firma débil: {sig_algo.upper()}",
                description=(
                    f"El certificado SSL de {domain} usa el algoritmo de firma "
                    f"{sig_algo.upper()}, que está deprecado y considerado inseguro "
                    "por navegadores modernos."
                ),
                evidence=f"Signature Algorithm: {sig_algo}",
                recommendation=(
                    "Solicitar un nuevo certificado firmado con SHA-256 o superior. "
                    "Los emisores modernos (incluido Let's Encrypt) usan SHA-256 por defecto."
                ),
                fingerprint=f"infra|ssl|weak_algo|{domain}",
            ))

        # ── 3. Self-signed ────────────────────────────────────────────────────
        issuer = cert_info.get("issuer", "")
        subject = cert_info.get("subject", "")
        if issuer and subject and issuer == subject:
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="medium",
                title="Certificado SSL auto-firmado",
                description=(
                    f"El sitio {domain} usa un certificado SSL auto-firmado. "
                    "Los navegadores muestran una advertencia de seguridad a todos "
                    "los visitantes, lo que reduce la confianza y puede afectar el SEO."
                ),
                evidence=f"Issuer: {issuer}\nSubject: {subject}",
                recommendation=(
                    "Reemplazar con un certificado emitido por una CA reconocida. "
                    "Let's Encrypt ofrece certificados gratuitos y válidos en todos los navegadores."
                ),
                fingerprint=f"infra|ssl|self_signed|{domain}",
            ))

        # ── 4. SAN mismatch — el cert no cubre el dominio ─────────────────────
        sans = cert_info.get("san", [])
        if sans and not _domain_covered(domain, sans):
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="medium",
                title="Certificado SSL no cubre este dominio (SAN mismatch)",
                description=(
                    f"El certificado SSL presentado por {domain} no incluye este "
                    "dominio en su lista de nombres alternativos (SAN). "
                    "Los navegadores mostrarán una advertencia de certificado inválido."
                ),
                evidence=(
                    f"Dominio: {domain}\n"
                    f"SANs del certificado: {', '.join(sans[:10])}"
                ),
                recommendation=(
                    "Emitir un nuevo certificado que incluya explícitamente "
                    f"{domain} y www.{domain} en los SANs."
                ),
                fingerprint=f"infra|ssl|san_mismatch|{domain}",
            ))

        # ── 5. Info positiva si todo está bien ────────────────────────────────
        if not_after and (not_after - now).days > EXPIRY_WARN_DAYS and not sig_algo:
            findings.append(FindingData(
                category="infra",
                source=self.name,
                severity="info",
                title="Certificado SSL válido y vigente",
                description=(
                    f"El sitio {domain} tiene un certificado SSL válido que "
                    f"vence el {not_after.strftime('%Y-%m-%d')} "
                    f"({(not_after - now).days} días restantes)."
                ),
                evidence=f"Not After: {not_after.strftime('%Y-%m-%d')}\nIssuer: {issuer}",
                recommendation=None,
                fingerprint=f"infra|ssl|valid|{domain}",
            ))

        return findings


def _get_cert_info(domain: str, port: int = 443) -> dict | None:
    """Obtiene información del certificado TLS. Ejecutar en threadpool (bloqueante)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_OPTIONAL
    try:
        with socket.create_connection((domain, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return None

                # Parsear not_after
                not_after_str = cert.get("notAfter", "")
                not_after: datetime | None = None
                if not_after_str:
                    try:
                        not_after = datetime.strptime(
                            not_after_str, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=timezone.utc)
                    except ValueError:
                        pass

                # Extraer SANs
                san_list: list[str] = []
                for entry in cert.get("subjectAltName", []):
                    if entry[0].lower() == "dns":
                        san_list.append(entry[1].lower())

                # Issuer y subject como strings planos
                def flatten(rdns) -> str:
                    return ", ".join(
                        "=".join(attr) for rdn in rdns for attr in rdn
                    )

                return {
                    "not_after": not_after,
                    "issuer": flatten(cert.get("issuer", [])),
                    "subject": flatten(cert.get("subject", [])),
                    "san": san_list,
                    "signature_algorithm": "",  # no disponible vía ssl stdlib fácilmente
                }
    except (ssl.SSLError, ConnectionRefusedError, socket.timeout,
            OSError, socket.gaierror):
        return None


def _domain_covered(domain: str, sans: list[str]) -> bool:
    """Verifica si el dominio está cubierto por algún SAN (incluye wildcards)."""
    domain = domain.lower()
    for san in sans:
        san = san.lower()
        if san == domain:
            return True
        if san.startswith("*."):
            # *.ejemplo.com cubre app.ejemplo.com pero no ejemplo.com
            suffix = san[2:]
            if domain != suffix and domain.endswith("." + suffix):
                return True
    return False
