"""Registro central de collectors. Agregar uno nuevo = importar la clase y
sumarla a la lista. El scanner y la API leen de aca.

Separacion explicita pasivo/activo: solo los pasivos estan registrados. Los
activos (futuros) viviran en collectors/active/ y se registraran aparte,
gateados por la autorizacion del dominio.

Separacion Tipo A / Tipo B:
  PASSIVE_COLLECTORS  — para objetivos con dominio web (target_type="domain")
  SOCIAL_COLLECTORS   — para objetivos sin dominio, solo redes sociales (target_type="social")
"""
from __future__ import annotations

from app.collectors.base import BaseCollector

# --- Tipo A: Collectors de Dominio Web ---
from app.collectors.passive.breach_check import BreachCheckCollector
from app.collectors.passive.certspotter import CertSpotterCollector
from app.collectors.passive.contact_info import ContactInfoCollector
from app.collectors.passive.crt_sh import CrtShCollector
from app.collectors.passive.default_creds import DefaultCredsCollector
from app.collectors.passive.dns_hardening import DnsHardeningCollector
from app.collectors.passive.dns_records import DnsRecordsCollector
from app.collectors.passive.dork_validator import DorkValidatorCollector
from app.collectors.passive.email_security import EmailSecurityCollector
from app.collectors.passive.favicon_pivot import FaviconPivotCollector
from app.collectors.passive.github_secrets import GithubSecretsCollector
from app.collectors.passive.gitlab_secrets import GitlabSecretsCollector
from app.collectors.passive.grayhat_buckets import GrayhatBucketsCollector
from app.collectors.passive.hackertarget import HackerTargetCollector
from app.collectors.passive.http_headers import HttpHeadersCollector
from app.collectors.passive.hudsonrock_cavalier import HudsonRockCavalierCollector
from app.collectors.passive.rapiddns import RapidDnsCollector
from app.collectors.passive.rdap import RdapCollector
from app.collectors.passive.reputation import ReputationCollector
from app.collectors.passive.securitytrails import SecurityTrailsCollector
from app.collectors.passive.site_meta import SiteMetaCollector
from app.collectors.passive.ssl_cert_analysis import SslCertAnalysisCollector
from app.collectors.passive.tech_fingerprint import TechFingerprintCollector
from app.collectors.passive.typosquatting import TyposquattingCollector
from app.collectors.passive.urlscan import UrlscanCollector
from app.collectors.passive.urlscan_search import UrlscanSearchCollector
from app.collectors.passive.wayback import WaybackCollector
from app.collectors.passive.wayback_sensitive import WaybackSensitiveCollector
from app.collectors.passive.well_known import WellKnownCollector

# --- Tipo B: Collectors Social OSINT ---
from app.collectors.passive.social_dorks import SocialDorksCollector
from app.collectors.passive.ruc_py import RucPyCollector
from app.collectors.passive.og_tags_social import OgTagsSocialCollector
from app.collectors.passive.link_in_bio import LinkInBioCollector
from app.collectors.passive.maigret_username import MaigretUsernameCollector
from app.collectors.passive.holehe_email import HolehEmailCollector

# Orden = orden sugerido de ejecucion (los rapidos/base primero)
PASSIVE_COLLECTORS: list[type[BaseCollector]] = [
    # ── Base: resolución y correo ─────────────────────────────────────────────
    DnsRecordsCollector,
    EmailSecurityCollector,
    DnsHardeningCollector,        # DNSSEC / CAA / rigurosidad SPF
    RdapCollector,
    # ── Certificados y subdominios ────────────────────────────────────────────
    CrtShCollector,
    CertSpotterCollector,
    HackerTargetCollector,
    RapidDnsCollector,
    SecurityTrailsCollector,      # Subdominios históricos / DNS pasivo (índice; requiere key)
    UrlscanSearchCollector,       # Subdominios/páginas/tech del índice de urlscan.io (no toca el target)
    # ── Análisis del sitio web (HTTP) — Fase 1 ───────────────────────────────
    SslCertAnalysisCollector,     # TLS handshake + análisis del certificado
    HttpHeadersCollector,         # Cabeceras de seguridad HTTP
    SiteMetaCollector,            # Título/meta/OG del sitio (alimenta el clasificador de sector)
    TechFingerprintCollector,     # Detección de tecnología + CVE linking
    UrlscanCollector,             # Dominios relacionados enlazados (urlscan.io, sin key)
    FaviconPivotCollector,        # Hash de favicon + pivote (Shodan opcional)
    ContactInfoCollector,         # Emails/teléfonos/WhatsApp de contacto (a quién enviar el reporte)
    # ── Archivos públicos y histórico ─────────────────────────────────────────
    WellKnownCollector,
    WaybackCollector,
    WaybackSensitiveCollector,    # Archivos sensibles en Wayback — Fase 1
    # ── Brechas / exposicion de credenciales ──────────────────────────────────
    BreachCheckCollector,         # Brechas de datos del dominio (HIBP, sin key)
    HudsonRockCavalierCollector,  # Infostealer: credenciales del dominio en logs de malware (gratis)
    DefaultCredsCollector,        # Usuarios/credenciales por defecto en el código público (anti-ruido)
    GithubSecretsCollector,       # Dominio/secretos en repos públicos GitHub (requiere github_token)
    GitlabSecretsCollector,       # Secretos del dominio en repos públicos GitLab (requiere gitlab_token)
    GrayhatBucketsCollector,      # Buckets públicos S3/Azure/GCS por nombre de org (índice; requiere key)
    ReputationCollector,          # Reputación/threat-intel (URLhaus + VirusTotal; requiere key)
    # ── Suplantacion de marca ──────────────────────────────────────────────────
    TyposquattingCollector,       # Dominios parecidos registrados por terceros
    # ── Dorks (validados via DuckDuckGo) ──────────────────────────────────────
    DorkValidatorCollector,       # Confirma dorks con resultados reales; descarta vacíos
]

# Social OSINT — objetivos sin dominio web (solo redes sociales, RUC, email)
SOCIAL_COLLECTORS: list[type[BaseCollector]] = [
    # ── Siempre disponibles ────────────────────────────────────────────────────
    SocialDorksCollector,         # Genera dorks de búsqueda manual (100% local)
    RucPyCollector,               # RUC Paraguay via TuRuc API (sin key)
    OgTagsSocialCollector,        # Meta-tags OG de Instagram/Facebook públicos
    LinkInBioCollector,           # Sigue URLs de bio → descubre dominio real
    # ── Requieren instalación adicional (pip install) ─────────────────────────
    MaigretUsernameCollector,     # Username en 3,000+ sitios (pip install maigret)
    HolehEmailCollector,          # Email en 120+ plataformas (pip install holehe)
]

_BY_NAME: dict[str, type[BaseCollector]] = {
    c.name: c for c in PASSIVE_COLLECTORS + SOCIAL_COLLECTORS
}


def all_collectors(include_optional: bool = False) -> list[type[BaseCollector]]:
    """Collectors pasivos para el set de scan POR DEFECTO: excluye los marcados
    enabled_by_default=False (OPT-IN; p.ej. gitlab_secrets, gateado por GitLab Advanced
    Search / plan pago) para no ensuciar los scans con fuentes que no aportan en free.
    include_optional=True devuelve TODOS (universo SELECCIONABLE: para validar una
    selección explícita del usuario, que sí puede pedir un opt-in a mano)."""
    if include_optional:
        return list(PASSIVE_COLLECTORS)
    return [c for c in PASSIVE_COLLECTORS if getattr(c, "enabled_by_default", True)]


def all_social_collectors() -> list[type[BaseCollector]]:
    return list(SOCIAL_COLLECTORS)


def get_collector(name: str) -> type[BaseCollector] | None:
    return _BY_NAME.get(name)


# Enrichers de fase 2 (no son clases registradas, pero corren en el scan pasivo y son
# PASIVOS): se permiten en el re-escaneo granular. ip_intel produce hallazgos 'infra'.
_PASSIVE_ENRICHERS = {"ip_intel", "leak_check", "subdomain_takeover"}


def is_passive_name(name: str) -> bool:
    """¿`name` es una fuente PASIVA? Base del scope gate fail-closed del re-escaneo
    granular: una fuente activa nunca debe colarse por este camino."""
    c = _BY_NAME.get(name)
    if c is None:
        return name in _PASSIVE_ENRICHERS
    return getattr(c, "classification", "passive") == "passive"


def passive_collectors_for_categories(categories, target_type: str = "domain") -> list[str]:
    """Nombres de collectors PASIVOS que producen hallazgos de esas categorías (para el
    re-escaneo granular por categoría). Usa el pool pasivo del tipo de objetivo + los
    enrichers de fase 2 que aplican (ip_intel -> 'infra'). Solo pasivos."""
    cats = {str(c).strip() for c in (categories or []) if str(c).strip()}
    if not cats:
        return []
    pool = SOCIAL_COLLECTORS if target_type == "social" else PASSIVE_COLLECTORS
    out: list[str] = []
    seen: set[str] = set()
    for c in pool:
        if getattr(c, "category", "") in cats and c.name not in seen:
            seen.add(c.name)
            out.append(c.name)
    # Enrichers de fase 2 (no son clases registradas pero rerun_collectors sabe correrlos):
    # se agregan según la categoría de los findings que producen, o el rerun granular sería
    # un NO-OP para ellos.
    if target_type != "social":
        if "infra" in cats:
            out.append("ip_intel")            # IPs/ASN/CVE/puertos (internetdb, reverse_ip)
            out.append("subdomain_takeover")  # CNAMEs colgantes -> findings 'infra'
        if "exposure" in cats:
            out.append("leak_check")          # filtraciones de correos -> findings 'exposure'
    return list(dict.fromkeys(out))           # dedup preservando orden


def _descriptor(c: type[BaseCollector], target_type: str) -> dict:
    """Descriptor UNIFICADO de una fuente/herramienta para el frontend (CAMBIO 1/6).

    El campo que MANDA es `classification` (passive | active): decide en qué MODO
    aparece, leído de la propia clase (no hardcodeado por lista). Así una tool que
    vive en ACTIVE_COLLECTORS pero solo consulta terceros (subfinder, gau, dnsx, gf)
    sale como `passive` y se ubica en el modo pasivo. Agregar una tool = declarar su
    clase con estos atributos; la UI la ubica sola (no se toca la vista)."""
    classification = getattr(c, "classification", "passive")
    return {
        "name": c.name,
        "classification": classification,
        "mode": classification,                    # compat con el front actual
        "category": c.category,                    # passive: categoría de hallazgo (agrupa pasivo)
        "group": getattr(c, "group", ""),          # active: grupo de la UI (agrupa activo)
        "requires_key": getattr(c, "requires_key", None),
        "enabled_by_default": getattr(c, "enabled_by_default", True),  # False = opt-in (off por defecto)
        "available": c.is_available(),
        "target_type": target_type,
        "install_cmd": getattr(c, "install_cmd", "") or None,
        "automated": getattr(c, "automated", False),
        "config_schema": getattr(c, "config_schema", []),
        "target_kind": getattr(c, "target_kind", ""),  # host | ip | url | host_ip | n/a
        # Ficha de ayuda (la usan el modo activo y el badge CLI del pasivo)
        "descripcion": getattr(c, "descripcion", ""),
        "como_funciona": getattr(c, "como_funciona", ""),
        "recomendado_con": getattr(c, "recomendado_con", ""),
        "ejemplo_input": getattr(c, "ejemplo_input", ""),
        "modo": getattr(c, "modo", ""),
        "target_label": getattr(c, "target_label", ""),
        "special": getattr(c, "special", ""),     # tool con panel propio en la UI
    }


def collector_catalog() -> list[dict]:
    """Metadata UNIFICADA para el frontend: todas las fuentes/herramientas con su
    `classification`. El front filtra por classification para armar cada modo."""
    result = [_descriptor(c, "domain") for c in PASSIVE_COLLECTORS]
    result += [_descriptor(c, "social") for c in SOCIAL_COLLECTORS]
    return result

