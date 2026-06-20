"""Interfaz comun de los collectors OSINT + helpers HTTP compartidos.

Un collector recibe un dominio y devuelve una lista de FindingData normalizados.
Toda la logica de red robusta (retry con backoff, rate-limit por host,
manejo de 429) vive aca para que cada collector sea minimo y declarativo.

Patron portado del Crawler (scrapers/base.py + el retry/circuit-breaker de
reddit_scraper.py), generalizado a cualquier fuente OSINT.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar

import httpx

from app.core import http_cache
from config import settings

logger = logging.getLogger(__name__)


# Categorias validas de hallazgo (coinciden con el schema XML del spec)
# "infra" = infraestructura: IPs, duenos/ASN y dominios que comparten certificado.
CATEGORIES = {"subdomain", "dns", "email", "exposure", "tech", "archive", "infra", "brand", "contact"}
SEVERITIES = {"info", "low", "medium", "high"}


@dataclass
class FindingData:
    """Hallazgo normalizado que devuelve un collector. El scanner lo convierte
    en una fila Finding aplicando el diff (first_seen/last_seen/status)."""
    category: str
    title: str
    source: str
    severity: str = "info"
    description: str | None = None
    evidence: str | None = None
    recommendation: str | None = None
    # Si el collector no provee fingerprint, se deriva de category+source+evidence
    fingerprint: str | None = None
    # Datos SENSIBLES solo-operador (contraseña, URL del leak, origen, correo): se ven en
    # la app (esta vista) y NUNCA en reportes descargables (teaser/informe). Los generadores
    # de reporte no leen este campo: seguro por construcción.
    sensitive: dict | None = None

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"categoria invalida: {self.category}")
        if self.severity not in SEVERITIES:
            self.severity = "info"
        if not self.fingerprint:
            basis = f"{self.category}|{self.source}|{(self.evidence or self.title).lower().strip()}"
            self.fingerprint = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24]


class RateLimitError(Exception):
    """La fuente devolvio 429 / indico limite alcanzado."""


class SourceUnavailableError(Exception):
    """La fuente se intento pero no entrego datos utilizables: el objetivo esta caido,
    devolvio cuerpo vacio, o un dataset no respondio. NO es un bug nuestro NI una
    resolucion confirmable. El scanner lo marca 'no_data' (no 'error' rojo ni 'ok'):
    asi ok_collectors_of_scan NO lo cuenta como verificado y el carry-over conserva los
    hallazgos previos en vez de borrarlos como si se hubieran 'arreglado'."""


class BaseCollector(ABC):
    """Heredar y definir `name`, `category`, e implementar `collect()`.

    `rate_limit_seconds` espacia las requests de ESTE collector (algunas
    fuentes como hackertarget tienen limite diario estricto).
    """
    name: ClassVar[str] = ""
    category: ClassVar[str] = "info"
    # PASSIVE = no abre conexión a la infraestructura del objetivo (solo datasets de
    # terceros / DNS público, o una lectura única del front-door equivalente a una
    # visita de navegador). ACTIVE = enumera/escanea/crawl/fuzz/puertos/vuln sobre el
    # objetivo. Decide en qué MODO de la UI aparece. (CAMBIO 1: clasificación central.)
    classification: ClassVar[str] = "passive"
    # Requiere API key? (nombre del atributo en settings, o None si es libre)
    requires_key: ClassVar[str | None] = None
    # ¿Entra en el set de scan POR DEFECTO? False = OPT-IN: queda fuera del scan por
    # defecto (no ensucia con errores), pero el usuario puede seleccionarlo a mano. Se usa
    # para fuentes gateadas por plan pago (ej. gitlab_secrets requiere GitLab Advanced Search).
    enabled_by_default: ClassVar[bool] = True
    # Pausa minima entre requests internas del collector
    rate_limit_seconds: ClassVar[float] = 0.0
    # Reintentos por defecto y parametros de backoff (override por collector)
    max_retries: ClassVar[int] = 3
    retry_backoff_start: ClassVar[float] = 4.0
    retry_backoff_cap: ClassVar[float] = 30.0
    # Timeout por request en segundos; None = usa el del cliente compartido
    request_timeout: ClassVar[float | None] = None
    # Cachear en disco las respuestas 2xx de este collector (mitiga rate-limit en
    # rescans). Override a False en collectors cuya respuesta no conviene cachear.
    use_cache: ClassVar[bool] = True

    def __init__(self) -> None:
        self._log = logging.getLogger(f"collector.{self.name}")
        # El scanner lo pone en True para forzar un rescan sin tocar el cache.
        self._bypass_cache = False

    # --- Cada collector implementa esto ---
    @abstractmethod
    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        """Consulta la fuente publica y devuelve hallazgos normalizados."""

    # --- Disponibilidad: se auto-desactiva si le falta su API key ---
    @classmethod
    def is_available(cls) -> bool:
        if cls.requires_key is None:
            return True
        # El token se gestiona desde la UI (store local) con fallback al .env.
        from app.core.secrets_store import resolve   # import local: evita ciclos
        return bool(resolve(cls.requires_key))

    # --- Helper HTTP robusto compartido ---
    # Codigos que justifican reintentar: rate limit + errores de gateway/servidor
    # (crt.sh y otras fuentes publicas tiran 502/503/504 muy seguido).
    _RETRY_STATUS: ClassVar[set[int]] = {429, 500, 502, 503, 504, 520, 521, 522, 523, 524}

    async def get(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict | None = None,
        headers: dict | None = None,
        max_retries: int | None = None,
        expect: str = "auto",  # auto | json | text
    ):
        """GET con retry exponencial. Reintenta en errores de transporte, 429 y
        5xx (gateway/servidor). `max_retries` por defecto toma el del collector.
        """
        retries = max_retries if max_retries is not None else self.max_retries
        backoff = self.retry_backoff_start
        cap = self.retry_backoff_cap
        last_exc: Exception | None = None

        # --- Cache en disco (respuestas 2xx) ---
        cache_enabled = self.use_cache and not self._bypass_cache
        if cache_enabled:
            hit = http_cache.get_cached(url, params)
            if hit is not None:
                self._log.debug("cache hit: %s", url)
                body = hit.get("body", "")
                ctype = hit.get("content_type", "")
                if expect == "json" or (expect == "auto" and "json" in ctype):
                    try:
                        return json.loads(body)
                    except Exception:
                        pass  # cache corrupto: caer al fetch normal
                else:
                    return body

        for attempt in range(1, retries + 1):
            if self.rate_limit_seconds and attempt == 1:
                await asyncio.sleep(self.rate_limit_seconds)
            try:
                kwargs = {"params": params, "headers": headers}
                if self.request_timeout is not None:
                    kwargs["timeout"] = self.request_timeout
                r = await client.get(url, **kwargs)
            except (httpx.HTTPError, httpx.TimeoutException) as exc:
                last_exc = exc
                self._log.debug("intento %d/%d error transporte: %s", attempt, retries, exc)
                if attempt < retries:
                    await asyncio.sleep(backoff)
                    backoff = min(backoff * 2, cap)
                continue

            if r.status_code in self._RETRY_STATUS:
                retry_after = r.headers.get("Retry-After")
                wait = float(retry_after) if (retry_after and retry_after.isdigit()) else backoff
                wait = min(wait, cap)
                if attempt < retries:
                    self._log.warning(
                        "%s HTTP %d en %s — reintento %d/%d en %.0fs",
                        self.name, r.status_code, url, attempt, retries, wait,
                    )
                    await asyncio.sleep(wait)
                    backoff = min(backoff * 2, cap)
                    continue
                # Agotados los reintentos
                if r.status_code == 429:
                    raise RateLimitError(f"{self.name}: 429 tras {retries} intentos")
                r.raise_for_status()

            r.raise_for_status()
            ctype = r.headers.get("content-type", "")
            if cache_enabled:
                http_cache.set_cached(
                    url, params, status=r.status_code,
                    content_type=ctype, body=r.text,
                )
            if expect == "json" or (expect == "auto" and "json" in ctype):
                return r.json()
            return r.text

        raise last_exc or httpx.HTTPError(f"{self.name}: fallo tras {retries} intentos")


# --- Utilidades de normalizacion compartidas ---

_HOST_RE = re.compile(r"^[a-z0-9.*_-]+$")
# FQDN valido (con TLD): para validar hosts "ajenos" hallados en certificados
_FQDN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def clean_host(host: str, base_domain: str) -> str | None:
    """Normaliza un hostname devuelto por una fuente. Descarta wildcards,
    duplicados de mayusculas, y hosts que no pertenecen al dominio base."""
    if not host:
        return None
    host = host.strip().lower().rstrip(".")
    host = host.lstrip("*.")  # crt.sh devuelve *.ejemplo.com
    if not host or not _HOST_RE.match(host):
        return None
    if not is_under(host, base_domain):
        return None
    return host


def normalize_cert_name(raw: str) -> str | None:
    """Normaliza un nombre DNS de certificado (SAN/CN). A diferencia de
    clean_host, NO exige que pertenezca al dominio base: sirve para detectar
    dominios *ajenos* que comparten certificado con el objetivo (pivote)."""
    if not raw:
        return None
    host = raw.strip().lower().rstrip(".").lstrip("*.")
    if not host or not _FQDN_RE.match(host):
        return None
    return host


def is_under(host: str, base_domain: str) -> bool:
    """True si host es el dominio base o un subdominio suyo."""
    return host == base_domain or host.endswith("." + base_domain)
