"""Maigret Username — Búsqueda de username en 3,000+ sitios web.

Integra la librería `maigret` (pip install maigret) de forma programática
usando su API async. Sin API key. Sin costo.

Maigret busca un username en miles de plataformas (Instagram, Twitter,
LinkedIn, TikTok, GitHub, Reddit, Pinterest, etc.) y extrae metadata
disponible de cada perfil encontrado.

Cobertura:
  - Modo rápido (maigret_all_sites=False): top 500 sitios por tráfico (~2 min)
  - Modo completo (maigret_all_sites=True): todos los 3,000+ sitios (~15 min)

Requires: pip install maigret>=0.4.4
"""
from __future__ import annotations

import asyncio
import importlib
import logging
import os
import shutil
import sys

import httpx

from app.collectors.base import BaseCollector, FindingData

logger = logging.getLogger(__name__)


def _resolve_exe(name: str) -> str:
    """Ubica el ejecutable (maigret) junto al interprete del venv; el PATH crudo
    del subprocess no suele incluir venv/Scripts."""
    d = os.path.dirname(sys.executable)
    for cand in (os.path.join(d, name), os.path.join(d, name + ".exe")):
        if os.path.exists(cand):
            return cand
    return shutil.which(name) or name

# Severidades por plataforma de interés especial
_HIGH_VALUE_PLATFORMS = {
    "github", "gitlab", "bitbucket",           # Código fuente
    "linkedin",                                  # Red profesional
    "twitter", "x",                             # Comunicaciones públicas
    "pastebin", "ghostbin", "hastebin",         # Leaks/pastes
    "telegram",                                  # Mensajería
    "keybase",                                   # Claves criptográficas
}


def _check_maigret_available() -> bool:
    """Verifica si maigret está instalado."""
    try:
        importlib.import_module("maigret")
        return True
    except ImportError:
        return False


def _extract_handle(domain: str) -> str:
    parts = domain.split("|")
    return (parts[1].strip() if len(parts) > 1 else parts[0].strip()).lstrip("@")


class MaigretUsernameCollector(BaseCollector):
    """Búsqueda de username en 3,000+ sitios usando la librería Maigret."""

    name = "maigret_username"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 0.0
    # Maigret maneja sus propios timeouts internamente
    request_timeout = None

    # Parámetro de configuración: se inyecta desde ScanLaunch.maigret_all_sites
    # Valor por defecto: modo rápido (top 500)
    _all_sites: bool = False

    @classmethod
    def is_available(cls) -> bool:
        return _check_maigret_available()

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        if not _check_maigret_available():
            self._log.warning(
                "maigret no está instalado. Ejecutar: pip install maigret>=0.4.4"
            )
            return [FindingData(
                category="exposure",
                severity="info",
                title="Maigret no instalado",
                description=(
                    "El collector 'maigret_username' requiere la librería `maigret`. "
                    "Instalar con: `pip install maigret>=0.4.4` y reiniciar el servidor."
                ),
                evidence="ImportError: maigret",
                source=self.name,
                recommendation="pip install maigret>=0.4.4",
            )]

        handle = _extract_handle(domain)
        if not handle:
            self._log.info("maigret_username: no hay handle en '%s'", domain)
            return []

        findings: list[FindingData] = []
        mode_label = "completo (3,000+ sitios)" if self._all_sites else "rápido (top 500 sitios)"
        self._log.info(
            "maigret_username: buscando '@%s' en modo %s", handle, mode_label
        )

        try:
            import maigret
            from maigret.maigret import maigret as maigret_search
            from maigret.result import QueryStatus

            # Cargar la base de datos de sitios
            db = maigret.MaigretDatabase()
            await db.load_from_path(None)  # Carga la base integrada o la descarga

            # Configurar sitios a usar
            if self._all_sites:
                sites = db.sites
            else:
                # Top 500 sitios por tráfico (Maigret los ordena por rank)
                sites = sorted(db.sites, key=lambda s: s.alexa_rank or 999999)[:500]

            # Ejecutar búsqueda programática
            results = await maigret_search(
                username=handle,
                site_dict={s.name: s for s in sites},
                timeout=15,
                retries=1,
                proxy=None,
                logger=logger,
                print_found_only=True,
            )

        except Exception as exc:
            self._log.warning("maigret_username: error durante la búsqueda: %s", exc)
            # Intentar fallback con subprocess si la API programática falla
            return await self._subprocess_fallback(handle)

        if not results:
            return findings

        # Procesar resultados
        found_platforms: list[str] = []
        for site_name, result in results.items():
            try:
                from maigret.result import QueryStatus
                if result.status == QueryStatus.CLAIMED:
                    found_platforms.append(site_name)
                    url = result.site.url.format(username=handle) if result.site else ""
                    site_lower = site_name.lower()

                    severity = "medium" if any(p in site_lower for p in _HIGH_VALUE_PLATFORMS) else "info"

                    findings.append(FindingData(
                        category="exposure",
                        severity=severity,
                        title=f"Perfil encontrado en {site_name}",
                        description=(
                            f"El username @{handle} tiene cuenta activa en {site_name}.\n"
                            f"URL: {url}"
                        ),
                        evidence=f"username:{handle}|platform:{site_name}|url:{url}",
                        source=self.name,
                        recommendation=(
                            f"Revisar el perfil en {site_name} para detectar información sensible "
                            f"expuesta (email, teléfono, links a dominios propios)."
                            if severity == "medium"
                            else f"Perfil público encontrado en {site_name}."
                        ),
                    ))
            except Exception:
                continue

        # Hallazgo resumen de todas las plataformas
        if found_platforms:
            findings.insert(0, FindingData(
                category="exposure",
                severity="info",
                title=f"Username '@{handle}' encontrado en {len(found_platforms)} plataformas",
                description=(
                    f"Búsqueda Maigret ({mode_label}) encontró el username "
                    f"@{handle} activo en {len(found_platforms)} plataformas:\n\n"
                    + ", ".join(sorted(found_platforms))
                ),
                evidence=f"username:{handle}|platforms_count:{len(found_platforms)}",
                source=self.name,
                recommendation=(
                    "Revisar cada plataforma en busca de información sensible: "
                    "email personal, teléfono, dominio propio, datos de localización."
                ),
            ))

        self._log.info(
            "maigret_username: '%s' encontrado en %d/%d plataformas",
            handle, len(found_platforms), len(results) if results else 0,
        )
        return findings

    async def _subprocess_fallback(self, handle: str) -> list[FindingData]:
        """Fallback via CLI maigret. maigret 0.6.1 imprime en stdout lineas
        '[+] Sitio: URL' por cada cuenta encontrada (con --no-progressbar)."""
        import asyncio
        import re as _re

        try:
            cmd = [
                _resolve_exe("maigret"), handle,
                "--timeout", "15", "--retries", "1",
                "--no-color", "--no-progressbar",
            ]
            if not self._all_sites:
                cmd += ["--top-sites", "500"]

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=900 if self._all_sites else 360
                )
            except asyncio.TimeoutError:
                proc.kill()
                return []

            findings: list[FindingData] = []
            found: list[str] = []
            for raw in stdout.decode("utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line.startswith("[+]"):
                    continue
                # Un hit real es "[+] Sitio: https://...". Exigir la URL descarta
                # las lineas informativas de maigret (DB auto-update, etc.) que
                # tambien empiezan con [+].
                m = _re.match(r"(.+?):\s*(https?://\S+)", line[3:].strip())
                if not m:
                    continue
                site, url = m.group(1).strip(), m.group(2).strip()
                found.append(site)
                severity = "medium" if any(p in site.lower() for p in _HIGH_VALUE_PLATFORMS) else "info"
                findings.append(FindingData(
                    category="exposure",
                    severity=severity,
                    title=f"Perfil encontrado en {site}",
                    description=f"El username @{handle} tiene cuenta en {site}."
                                + (f"\nURL: {url}" if url else ""),
                    evidence=f"username:{handle}|platform:{site}|url:{url}",
                    source=self.name,
                ))

            if found:
                findings.insert(0, FindingData(
                    category="exposure",
                    severity="info",
                    title=f"Username '@{handle}' encontrado en {len(found)} plataformas",
                    description=f"Maigret encontro @{handle} en {len(found)} plataformas: "
                                + ", ".join(sorted(found)),
                    evidence=f"username:{handle}|platforms_count:{len(found)}",
                    source=self.name,
                    recommendation=(
                        "Revisar cada perfil por informacion sensible: email/telefono "
                        "personal, dominio propio, datos de localizacion."
                    ),
                ))
            return findings

        except Exception as exc:
            self._log.warning("maigret_username fallback: %s", exc)
            return []
