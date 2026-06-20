"""Holehe Email — Enumera en qué plataformas está registrado un email.

Usa la librería `holehe` que verifica si un email tiene cuenta en 120+
plataformas usando el mecanismo de "contraseña olvidada" — sin enviar
emails reales al objetivo y sin necesitar login.

Plataformas verificadas incluyen: Instagram, Twitter, GitHub, Adobe,
Spotify, Dropbox, LinkedIn, Netflix, PayPal, Amazon, y muchas más.

Sin API key. Sin costo. 100% pasivo.

Requires: pip install holehe>=1.8
"""
from __future__ import annotations

import importlib
import os
import shutil
import sys

import httpx

from app.collectors.base import BaseCollector, FindingData


def _resolve_exe(name: str) -> str:
    """Ubica el ejecutable de un console-script (holehe/maigret) junto al
    interprete actual (venv/Scripts en Windows, venv/bin en *nix). Si el
    subprocess se lanza por PATH crudo, el venv no suele estar en PATH y falla."""
    d = os.path.dirname(sys.executable)
    for cand in (os.path.join(d, name), os.path.join(d, name + ".exe")):
        if os.path.exists(cand):
            return cand
    return shutil.which(name) or name

# Plataformas de alto valor que elevan la severidad del hallazgo
_HIGH_VALUE = {
    "github", "gitlab", "twitter", "linkedin", "paypal",
    "amazon", "microsoft", "google", "apple", "dropbox",
}


def _check_holehe_available() -> bool:
    try:
        importlib.import_module("holehe")
        return True
    except ImportError:
        return False


def _extract_email(domain: str) -> str | None:
    """Extrae el email del objetivo social.

    Formato esperado de domain: "nombre|handle|ruc|email"
    O bien el campo social_email se pasa directamente como domain.
    """
    parts = domain.split("|")
    # Buscar en todas las partes el que tiene @
    for part in parts:
        part = part.strip()
        if "@" in part and "." in part.split("@")[-1]:
            return part.lower()
    return None


class HolehEmailCollector(BaseCollector):
    """Verifica si un email está registrado en 120+ plataformas."""

    name = "holehe_email"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 2.0  # Espaciado — múltiples requests a múltiples sitios

    @classmethod
    def is_available(cls) -> bool:
        return _check_holehe_available()

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        if not _check_holehe_available():
            return [FindingData(
                category="exposure",
                severity="info",
                title="Holehe no instalado",
                description=(
                    "El collector 'holehe_email' requiere la librería `holehe`. "
                    "Instalar con: `pip install holehe>=1.8` y reiniciar el servidor."
                ),
                evidence="ImportError: holehe",
                source=self.name,
                recommendation="pip install holehe>=1.8",
            )]

        email = _extract_email(domain)
        if not email:
            self._log.info("holehe_email: no hay email en el objetivo '%s'", domain)
            return []

        self._log.info("holehe_email: verificando '%s' via CLI holehe (120+ plataformas)", email)
        # holehe 1.61 no expone una API programatica estable (no hay holehe_search),
        # asi que usamos el CLI instalado en el venv.
        return await self._run_cli(email)

    async def _run_cli(self, email: str) -> list[FindingData]:
        """Corre el CLI holehe. holehe 1.61 NO soporta salida JSON; imprime
        en stdout lineas '[+] sitio' para las plataformas donde el email existe
        (con --only-used). Parseamos eso."""
        import asyncio

        try:
            proc = await asyncio.create_subprocess_exec(
                _resolve_exe("holehe"), email, "--only-used", "--no-color", "--no-clear",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
            except asyncio.TimeoutError:
                proc.kill()
                return []

            findings: list[FindingData] = []
            found: list[str] = []
            for raw in stdout.decode("utf-8", errors="ignore").splitlines():
                line = raw.strip()
                # holehe marca con [+] las plataformas usadas por el email
                if line.startswith("[+]"):
                    # algunas lineas traen extra: "[+] en.gravatar.com / FullName x / url"
                    platform = line[3:].strip().split(" / ")[0].strip()
                    if not platform:
                        continue
                    found.append(platform)
                    severity = "medium" if platform.lower().split(".")[0] in _HIGH_VALUE else "low"
                    findings.append(FindingData(
                        category="exposure",
                        severity=severity,
                        title=f"Email registrado en {platform}",
                        description=f"El email '{email}' tiene una cuenta activa en {platform}.",
                        evidence=f"email:{email}|platform:{platform}",
                        source=self.name,
                        recommendation=(
                            f"El email esta expuesto en {platform}: evaluar riesgo de "
                            "account takeover, phishing dirigido o aparicion en breaches."
                        ),
                    ))

            if found:
                findings.insert(0, FindingData(
                    category="exposure",
                    severity="medium",
                    title=f"Email '{email}' registrado en {len(found)} plataformas",
                    description=(
                        f"El email {email} tiene cuentas activas en {len(found)} plataformas: "
                        + ", ".join(sorted(found))
                    ),
                    evidence=f"email:{email}|platforms_count:{len(found)}",
                    source=self.name,
                    recommendation=(
                        "Un email en muchas plataformas amplia la superficie para phishing y "
                        "credential stuffing. Verificar si aparece en HaveIBeenPwned."
                    ),
                ))
            return findings
        except Exception as exc:
            self._log.warning("holehe_email fallback: %s", exc)
            return []
