"""Archivos publicos estandar: robots.txt, sitemap.xml, /.well-known/security.txt.

Son archivos publicos que cualquier navegador o buscador solicita. Solo se
piden ESTOS archivos estandar (nada de fuzzing de rutas). Aportan rutas
declaradas y el contacto de seguridad del dominio.
"""
from __future__ import annotations

import re

import httpx

from app.collectors.base import BaseCollector, FindingData


class WellKnownCollector(BaseCollector):
    name = "well_known"
    category = "exposure"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []

        # robots.txt — rutas declaradas (a veces revelan paneles "ocultos")
        robots = await self._try_fetch(client, f"https://{domain}/robots.txt")
        if robots:
            disallows = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", robots)
            sitemaps = re.findall(r"(?im)^\s*Sitemap:\s*(\S+)", robots)
            for path in sorted(set(disallows)):
                if path in ("/", ""):
                    continue
                findings.append(FindingData(
                    category="exposure", source=self.name, severity="info",
                    title=f"Ruta en robots.txt: {path}",
                    description="Ruta declarada como Disallow en robots.txt (publicamente visible).",
                    evidence=f"Disallow: {path}",
                    recommendation="robots.txt no protege; revisar que estas rutas no expongan paneles sensibles.",
                    fingerprint=f"exposure|robots|{path}",
                ))
            for sm in sorted(set(sitemaps)):
                findings.append(FindingData(
                    category="exposure", source=self.name, severity="info",
                    title="Sitemap declarado",
                    description="Sitemap referenciado en robots.txt.",
                    evidence=sm,
                    recommendation=None,
                    fingerprint=f"exposure|sitemap_ref|{sm}",
                ))

        # security.txt — contacto de seguridad (buena practica si existe)
        for sec_url in (
            f"https://{domain}/.well-known/security.txt",
            f"https://{domain}/security.txt",
        ):
            sec = await self._try_fetch(client, sec_url)
            if sec and ("contact:" in sec.lower() or "policy:" in sec.lower()):
                findings.append(FindingData(
                    category="exposure", source=self.name, severity="info",
                    title="security.txt presente",
                    description="El dominio publica un canal de contacto de seguridad.",
                    evidence=sec_url,
                    recommendation="Buena practica; verificar que el contacto este vigente.",
                    fingerprint=f"exposure|securitytxt|{domain}",
                ))
                break

        return findings

    async def _try_fetch(self, client: httpx.AsyncClient, url: str) -> str | None:
        try:
            r = await client.get(url, timeout=10)
            if r.status_code == 200 and len(r.text) < 200_000:
                return r.text
        except httpx.HTTPError:
            return None
        return None
