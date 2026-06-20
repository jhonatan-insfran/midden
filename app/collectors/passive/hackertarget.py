"""HackerTarget hostsearch — subdominios + IPs. Gratis con limite diario estricto.

Devuelve texto plano 'host,ip' por linea. Si se excede el limite diario,
responde un mensaje de error que detectamos como rate_limited.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, RateLimitError, clean_host


class HackerTargetCollector(BaseCollector):
    name = "hackertarget"
    category = "subdomain"
    rate_limit_seconds = 1.0  # respetar el limite generoso pero finito

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = "https://api.hackertarget.com/hostsearch/"
        text = await self.get(client, url, params={"q": domain}, expect="text")
        if not isinstance(text, str):
            return []

        low = text.lower()
        if "api count exceeded" in low or "error" in low and "," not in text:
            raise RateLimitError("hackertarget: limite diario alcanzado")

        findings: list[FindingData] = []
        seen: set[str] = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or "," not in line:
                continue
            host_raw, _, ip = line.partition(",")
            h = clean_host(host_raw, domain)
            if not h or h in seen:
                continue
            seen.add(h)
            findings.append(FindingData(
                category="subdomain", source=self.name, severity="info",
                title=h,
                description="Subdominio resuelto por HackerTarget hostsearch.",
                evidence=f"{h} -> {ip.strip()}" if ip.strip() else h,
                recommendation="Confirmar que el host es esperado y esta mantenido.",
                fingerprint=f"subdomain|{h}",
            ))
        return findings
