"""RapidDNS — subdominios via su base de DNS pasivo. Parseo de HTML.

Devuelve una tabla HTML de subdominios. Gratis con limite de tasa razonable.
"""
from __future__ import annotations

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, FindingData, clean_host


class RapidDnsCollector(BaseCollector):
    name = "rapiddns"
    category = "subdomain"
    rate_limit_seconds = 1.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = f"https://rapiddns.io/subdomain/{domain}"
        text = await self.get(client, url, params={"full": "1"}, expect="text")
        if not isinstance(text, str):
            return []

        soup = BeautifulSoup(text, "lxml")
        hosts: set[str] = set()
        # Los subdominios estan en la primera columna de la tabla de resultados
        for td in soup.select("table td:first-child"):
            h = clean_host(td.get_text(strip=True), domain)
            if h:
                hosts.add(h)

        return [
            FindingData(
                category="subdomain", source=self.name, severity="info",
                title=h,
                description="Subdominio observado en DNS pasivo (RapidDNS).",
                evidence=h,
                recommendation="Confirmar que el subdominio es legitimo y esta mantenido.",
                fingerprint=f"subdomain|{h}",
            )
            for h in sorted(hosts)
        ]
