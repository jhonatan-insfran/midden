"""certspotter — subdominios via Certificate Transparency (fuente complementaria a crt.sh).

API gratuita de SSLMate. Cubre certificados que a veces crt.sh no tiene indexados aun.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, is_under, normalize_cert_name
from app.collectors.passive.crt_sh import SHARED_CERT_SAN_CAP, _shared_cert_finding


class CertSpotterCollector(BaseCollector):
    name = "certspotter"
    category = "subdomain"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = "https://api.certspotter.com/v1/issuances"
        params = {
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
        data = await self.get(client, url, params=params, expect="json")
        if not isinstance(data, list):
            return []

        subs: set[str] = set()
        foreign: set[str] = set()
        for cert in data:
            names = {
                n for raw in (cert.get("dns_names", []) or [])
                if (n := normalize_cert_name(raw))
            }
            own = {n for n in names if is_under(n, domain)}
            subs |= own
            if len(names) <= SHARED_CERT_SAN_CAP:
                foreign |= (names - own)

        findings = [
            FindingData(
                category="subdomain",
                source=self.name,
                severity="info",
                title=h,
                description="Subdominio observado en Certificate Transparency (certspotter).",
                evidence=h,
                recommendation="Confirmar que el subdominio es legitimo y esta mantenido.",
                fingerprint=f"subdomain|{h}",
            )
            for h in sorted(subs)
        ]
        findings += [_shared_cert_finding(self.name, h) for h in sorted(foreign)]
        return findings
