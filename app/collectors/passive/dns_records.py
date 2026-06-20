"""DNS — resolucion directa de registros publicos (A, AAAA, MX, NS, TXT, CNAME, SOA).

Base de todo el recon. Usa resolvers publicos via dnspython async. Es consulta
de DNS publico — equivalente a lo que hace cualquier cliente de red.
"""
from __future__ import annotations

import dns.asyncresolver
import dns.resolver
import httpx

from app.collectors.base import BaseCollector, FindingData

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


async def resolve_records(domain: str, rtypes: list[str] | None = None) -> dict[str, list[str]]:
    """Devuelve {tipo: [valores]} para los registros que existan."""
    rtypes = rtypes or RECORD_TYPES
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 8.0
    out: dict[str, list[str]] = {}
    for rtype in rtypes:
        try:
            answer = await resolver.resolve(domain, rtype)
            out[rtype] = [r.to_text() for r in answer]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception:
            continue
    return out


class DnsRecordsCollector(BaseCollector):
    name = "dns_records"
    category = "dns"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        records = await resolve_records(domain)
        findings: list[FindingData] = []
        for rtype, values in records.items():
            for value in values:
                findings.append(
                    FindingData(
                        category="dns",
                        source=self.name,
                        severity="info",
                        title=f"{rtype} {domain}",
                        description=f"Registro DNS {rtype} publicado para el dominio.",
                        evidence=f"{rtype} {value}",
                        recommendation=None,
                        fingerprint=f"dns|{rtype}|{value.lower()}",
                    )
                )
        return findings
