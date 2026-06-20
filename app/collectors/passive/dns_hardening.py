"""DNS Hardening — calidad de la configuración DNS del propio dominio.

Complementa a email_security (que cubre la PRESENCIA de SPF/DMARC) revisando el
ENDURECIMIENTO de la zona, hallazgos que casi cualquier PyME tiene pendientes:

  - DNSSEC ausente  -> respuestas DNS no firmadas (susceptible a envenenamiento).
  - CAA ausente     -> cualquier autoridad certificadora puede emitir certificados.
  - SPF permisivo   -> '+all' (cualquiera puede enviar) o '?all' (neutral) debilitan
                       la proteccion anti-spoofing aunque el registro exista.

100% pasivo: solo consultas DNS de registros públicos del propio dominio.
"""
from __future__ import annotations

import dns.asyncresolver
import dns.resolver
import httpx

from app.collectors.base import BaseCollector, FindingData


async def _resolve_txt(domain: str, rtype: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 8.0
    try:
        ans = await resolver.resolve(domain, rtype)
        return [r.to_text() for r in ans]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


class DnsHardeningCollector(BaseCollector):
    name = "dns_hardening"
    category = "dns"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []

        # --- DNSSEC: ¿la zona está firmada? (tiene DNSKEY) ---
        dnskey = await _resolve_txt(domain, "DNSKEY")
        if not dnskey:
            findings.append(FindingData(
                category="dns", source=self.name, severity="low",
                title="DNSSEC no habilitado",
                description=(
                    "El dominio no tiene DNSSEC: sus respuestas DNS no están firmadas "
                    "criptográficamente, lo que lo hace más susceptible a envenenamiento "
                    "de caché y suplantación de respuestas DNS."
                ),
                evidence="Sin registros DNSKEY publicados",
                recommendation="Habilitar DNSSEC en el proveedor de DNS / registrador del dominio.",
                fingerprint=f"dns|dnssec_missing|{domain}",
            ))

        # --- CAA: ¿restringe qué CA puede emitir certificados? ---
        caa = await _resolve_txt(domain, "CAA")
        if not caa:
            findings.append(FindingData(
                category="dns", source=self.name, severity="low",
                title="Registro CAA ausente",
                description=(
                    "El dominio no publica un registro CAA. Sin CAA, cualquier autoridad "
                    "certificadora puede emitir certificados TLS para su dominio, ampliando "
                    "el riesgo de emisión fraudulenta de certificados."
                ),
                evidence="Sin registros CAA publicados",
                recommendation="Publicar un registro CAA que autorice solo a las CA que realmente usa.",
                fingerprint=f"dns|caa_missing|{domain}",
            ))

        # --- SPF: rigurosidad del mecanismo 'all' ---
        txts = await _resolve_txt(domain, "TXT")
        spf = next((t for t in txts if "v=spf1" in t.lower()), None)
        if spf:
            spf_l = spf.lower()
            if "+all" in spf_l:
                findings.append(FindingData(
                    category="dns", source=self.name, severity="high",
                    title="SPF permisivo (+all)",
                    description=(
                        "El registro SPF termina en '+all', que autoriza a CUALQUIER servidor "
                        "a enviar correo en nombre del dominio. Anula la protección anti-spoofing."
                    ),
                    evidence=spf.strip('"')[:300],
                    recommendation="Cambiar '+all' por '-all' (hardfail) y listar solo los emisores legítimos.",
                    fingerprint=f"dns|spf_all_pass|{domain}",
                ))
            elif "?all" in spf_l:
                findings.append(FindingData(
                    category="dns", source=self.name, severity="medium",
                    title="SPF en modo neutral (?all)",
                    description=(
                        "El SPF termina en '?all' (neutral): no afirma ni niega a los emisores no "
                        "listados, por lo que ofrece poca protección real contra la suplantación."
                    ),
                    evidence=spf.strip('"')[:300],
                    recommendation="Endurecer a '-all' una vez verificados todos los emisores legítimos.",
                    fingerprint=f"dns|spf_neutral|{domain}",
                ))
            elif "~all" not in spf_l and "-all" not in spf_l:
                findings.append(FindingData(
                    category="dns", source=self.name, severity="low",
                    title="SPF sin mecanismo 'all' explícito",
                    description=(
                        "El registro SPF no define un mecanismo 'all' final, lo que deja ambiguo "
                        "el tratamiento de emisores no listados."
                    ),
                    evidence=spf.strip('"')[:300],
                    recommendation="Agregar '-all' al final del registro SPF.",
                    fingerprint=f"dns|spf_no_all|{domain}",
                ))

        return findings
