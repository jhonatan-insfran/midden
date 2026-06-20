"""RDAP — datos de registro del dominio (sucesor estructurado de WHOIS).

rdap.org enruta a la autoridad correcta y devuelve JSON estandar: fechas de
registro/expiracion, registrar, nameservers, estados.
"""
from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.collectors.base import BaseCollector, FindingData


class RdapCollector(BaseCollector):
    name = "rdap"
    category = "dns"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = f"https://rdap.org/domain/{domain}"
        try:
            data = await self.get(client, url, expect="json")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return []
            raise
        if not isinstance(data, dict):
            return []

        findings: list[FindingData] = []

        # Eventos (registro, expiracion, ultimo cambio)
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        registrar = ""
        for entity in data.get("entities", []) or []:
            if "registrar" in (entity.get("roles") or []):
                # vcard: ['vcard', [['fn', {}, 'text', 'Nombre Registrar'], ...]]
                vcard = entity.get("vcardArray", [None, []])[1]
                for item in vcard:
                    if item and item[0] == "fn":
                        registrar = item[3]
                        break

        expiration = events.get("expiration")
        summary = []
        if registrar:
            summary.append(f"Registrar: {registrar}")
        if events.get("registration"):
            summary.append(f"Registrado: {events['registration'][:10]}")
        if expiration:
            summary.append(f"Expira: {expiration[:10]}")

        findings.append(FindingData(
            category="dns", source=self.name, severity="info",
            title="Datos de registro (RDAP)",
            description="Informacion publica de registro del dominio.",
            evidence=" | ".join(summary) or "RDAP sin eventos legibles",
            recommendation=None,
            fingerprint=f"dns|rdap|{domain}",
        ))

        # Alerta si expira pronto (< 30 dias)
        if expiration:
            try:
                exp_dt = datetime.fromisoformat(expiration.replace("Z", "+00:00"))
                days = (exp_dt - datetime.now(timezone.utc)).days
                if days < 30:
                    findings.append(FindingData(
                        category="dns", source=self.name,
                        severity="high" if days < 7 else "medium",
                        title=f"Dominio expira en {days} dias",
                        description="El registro del dominio esta por vencer.",
                        evidence=f"Expiracion: {expiration[:10]} ({days} dias)",
                        recommendation="Renovar el dominio con anticipacion; un lapso de expiracion permite secuestro.",
                        fingerprint=f"dns|rdap_expiry|{domain}",
                    ))
            except (ValueError, TypeError):
                pass

        return findings
