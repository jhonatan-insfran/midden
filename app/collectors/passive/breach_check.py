"""Breach Check — brechas de datos publicas que afectan al dominio.

Consulta el catalogo publico de Have I Been Pwned (HIBP), que indexa las
brechas de datos conocidas por sitio. El endpoint /breaches NO requiere API
key (solo un User-Agent), a diferencia de la busqueda por email/cuenta.

Si el dominio del objetivo figura como origen de una brecha, es un hallazgo
fuerte y verificable: "su empresa sufrio una filtracion de datos en {fecha},
{N} cuentas expuestas, incluyendo {datos}".

100% pasivo. Sin key. Dato publico de un tercero.
Fuente: https://haveibeenpwned.com/api/v3/breaches

Nota: HIBP solo cataloga brechas notables; para PyMEs sin presencia en grandes
servicios el resultado suele ser vacio (lo cual es una buena señal).
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData

HIBP_BREACHES = "https://haveibeenpwned.com/api/v3/breaches"
# Datos cuya exposicion eleva la severidad a alta
_HIGH_RISK_DATA = {"passwords", "password hints", "security questions and answers",
                   "credit cards", "bank account numbers", "partial credit card data"}


class BreachCheckCollector(BaseCollector):
    name = "breach_check"
    category = "exposure"
    requires_key = None              # endpoint /breaches es publico (sin key)
    rate_limit_seconds = 1.5         # cortesia con HIBP
    request_timeout = 20.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # HIBP exige User-Agent (lo trae el cliente compartido). El filtro por
        # dominio devuelve las brechas donde ESE sitio fue comprometido.
        try:
            data = await self.get(
                client, HIBP_BREACHES, params={"domain": domain}, expect="json",
            )
        except httpx.HTTPStatusError as exc:
            # 404 = sin brechas para el dominio; otros -> propagar para registro
            if exc.response.status_code == 404:
                return []
            raise

        if not isinstance(data, list) or not data:
            return []

        findings: list[FindingData] = []
        for b in data:
            if not isinstance(b, dict):
                continue
            name = b.get("Name", "")
            title = b.get("Title") or name or "Brecha desconocida"
            breach_date = b.get("BreachDate", "?")
            pwn = b.get("PwnCount", 0) or 0
            data_classes = b.get("DataClasses", []) or []
            verified = b.get("IsVerified", False)

            dc_lower = {str(d).lower() for d in data_classes}
            severity = "high" if dc_lower & _HIGH_RISK_DATA else "medium"

            datos = ", ".join(str(d) for d in data_classes) or "no especificados"
            verif_txt = "verificada" if verified else "no verificada"

            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity=severity,
                title=f"Brecha de datos: {title} ({breach_date})",
                description=(
                    f"El dominio figura en la brecha de datos '{title}' ({verif_txt}). "
                    f"Se expusieron {pwn:,} cuentas. Datos comprometidos: {datos}. "
                    "Las credenciales filtradas se usan en ataques de credential stuffing "
                    "y phishing dirigido contra la organizacion."
                ),
                evidence=(
                    f"Brecha: {name}\n"
                    f"Fecha: {breach_date}\n"
                    f"Cuentas expuestas: {pwn:,}\n"
                    f"Datos: {datos}\n"
                    f"Mas info: https://haveibeenpwned.com/PwnedWebsites#{name}"
                ),
                recommendation=(
                    "Forzar el restablecimiento de contraseñas de las cuentas afectadas, "
                    "habilitar 2FA y verificar reuso de credenciales. Confirmar la brecha "
                    "en haveibeenpwned.com."
                ),
                fingerprint=f"exposure|breach|{name or title}|{domain}",
            ))
        return findings
