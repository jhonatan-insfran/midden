"""RUC Paraguay — Consulta al registro público de contribuyentes (DNIT/ex-SET).

Usa la API REST gratuita de TuRuc.com.py, que procesa los datos públicos
de la DNIT (Dirección Nacional de Ingresos Tributarios de Paraguay).

Sin API key. Sin registro. Responde JSON. Dato público del Estado.

Hallazgos típicos:
  - Razón social distinta al nombre comercial
  - Domicilio fiscal = casa particular
  - Actividad declarada distinta al servicio ofrecido
  - Estado inactivo (contribuyente suspendido)
"""
from __future__ import annotations

import re

import httpx

from app.collectors.base import BaseCollector, FindingData

# API pública de TuRuc.com.py — procesa datos DNIT Paraguay
TURUC_API = "https://turuc.com.py/api/contribuyente/{ruc}"

# Alternativa oficial (scraping HTML del portal DNIT) — fallback
DNIT_URL = "https://www.dnit.gov.py/web/portal-institucional/consulta-ruc"

# Solo dígitos y guion opcional al final (formato RUC PY: 123456-7 o 1234567)
_RUC_RE = re.compile(r"^\d{5,8}-?\d?$")


def _extract_ruc(domain: str) -> str | None:
    """Extrae el RUC de la cadena `domain` del objetivo social.

    El scanner pasa el objetivo como "nombre|handle|ruc" cuando es social.
    Si no hay separador, intenta interpretar domain directamente como RUC.
    """
    parts = domain.split("|")
    ruc_raw = parts[2].strip() if len(parts) > 2 else parts[0].strip()
    # Quitar guiones y espacios para normalizar
    ruc_clean = re.sub(r"[^0-9]", "", ruc_raw)
    return ruc_clean if ruc_clean and len(ruc_clean) >= 5 else None


class RucPyCollector(BaseCollector):
    """Consulta el RUC de Paraguay via TuRuc API (datos DNIT públicos)."""

    name = "ruc_py"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 1.0   # Cortesía — una sola consulta por objetivo

    @classmethod
    def is_available(cls) -> bool:
        return True  # Sin key, siempre disponible

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        ruc = _extract_ruc(domain)
        if not ruc:
            self._log.info("ruc_py: no se encontró RUC en el objetivo '%s'", domain)
            return []

        findings: list[FindingData] = []

        try:
            url = TURUC_API.format(ruc=ruc)
            data = await self.get(client, url, expect="json", max_retries=2)
        except Exception as exc:
            self._log.warning("ruc_py: error consultando TuRuc API: %s", exc)
            # Fallback: retornar hallazgo informativo de que existe un RUC
            return [FindingData(
                category="exposure",
                severity="info",
                title=f"RUC {ruc} — consulta manual requerida",
                description=(
                    "No se pudo consultar automáticamente el RUC. "
                    "Verificar manualmente en: https://www.dnit.gov.py"
                ),
                evidence=f"RUC: {ruc}",
                source=self.name,
                recommendation="Consultar el portal DNIT manualmente para obtener la razón social y domicilio fiscal.",
            )]

        # Parsear respuesta JSON de TuRuc
        # Estructura esperada: {"ruc": "...", "razon_social": "...", "estado": "...",
        #                       "actividad": "...", "domicilio": "...", ...}
        if not isinstance(data, dict):
            return []

        razon_social = data.get("razon_social") or data.get("nombre") or data.get("name") or "Desconocido"
        estado = data.get("estado") or data.get("status") or "Desconocido"
        actividad = data.get("actividad") or data.get("actividad_economica") or ""
        domicilio = data.get("domicilio") or data.get("direccion") or ""
        tipo = data.get("tipo") or data.get("tipo_contribuyente") or ""  # Física / Jurídica

        # --- Hallazgo principal: identidad fiscal ---
        desc_parts = [f"Razón Social: {razon_social}"]
        if tipo:
            desc_parts.append(f"Tipo: {tipo}")
        if actividad:
            desc_parts.append(f"Actividad declarada: {actividad}")
        if domicilio:
            desc_parts.append(f"Domicilio fiscal: {domicilio}")
        desc_parts.append(f"Estado DNIT: {estado}")

        findings.append(FindingData(
            category="exposure",
            severity="info",
            title=f"Entidad fiscal: {razon_social}",
            description="\n".join(desc_parts),
            evidence=f"RUC: {ruc} — Fuente: TuRuc.com.py / DNIT Paraguay",
            source=self.name,
            recommendation=(
                "Verificar que la razón social y la actividad declarada coinciden con "
                "el servicio ofrecido. Una discrepancia puede ser señal de riesgo."
            ),
        ))

        # --- Alerta: estado inactivo ---
        if estado and "inact" in estado.lower():
            findings.append(FindingData(
                category="exposure",
                severity="medium",
                title=f"RUC inactivo o suspendido: {ruc}",
                description=(
                    f"El contribuyente '{razon_social}' figura como {estado} en la DNIT. "
                    "Un RUC inactivo puede indicar que la empresa no está habilitada para operar legalmente."
                ),
                evidence=f"Estado DNIT: {estado} — RUC: {ruc}",
                source=self.name,
                recommendation=(
                    "Solicitar al cliente documentación que certifique su estado fiscal actual. "
                    "Un RUC inactivo puede representar riesgo de fraude o incumplimiento tributario."
                ),
            ))

        # --- Alerta: persona física operando como empresa ---
        if tipo and "fisica" in tipo.lower():
            findings.append(FindingData(
                category="exposure",
                severity="low",
                title="Persona física registrada (no empresa jurídica)",
                description=(
                    f"El RUC {ruc} corresponde a una persona física ({razon_social}), "
                    "no a una empresa jurídica. El servicio podría ser prestado a título personal."
                ),
                evidence=f"Tipo de contribuyente: {tipo}",
                source=self.name,
                recommendation=(
                    "Considerar si el cliente opera como persona física o empresa. "
                    "Esto afecta la estructura legal del contrato de auditoría."
                ),
            ))

        self._log.info(
            "ruc_py: %d hallazgos para RUC %s (%s)", len(findings), ruc, razon_social
        )
        return findings
