"""crt.sh — subdominios via transparencia de certificados (Certificate Transparency).

Fuente publica clave del recon de subdominios. Cada certificado emitido para el
dominio queda registrado en logs CT publicos; crt.sh los indexa y expone en JSON.
"""
from __future__ import annotations

import httpx

from app.collectors.base import (
    BaseCollector,
    FindingData,
    is_under,
    normalize_cert_name,
)

# Certificados con muchisimos nombres suelen ser certs multi-tenant de CDN
# (Cloudflare, etc.) que mezclan clientes sin relacion: ignorar para el pivote.
SHARED_CERT_SAN_CAP = 40


class CrtShCollector(BaseCollector):
    name = "crt_sh"
    category = "subdomain"
    # crt.sh es notoriamente inestable (502/503 constantes). Reintenta mucho,
    # con backoff corto para no tardar demasiado: ~2s,4s,8s y luego 8s fijo.
    max_retries = 25
    retry_backoff_start = 2.0
    retry_backoff_cap = 8.0
    request_timeout = 45.0  # crt.sh es lento incluso cuando responde

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = "https://crt.sh/"
        params = {"q": f"%.{domain}", "output": "json"}
        data = await self.get(client, url, params=params, expect="json")
        if not isinstance(data, list):
            return []

        subs: set[str] = set()       # subdominios del objetivo
        foreign: set[str] = set()    # dominios AJENOS que comparten certificado
        for entry in data:
            # name_value trae todos los nombres del cert separados por newline
            names: set[str] = set()
            for raw in (entry.get("name_value", "") or "").split("\n"):
                n = normalize_cert_name(raw)
                if n:
                    names.add(n)
            cn = normalize_cert_name(entry.get("common_name", "") or "")
            if cn:
                names.add(cn)

            own = {n for n in names if is_under(n, domain)}
            subs |= own
            # Solo consideramos "comparten cert" si NO es un cert gigante de CDN
            if len(names) <= SHARED_CERT_SAN_CAP:
                foreign |= (names - own)

        findings = [
            FindingData(
                category="subdomain",
                source=self.name,
                severity="info",
                title=h,
                description="Subdominio observado en Certificate Transparency logs.",
                evidence=h,
                recommendation=(
                    "Verificar que el subdominio sea esperado y este bajo gestion. "
                    "Subdominios olvidados son superficie de ataque."
                ),
                fingerprint=f"subdomain|{h}",
            )
            for h in sorted(subs)
        ]
        findings += [_shared_cert_finding(self.name, h) for h in sorted(foreign)]
        return findings


def _shared_cert_finding(source: str, host: str) -> FindingData:
    """Hallazgo de pivote: un host ajeno que aparece en un certificado junto
    al dominio objetivo (suele indicar infraestructura/proveedor compartido)."""
    return FindingData(
        category="infra",
        source=source,
        severity="medium",
        title=f"Comparte certificado TLS: {host}",
        description=(
            "Este host aparece en un certificado TLS junto con el dominio objetivo. "
            "Suele indicar infraestructura compartida o gestionada por el mismo "
            "operador (mismo servidor/proxy, proveedor de hosting o equipo de TI). "
            "Es un pivote: un activo relacionado que no surge del DNS del objetivo."
        ),
        evidence=host,
        recommendation=(
            "Verificar si el host pertenece al cliente o a un tercero (proveedor/hosting). "
            "Si es del cliente, sumarlo al alcance; si es de un tercero, evaluar el riesgo "
            "de la relacion (un compromiso del proveedor afecta al cliente)."
        ),
        fingerprint=f"infra|shared_cert|{host}",
    )
