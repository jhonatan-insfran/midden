"""SecurityTrails — subdominios históricos / DNS pasivo.

PASIVO y de ÍNDICE: consulta la base histórica de DNS de SecurityTrails (free tier) para hallar
subdominios viejos/olvidados (dev/staging/test/vpn/admin) que el DNS "de producción" ya no muestra.
NO resuelve ni toca el objetivo: solo lee el índice. Requiere API key del gestor de tokens; sin
key se auto-desactiva. Si la API falla, carry-forward.

Los subdominios históricos se marcan 'a verificar' (confianza posible): pueden estar caídos hoy.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError
from app.core.recon_hints import sensitive_sub_label

ST_URL = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"
MAX_SUBS = 80


def _hosts(data: dict | None, domain: str) -> list[str]:
    """SecurityTrails devuelve PREFIJOS ('dev', 'www'); arma el host completo."""
    if not isinstance(data, dict):
        return []
    labels = data.get("subdomains") or []
    out: list[str] = []
    seen: set[str] = set()
    for lab in labels:
        lab = (lab or "").strip().lower().strip(".")
        if not lab:
            continue
        h = f"{lab}.{domain}"
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


class SecurityTrailsCollector(BaseCollector):
    name = "securitytrails"
    category = "subdomain"
    classification = "passive"
    requires_key = "securitytrails_api_key"
    rate_limit_seconds = 2.0
    request_timeout = 25.0
    descripcion = ("Subdominios históricos / DNS pasivo desde SecurityTrails (free tier). Halla "
                   "entornos viejos u olvidados (dev/staging/vpn/admin) que el DNS actual no muestra.")
    como_funciona = ("Consulta el índice de subdominios de SecurityTrails para el dominio. No resuelve "
                     "ni toca el objetivo. Marca los de nombre sensible como 'a verificar'.")

    @classmethod
    def is_available(cls) -> bool:
        from app.core.secrets_store import resolve
        return bool(resolve("securitytrails_api_key"))

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        from app.core.secrets_store import resolve
        key = resolve("securitytrails_api_key")
        if not key:
            self._log.info("securitytrails: sin API key — colector omitido.")
            return []
        try:
            data = await self.get(client, ST_URL.format(domain=domain),
                                   params={"children_only": "false"},
                                   headers={"APIKEY": key, "Accept": "application/json"},
                                   expect="json")
        except Exception as exc:
            raise SourceUnavailableError(f"securitytrails: API falló ({exc}) — carry-forward")

        hosts = _hosts(data, domain)
        findings: list[FindingData] = []
        sensitive = 0
        for h in hosts[:MAX_SUBS]:
            lbl = sensitive_sub_label(h, domain)
            if lbl:
                sensitive += 1
                findings.append(FindingData(
                    category="exposure", source=self.name, severity="low",
                    title=f"Subdominio histórico de nombre sensible: {h}  (a verificar)",
                    description=(
                        f"SecurityTrails tiene registrado el subdominio histórico «{h}», cuyo nombre "
                        f"sugiere un entorno interno/olvidado ('{lbl}'). Puede estar caído hoy o seguir "
                        "vivo y sin endurecer. Hallado en el índice histórico de DNS; NO se resolvió ni "
                        "se tocó el host. A VERIFICAR manualmente."
                    ),
                    evidence=f"{h} (DNS histórico SecurityTrails · etiqueta sensible '{lbl}')",
                    recommendation="Verificar si el subdominio sigue activo; si expone algo interno, retirarlo o protegerlo.",
                    fingerprint=f"exposure|forgotten_sub|{h}",
                ))
            else:
                findings.append(FindingData(
                    category="subdomain", source=self.name, severity="info",
                    title=h,
                    description="Subdominio en el histórico de DNS de SecurityTrails (índice; no se tocó el objetivo).",
                    evidence=f"{h} (DNS histórico SecurityTrails)",
                    recommendation="Confirmar que el subdominio es legítimo y, si ya no se usa, retirar su registro DNS.",
                    fingerprint=f"subdomain|{h}",
                ))
        self._log.info("securitytrails: %d subdominio(s) (%d sensibles) en %s",
                       len(hosts), sensitive, domain)
        return findings
