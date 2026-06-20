"""URLScan.io (búsqueda) — índice de lo que OTROS ya escanearon del dominio.

PASIVO y de ÍNDICE: consulta la API de búsqueda pública de urlscan.io (su base de escaneos
previos) para extraer subdominios, páginas vistas y servidor/tecnología. NO hace fetch del sitio
del objetivo: solo lee el índice de urlscan. La API key (free) es OPCIONAL y solo da más cuota.
Si la API falla, carry-forward (no rompe el scan).

OJO: distinto del colector `urlscan` clásico, que SÍ toca la home del objetivo. Este es 100% índice.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError
from app.core.recon_hints import sensitive_sub_label

SEARCH_URL = "https://urlscan.io/api/v1/search/"
MAX_SUBS = 60
MAX_PAGES = 8


class UrlscanSearchCollector(BaseCollector):
    name = "urlscan_search"
    category = "subdomain"
    classification = "passive"
    requires_key = None                 # gratis; la key solo sube la cuota
    rate_limit_seconds = 3.0
    request_timeout = 25.0
    descripcion = ("Lee el índice de escaneos previos de urlscan.io para el dominio: subdominios, "
                   "páginas y servidor/tecnología vistos por otros. NO toca el sitio del objetivo.")
    como_funciona = ("Consulta la API de búsqueda de urlscan.io (q=domain:<dominio>) y extrae lo que "
                     "ya está indexado. Marca subdominios de nombre sensible como 'a verificar'.")

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        from app.core.secrets_store import resolve
        key = resolve("urlscan_api_key")
        headers = {"API-Key": key} if key else {}
        try:
            data = await self.get(client, SEARCH_URL,
                                   params={"q": f"domain:{domain}", "size": 100},
                                   headers=headers, expect="json")
        except Exception as exc:
            raise SourceUnavailableError(f"urlscan_search: API falló ({exc}) — carry-forward")

        results = data.get("results", []) if isinstance(data, dict) else []
        subs: set[str] = set()
        pages: set[str] = set()
        servers: set[str] = set()
        for r in results:
            if not isinstance(r, dict):
                continue
            page = r.get("page") or {}
            task = r.get("task") or {}
            for h in (page.get("domain"), task.get("domain"), page.get("apexDomain")):
                h = (h or "").strip().lower().rstrip(".")
                if h and h != domain and h.endswith("." + domain):
                    subs.add(h)
            u = page.get("url") or task.get("url")
            if isinstance(u, str) and domain in u:
                pages.add(u)
            srv = page.get("server")
            if isinstance(srv, str) and srv.strip():
                servers.add(srv.strip())

        findings: list[FindingData] = []
        for h in sorted(subs)[:MAX_SUBS]:
            lbl = sensitive_sub_label(h, domain)
            if lbl:
                findings.append(FindingData(
                    category="exposure", source=self.name, severity="low",
                    title=f"Subdominio de nombre sensible visto por urlscan.io: {h}  (a verificar)",
                    description=(
                        f"urlscan.io tiene indexado el subdominio «{h}», cuyo nombre sugiere un entorno "
                        f"interno/olvidado ('{lbl}'): dev/staging/admin/vpn suelen exponer paneles o "
                        "servicios sin endurecer. Hallado en el índice de urlscan; NO se accedió al host. "
                        "A VERIFICAR manualmente si sigue activo y qué expone."
                    ),
                    evidence=f"{h} (índice urlscan.io · etiqueta sensible '{lbl}')",
                    recommendation="Verificar si el subdominio sigue vivo; si expone algo interno, retirarlo o protegerlo.",
                    fingerprint=f"exposure|forgotten_sub|{h}",
                ))
            else:
                findings.append(FindingData(
                    category="subdomain", source=self.name, severity="info",
                    title=h,
                    description="Subdominio visto en escaneos previos indexados por urlscan.io (no se tocó el objetivo).",
                    evidence=f"{h} (índice urlscan.io)",
                    recommendation="Confirmar que el subdominio es legítimo y está mantenido.",
                    fingerprint=f"subdomain|{h}",
                ))

        if pages:
            sample = sorted(pages)[:MAX_PAGES]
            extra = f" (+{len(pages) - len(sample)} más)" if len(pages) > len(sample) else ""
            findings.append(FindingData(
                category="infra", source=self.name, severity="info",
                title=f"Páginas del dominio indexadas por urlscan.io: {len(pages)}",
                description="URLs del objetivo que urlscan.io ya tenía escaneadas (índice público; no se accedió al sitio).",
                evidence=" ; ".join(sample) + extra,
                recommendation="Revisar que ninguna URL exponga datos o paneles que no deberían ser públicos.",
                fingerprint=f"infra|urlscan_pages|{domain}",
            ))
        if servers:
            srvs = sorted(servers)
            findings.append(FindingData(
                category="tech", source=self.name, severity="info",
                title=f"Servidor/tecnología visto por urlscan.io: {', '.join(srvs[:5])}",
                description="Cabecera Server/tecnología que urlscan.io observó en escaneos previos (índice; no se tocó el objetivo).",
                evidence=", ".join(srvs[:8]),
                recommendation="Mantener actualizado el servidor y evitar revelar versiones en las cabeceras.",
                fingerprint=f"tech|urlscan_server|{domain}",
            ))
        self._log.info("urlscan_search: %d sub / %d pág / %d srv en %s",
                       len(subs), len(pages), len(servers), domain)
        return findings
