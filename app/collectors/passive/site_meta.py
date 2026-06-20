"""Site Meta — captura titulo, meta description, OG, encabezados y senales de
e-commerce de la homepage del objetivo.

Objetivo: persistir las senales de contenido del sitio (que el HTML ya expone)
como un hallazgo, para que el clasificador de sector/tipo (site_classifier) razone
sobre ellas sin nuevas peticiones de red en el momento de clasificar (ni en vivo
ni en el backfill).

El parseo HTML->senales vive en app.core.site_classifier.extract_site_signals
(compartido con el pipeline de descubrimiento).

100% pasivo: una sola GET a la homepage publica (cacheada por http_cache, igual
que cualquier navegador). No interactua con sistemas internos.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.core.site_classifier import extract_site_signals


class SiteMetaCollector(BaseCollector):
    name = "site_meta"
    category = "tech"
    requires_key = None
    request_timeout = 15.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        html = ""
        for url in (f"https://{domain}", f"http://{domain}"):
            try:
                text = await self.get(client, url, expect="text")
            except Exception:
                continue
            if isinstance(text, str) and text.strip():
                html = text
                break
        if not html:
            return []

        sig = extract_site_signals(html, domain)

        # Evidencia estructurada (una clave por linea) — la consume signals_from_findings
        evidence = "\n".join([
            f"title={sig.get('title', '')[:300]}",
            f"meta={sig.get('meta', '')[:400]}",
            f"keywords={sig.get('keywords', '')[:300]}",
            f"og={sig.get('og', '')[:400]}",
            f"headings={sig.get('headings', '')[:400]}",
            f"ecommerce={'si' if sig.get('ecommerce') else 'no'}",
            f"body={sig.get('body', '')}",
        ])

        title = sig.get("title", "")
        return [FindingData(
            category="tech",
            source=self.name,
            severity="info",
            title=f"Metadatos del sitio: {(title[:80] or domain)}",
            description=(
                "Titulo, descripcion, OG y encabezados publicos de la homepage. "
                "Se usan para clasificar el sector y el tipo de sitio (no es un riesgo)."
            ),
            evidence=evidence,
            recommendation=None,
            fingerprint=f"tech|site_meta|{domain}",
        )]
