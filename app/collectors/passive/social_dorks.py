"""Social Dorks — dorks de investigación social, con validación parcial vía DuckDuckGo.

Para objetivos sociales (sin dominio web). Los dorks con operador `site:`
(LinkedIn, Instagram, Facebook, TikTok, Pastebin) se validan contra DuckDuckGo:
si hay resultados reales, se confirma el perfil/leak con su URL; si no, se omite.
Los dorks de texto libre (nombre de empresa, email, RUC) quedan como links de
revisión manual (DuckDuckGo no puede "validar" una búsqueda de texto libre).

`domain` en modo social = "nombre|handle|ruc|email" (lo arma el scanner).
Pasivo: consulta el índice público de DuckDuckGo, no toca a nadie.
"""
from __future__ import annotations

import urllib.parse

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.collectors.passive.dork_validator import (
    DDG_BROWSER_UA, DDG_HTML, DdgBlocked, extract_result_urls, is_ddg_blocked,
)

MAX_URLS = 5


class SocialDorksCollector(BaseCollector):
    """Genera (y valida parcialmente) dorks para un objetivo social."""

    name = "social_dorks"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 2.0      # espaciar para no gatillar el bloqueo de DDG
    request_timeout = 20.0
    use_cache = False

    @classmethod
    def is_available(cls) -> bool:
        return True  # sin key

    async def _ddg(self, query: str, host_under: str, client: httpx.AsyncClient) -> list[str]:
        text = await self.get(
            client, DDG_HTML, params={"q": query},
            headers={"User-Agent": DDG_BROWSER_UA}, expect="text",
        )
        if is_ddg_blocked(text):
            raise DdgBlocked(query)
        return extract_result_urls(text, host_under=host_under)

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        parts = domain.split("|")
        company = parts[0].strip()
        handle = parts[1].strip() if len(parts) > 1 else ""
        ruc = parts[2].strip() if len(parts) > 2 else ""

        findings: list[FindingData] = []

        # --- Dorks site: validables por DuckDuckGo ---
        # (descripcion, query, host_under, severity_si_hay, severity_titulo)
        site_dorks: list[tuple[str, str, str, str]] = []
        if company:
            site_dorks.append((
                "Empresa en LinkedIn",
                f'site:linkedin.com/company "{company}"', "linkedin.com", "low"))
            site_dorks.append((
                "Menciones en Pastebin (posible leak)",
                f'site:pastebin.com "{company}"', "pastebin.com", "medium"))
        if handle:
            site_dorks += [
                ("Instagram del objetivo", f'site:instagram.com "{handle}"', "instagram.com", "low"),
                ("Facebook del objetivo", f'site:facebook.com "{handle}"', "facebook.com", "low"),
                ("TikTok del objetivo", f'site:tiktok.com "{handle}"', "tiktok.com", "low"),
            ]

        manual_fallback: list[tuple[str, str]] = []  # (desc, query) si DDG falla/bloquea
        blocked = False
        for desc, query, host_under, sev in site_dorks:
            if blocked:
                manual_fallback.append((desc, query))
                continue
            try:
                urls = await self._ddg(query, host_under, client)
            except DdgBlocked:
                self._log.warning("social_dorks: DDG bloqueo; el resto va a manual")
                blocked = True
                manual_fallback.append((desc, query))
                continue
            except Exception as exc:
                self._log.info("social_dorks: DDG fallo para '%s': %s", query, exc)
                manual_fallback.append((desc, query))
                continue
            if not urls:
                continue
            shown = "\n".join(urls[:MAX_URLS])
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity=sev,
                title=f"{desc} — {len(urls)} resultado(s) confirmado(s)",
                description=(
                    f"DuckDuckGo confirma resultados para '{query}'. Es un perfil/recurso "
                    f"realmente indexado, no una simple sugerencia de búsqueda."
                ),
                evidence=f"Dork: {query}\nResultados:\n{shown}",
                recommendation="Revisar el perfil/recurso y evaluar la exposición de información.",
                fingerprint=f"exposure|social_hit|{host_under}|{handle or company}",
            ))

        # --- Dorks de texto libre -> revisión manual (no validables) ---
        def _g(q: str) -> str:
            return "https://www.google.com/search?q=" + urllib.parse.quote_plus(q)

        manual: list[tuple[str, str]] = []
        if company:
            manual += [
                ("Menciones directas de la empresa", f'"{company}"'),
                ("Documentos PDF con el nombre", f'"{company}" filetype:pdf'),
                ("Email / contacto de la empresa", f'"{company}" email OR contacto'),
                ("Empresa en sitios .py (Bing)", f'"{company}" site:.py'),
            ]
        if ruc:
            manual.append(("RUC en internet (facturas/contratos)", f'"RUC {ruc}" OR "{ruc}"'))
        manual += manual_fallback  # los site: que DDG no pudo validar

        if manual:
            lines = [f"- {desc}: {_g(q.format(d=company))}" for desc, q in manual]
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity="info",
                title=f"Búsquedas sociales para revisión manual ({len(manual)})",
                description=(
                    "Búsquedas de texto libre sobre el objetivo (no validables automáticamente). "
                    "Abrir los enlaces y revisar manualmente."
                ),
                evidence="\n".join(lines),
                recommendation="Revisar manualmente; no son hallazgos confirmados.",
                fingerprint="exposure|social_manual|bundle",
            ))

        self._log.info("social_dorks: %d hallazgos para '%s'", len(findings), company or handle)
        return findings
