"""Validador de dorks via DuckDuckGo (sin API key).

En vez de listar TODOS los dorks como tarea manual, intenta confirmar cuales
devuelven resultados reales consultando DuckDuckGo (que honra `site:` y
`filetype:`). Los dorks con resultados se convierten en hallazgos confirmados
con las URLs reales como evidencia; los vacios se descartan (no se recomiendan).

Los dorks que usan operadores que DuckDuckGo no soporta (inurl:/intitle:/intext:)
y los que no se pudieron validar (DDG bloqueo/cayo) se agrupan en un unico
hallazgo informativo con los links de revision manual.

100% pasivo: consulta el indice publico de DuckDuckGo, no toca al objetivo.
NOTA: DuckDuckGo bloquea por volumen, por eso se espacian las consultas y se
degrada con elegancia si responde con un challenge.
"""
from __future__ import annotations

import re
from urllib.parse import quote_plus, unquote, urlparse

import httpx

from app.collectors.base import BaseCollector, FindingData, is_under
from app.collectors.passive.dork_generator import DORKS, Dork

DDG_HTML = "https://html.duckduckgo.com/html/"
# UA de navegador: DDG suele rechazar UAs no-browser
DDG_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
# Los resultados de DDG vienen como redirecciones //duckduckgo.com/l/?uddg=<url>
_UDDG_RE = re.compile(r"uddg=([^&\"']+)")
MAX_URLS = 5


class DdgBlocked(Exception):
    """DuckDuckGo respondio con un challenge anti-bot (no se pudo validar)."""


def is_ddg_blocked(html: str) -> bool:
    """True si el HTML es la pagina de challenge anti-bot de DDG (status 202).
    Se distingue de un resultado vacio legitimo: el challenge menciona 'anomaly'
    y no trae enlaces de resultado (uddg=)."""
    if not isinstance(html, str):
        return True
    return "anomaly" in html.lower() and "uddg=" not in html


def extract_result_urls(html: str, host_under: str | None = None) -> list[str]:
    """Extrae las URLs de resultado del HTML de DuckDuckGo (desempaqueta `uddg=`).
    Si `host_under` se pasa, filtra a las URLs cuyo host es ese dominio o un subdominio."""
    if not isinstance(html, str):
        return []
    urls: list[str] = []
    seen: set[str] = set()
    for m in _UDDG_RE.finditer(html):
        url = unquote(m.group(1))
        if url in seen:
            continue
        if host_under is not None:
            host = urlparse(url).netloc.split("@")[-1].split(":")[0].lower()
            if not host or not is_under(host, host_under):
                continue
        seen.add(url)
        urls.append(url)
    return urls


class DorkValidatorCollector(BaseCollector):
    name = "dork_validator"
    category = "exposure"
    requires_key = None
    rate_limit_seconds = 2.0     # espaciar para no gatillar el bloqueo de DDG
    request_timeout = 20.0
    use_cache = False            # revalidar en cada scan; evita cachear challenges

    async def _ddg_results(self, query: str, domain: str, client: httpx.AsyncClient) -> list[str]:
        """Devuelve las URLs de resultado (bajo el dominio) para una query DDG.
        Lanza DdgBlocked si DDG devolvio un challenge anti-bot."""
        text = await self.get(
            client, DDG_HTML, params={"q": query},
            headers={"User-Agent": DDG_BROWSER_UA}, expect="text",
        )
        if is_ddg_blocked(text):
            raise DdgBlocked(query)
        return extract_result_urls(text, host_under=domain)

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []
        manual: list[Dork] = []   # dorks no validados (operador no soportado o DDG fallo)
        blocked = False           # una vez que DDG bloquea, dejamos de insistir

        for dork in DORKS:
            if not dork.ddg_query or blocked:
                manual.append(dork)
                continue
            query = dork.ddg_query.format(d=domain)
            try:
                urls = await self._ddg_results(query, domain, client)
            except DdgBlocked:
                self._log.warning("dork_validator: DDG bloqueo; el resto va a manual")
                blocked = True
                manual.append(dork)
                continue
            except Exception as exc:
                self._log.info("dork_validator: DDG fallo para '%s': %s", query, exc)
                manual.append(dork)
                continue

            if not urls:
                continue  # sin resultados confirmados: no se recomienda

            shown = "\n".join(urls[:MAX_URLS])
            extra = f"\n(+{len(urls) - MAX_URLS} mas)" if len(urls) > MAX_URLS else ""
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity=dork.severity,
                title=f"{dork.desc} — {len(urls)} resultado(s) confirmado(s)",
                description=(
                    f"DuckDuckGo confirma resultados para el dork '{query}'. Son recursos "
                    f"del dominio realmente indexados y accesibles publicamente, no una "
                    f"simple sugerencia de busqueda."
                ),
                evidence=f"Dork: {query}\nResultados:\n{shown}{extra}",
                recommendation=(
                    "Revisar cada URL: si expone informacion sensible (backups, config, "
                    "credenciales, documentos internos), retirarla del indice y del servidor."
                ),
                fingerprint=f"exposure|dork_hit|{dork.key}",
            ))

        # Dorks no validables / no validados -> un unico hallazgo de revision manual
        if manual:
            lines = []
            for dork in manual:
                q = dork.manual_query.format(d=domain)
                google = f"https://www.google.com/search?q={quote_plus(q)}"
                bing = f"https://www.bing.com/search?q={quote_plus(q)}"
                lines.append(f"- {dork.desc}: {q}\n  Google: {google}\n  Bing: {bing}")
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity="info",
                title=f"Dorks para revision manual ({len(manual)})",
                description=(
                    "Estos dorks usan operadores que DuckDuckGo no valida de forma fiable "
                    "(inurl:/intitle:/intext:) o no se pudieron validar automaticamente. "
                    "Abrir los enlaces y revisar manualmente."
                ),
                evidence="\n".join(lines),
                recommendation="Revisar manualmente; no son hallazgos confirmados.",
                fingerprint="exposure|dork_manual|bundle",
            ))

        return findings
