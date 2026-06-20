"""GitLab code search — secretos del dominio filtrados en repos PÚBLICOS de GitLab.

Profundiza la búsqueda de fugas en código MÁS ALLÁ de GitHub (que cubre `github_secrets`):
consulta la API de búsqueda de GitLab por el dominio y escanea los fragmentos devueltos con los
regex de secretos YA CALIBRADOS de `default_creds` (proveedores tipados + filtro de placeholders +
exclusión de expresiones de código / polyfills de URL), SIN reintroducir falsos positivos.

PASIVO y de ÍNDICE: usa la API de búsqueda de GitLab (su índice de repos públicos). NO clona, NO
toca al objetivo y NUNCA prueba las credenciales halladas (eso sería usarlas / acceso no
autorizado). Reporta tipo + ubicación + valor REDACTADO. Requiere token de GitLab del gestor de
tokens (read_api); sin token se auto-desactiva.

LIMITACIÓN DE PLAN (importante): la búsqueda GLOBAL de código (scope=blobs) en GitLab.com requiere
GitLab **Advanced Search**, que es de **plan pago**. En una cuenta free, AUNQUE el token sea válido,
el endpoint devuelve **HTTP 403** (no es problema del token). Por eso este collector está
DESHABILITADO POR DEFECTO (enabled_by_default=False): no corre en el scan normal para no ensuciar
con errores; el usuario puede seleccionarlo a mano si tiene Advanced Search. Si igual corre y la
API contesta 403/402, se marca "no disponible (requiere Advanced Search / plan pago)" como estado
INFORMATIVO (no error rojo) y no rompe el scan. La fuente real de fugas en código en free es
`github_secrets` (GitHub code search funciona con un PAT en cuenta gratuita).

Gist: GitHub no ofrece búsqueda de CONTENIDO de gists vía API gratuita, así que no se cubre acá.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError
from app.collectors.passive.default_creds import (
    _looks_like_code,
    _redact_secret,
    _scan_secrets,
)

GITLAB_SEARCH = "https://gitlab.com/api/v4/search"
MAX_BLOBS = 40
MAX_FINDINGS = 25
_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
# Status que indican que la búsqueda de blobs está gateada por PLAN (Advanced Search / pago),
# no un fallo transitorio: 403 (cuenta free con token válido) / 402 (payment required).
_PLAN_GATED_STATUS = {402, 403}


def _real_hits(snippet: str, loc: str) -> list[dict]:
    """Secretos reales en un fragmento: regex calibrados, descartando el genérico que parece
    una expresión de código (property-access / polyfill de URL minificado)."""
    return [
        h for h in _scan_secrets(snippet, loc)
        if not (h["slug"] == "generic_secret" and _looks_like_code(h["value"]))
    ]


class GitlabSecretsCollector(BaseCollector):
    name = "gitlab_secrets"
    category = "exposure"
    classification = "passive"
    requires_key = "gitlab_token"
    # OPT-IN: la búsqueda global de blobs requiere GitLab Advanced Search (plan pago); en free da
    # 403 con token válido. Off por defecto para no ensuciar; en free usar github_secrets.
    enabled_by_default = False
    rate_limit_seconds = 2.0
    request_timeout = 25.0
    descripcion = ("Busca el dominio en repos PÚBLICOS de GitLab y detecta secretos reales con los "
                   "regex YA calibrados (sin falsos positivos). OPT-IN: la búsqueda global de código "
                   "requiere GitLab Advanced Search (PLAN PAGO); en cuenta free devuelve 403 aunque "
                   "el token sea válido. En free, la fuente real de fugas en código es github_secrets.")
    como_funciona = ("Consulta la API de búsqueda de GitLab (scope=blobs) por el dominio y escanea los "
                     "snippets con el motor de secretos de default_creds. 100% índice: no clona ni "
                     "toca al objetivo. Requiere Advanced Search (pago): sin él, 403 -> 'no disponible'.")

    @classmethod
    def is_available(cls) -> bool:
        from app.core.secrets_store import resolve
        return bool(resolve("gitlab_token"))

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        from app.core.secrets_store import resolve
        key = resolve("gitlab_token")
        if not key:
            self._log.info("gitlab_secrets: sin token — colector omitido.")
            return []
        try:
            data = await self.get(client, GITLAB_SEARCH,
                                   params={"scope": "blobs", "search": f'"{domain}"', "per_page": MAX_BLOBS},
                                   headers={"PRIVATE-TOKEN": key, "Accept": "application/json"},
                                   expect="json")
        except httpx.HTTPStatusError as exc:
            # Loguear la URL y el status EXACTOS del endpoint que falla (para confirmar la causa).
            status = exc.response.status_code
            url = exc.request.url
            self._log.warning("gitlab_secrets: HTTP %d en %s", status, url)
            if status in _PLAN_GATED_STATUS:
                # 403/402 en scope=blobs = búsqueda global de código gateada por plan: GitLab.com
                # exige Advanced Search (PAGO). Con token válido en free da 403 — NO es el token.
                # Estado INFORMATIVO (no error rojo): el scanner lo marca 'no_data' y no se rompe.
                raise SourceUnavailableError(
                    f"GitLab code search no disponible: requiere GitLab Advanced Search (plan pago). "
                    f"HTTP {status} en {url}. En cuenta free la búsqueda global de blobs da 403 aunque "
                    f"el token sea válido — usar github_secrets (GitHub code search funciona en free)."
                )
            raise SourceUnavailableError(f"gitlab_secrets: HTTP {status} en {url} — carry-forward")
        except Exception as exc:
            self._log.warning("gitlab_secrets: fallo de red en %s (%s)", GITLAB_SEARCH, exc)
            raise SourceUnavailableError(f"gitlab_secrets: API falló ({exc}) — carry-forward")

        blobs = data if isinstance(data, list) else []
        findings: list[FindingData] = []
        seen: set[str] = set()
        mentions = 0
        for it in blobs[:MAX_BLOBS]:
            if not isinstance(it, dict):
                continue
            snippet = it.get("data") or ""
            path = it.get("path") or it.get("basename") or "?"
            proj = it.get("project_id", "?")
            loc = f"GitLab proyecto {proj} · {path}"

            hits = _real_hits(snippet, loc)
            if not hits:
                mentions += 1
                fp = f"exposure|gitlab_mention|{proj}|{path}"
                if fp in seen:
                    continue
                seen.add(fp)
                continue   # mención sin secreto: contexto, no es una exposición -> no se reporta

            top = min(hits, key=lambda h: _SEV_RANK.get(h["sev"], 9))
            preview = _redact_secret(top["value"])
            fp = f"exposure|gitlab_secret|{proj}|{path}|{top['slug']}"
            if fp in seen:
                continue
            seen.add(fp)
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity=top["sev"],
                title=f"Posible secreto en repo público de GitLab: {top['label']} ({path})",
                description=(
                    f"En un repositorio PÚBLICO de GitLab aparece el dominio junto a un patrón de "
                    f"secreto («{top['label']}»). Puede ser una credencial real filtrada por un "
                    "desarrollador o un tercero. Hallado en el índice de búsqueda de GitLab; NO se "
                    "clonó el repo, NO se tocó al objetivo y NO se probó la clave (eso sería usarla). "
                    "Requiere verificación manual."
                ),
                evidence=f"Tipo: {top['label']} · Ubicación: {loc} · Valor: {preview}",
                recommendation=(
                    "Confirmar si la credencial es válida y del objetivo; de serlo, ROTARLA de "
                    "inmediato en el proveedor y purgar el historial del repo. NO la probamos por vos."
                ),
                fingerprint=fp,
                sensitive={
                    "kind": "secret",
                    "secrets": [{
                        "type": top["label"],
                        "location": loc,
                        "preview": preview,      # SOLO redactado: no se persiste el valor de un repo de terceros
                        "value": None,
                        "snippet": "",
                    }],
                    "note": ("Hallado en un repo público de GitLab (índice). Valor redactado: no se "
                             "guarda completo ni se prueba. Verificar/rotar del lado del proveedor."),
                },
            ))
            if len(findings) >= MAX_FINDINGS:
                break

        self._log.info("gitlab_secrets: %d secreto(s), %d mención(es) sin secreto en %s",
                       len(findings), mentions, domain)
        return findings
