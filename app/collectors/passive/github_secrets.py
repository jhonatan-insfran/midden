"""GitHub secrets — busca el dominio del cliente en codigo publico de GitHub y
detecta posibles credenciales/secretos filtrados cerca de esas menciones.

Pasivo: consulta la API publica de busqueda de codigo de GitHub (no toca al
objetivo). Requiere `github_token` (la API de code search exige autenticacion);
sin token, el collector se auto-desactiva.

Rate limit estricto de GitHub para code search: ~10 req/min autenticado.
"""
from __future__ import annotations

import datetime
import json
import re

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.collectors.passive.default_creds import (
    _looks_like_code,
    _redact_secret,
    _scan_secrets,
)
from config import settings

SEARCH_URL = "https://api.github.com/search/code"
MAX_ITEMS = 20
MAX_TI_FETCHES = 5      # tope de archivos de threat-intel (.ark) a bajar por escaneo
_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

# La detección de secretos reutiliza el motor YA CALIBRADO de default_creds (_scan_secrets):
# catálogo de proveedores tipados + claves de IA + filtro de placeholders/env-refs + inferencia
# Maps + exclusión de expresiones de código (property-access / polyfills de URL minificados, vía
# _looks_like_code) — para detectar las claves modernas SIN reintroducir los falsos positivos ya
# resueltos. Antes este colector tenía su propio set reducido de 7 patrones.

# Remediación genérica para un secreto filtrado en un repo público (cuando el tipo no trae una
# específica en config, p.ej. claves privadas/credenciales).
_GH_RECO = ("Revisar el archivo, confirmar si la credencial es valida y, de serlo, rotarla de "
            "inmediato y purgar el historial del repo.")

# ── Clasificación de RUIDO (una mención SIN secreto nunca es exposición) ─────────────
# Repos que son LISTAS: el dominio aparece porque la lista lo contiene, no por una fuga.
# blocklists / filtros (uBlock/adblock/hosts), listas de IOC, rulesets de threat-intel.
_NOISE_HINTS = (
    "blocklist", "blocklists", "blacklist", "block_list", "blocked", "blockeddomains",
    "adblock", "ublock", "ublacklist", "easylist", "filterlist", "filter-list", "/filters/",
    "/hosts", "hosts.txt", "/ioc", "iocs", "indicators", "threat", "threatintel", "threat-intel",
    "threat_intel", "malware-domains", "malwaredomains", "arkthor", "maltrail", "abuse",
    "badhosts", "domain-list", "domainlist", "domains.txt", "disposable", "tracker",
    "phishtank", "openphish", "urlhaus",
)
# Familias de malware conocidas: su sola mención en el fragmento marca el dominio como IOC.
_MAL_FAMILIES = {
    "qakbot": "QakBot", "qbot": "QakBot", "emotet": "Emotet", "trickbot": "TrickBot",
    "cobalt strike": "Cobalt Strike", "cobaltstrike": "Cobalt Strike", "icedid": "IcedID",
    "dridex": "Dridex", "agenttesla": "AgentTesla", "remcos": "Remcos", "formbook": "FormBook",
    "lokibot": "LokiBot", "njrat": "njRAT", "asyncrat": "AsyncRAT", "redline": "RedLine",
    "gozi": "Gozi", "bumblebee": "BumbleBee",
}
# Marcas GENÉRICAS de malicia (solo cuentan en CONTEXTO de threat-intel, para no marcar de más).
_MAL_GENERIC = (
    "payload delivery", "payload-delivery", "malware", "c2 ", "c&c", "command and control",
    "botnet", "ransomware", "phishing", "trojan", "stealer", "exploit kit", "malicious",
    "indicator of compromise",
)
_THREATY_REPO = ("threat", "/ioc", "iocs", "arkthor", "malware", "abuse", "urlhaus", "phish", "maltrail")

# Fecha del IOC (para "compromiso histórico (jul 2023)"). Best-effort desde el fragmento.
_MESES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"]
_DATE_ISO = re.compile(r"\b(20\d{2})[-/.](0[1-9]|1[0-2])(?:[-/.]\d{1,2})?\b")
_DATE_MON = re.compile(
    r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(20\d{2})\b", re.I)


def _fmt_ioc_ts(ts) -> str | None:
    """Unix timestamp -> 'mon YYYY' (p.ej. 1688286833 -> 'jul 2023'). None si inválido."""
    try:
        d = datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc)
        return f"{_MESES[d.month - 1]} {d.year}"
    except Exception:
        return None


def _extract_ioc_date(text: str) -> str | None:
    """Mes-año del IOC desde el fragmento (best-effort). Devuelve 'jul 2023' o None."""
    m = _DATE_ISO.search(text or "")
    if m:
        return f"{_MESES[int(m.group(2)) - 1]} {m.group(1)}"
    m = _DATE_MON.search(text or "")
    if m:
        idx = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].index(
            m.group(1)[:3].lower())
        return f"{_MESES[idx]} {m.group(2)}"
    return None


def _malicious_ioc_label(frag_low: str, repo_path: str) -> str | None:
    """Si el dominio figura como IOC MALICIOSO en threat-intel, devuelve la familia/etiqueta;
    si no, None. Familias conocidas matchean siempre; marcas genéricas solo en repo threat-intel."""
    for marker, fam in _MAL_FAMILIES.items():
        if marker in frag_low:
            return fam
    if any(t in repo_path for t in _THREATY_REPO) and any(g in frag_low for g in _MAL_GENERIC):
        return "actividad maliciosa"
    return None


class GithubSecretsCollector(BaseCollector):
    name = "github_secrets"
    category = "exposure"
    requires_key = "github_token"
    rate_limit_seconds = 6.0      # code search autenticado: ~10 req/min
    request_timeout = 25.0

    async def _threat_intel_rule(self, client, item_url: str, domain: str, headers: dict):
        """ArkThor (.ark): baja el archivo de regla (contents API), busca el rule que
        referencia al dominio y devuelve (rule_name, 'mon YYYY'|None). Best-effort y PASIVO
        (solo lee un archivo público); None si falla, es grande, o no aplica."""
        if not item_url:
            return None
        try:
            data = await self.get(client, item_url, headers=headers, expect="json")
            raw = ""
            if isinstance(data, dict) and data.get("content"):
                import base64
                raw = base64.b64decode(data["content"]).decode("utf-8", "replace")
            rules = json.loads(raw) if raw else None
        except Exception:
            return None
        if not isinstance(rules, list):
            return None
        dl = domain.lower()
        for r in rules:
            if not isinstance(r, dict):
                continue
            rule_val = r.get("rule")
            # .ark de terceros puede traer `rule` malformado (escalar no iterable): guardar.
            if not isinstance(rule_val, (list, tuple)):
                rule_val = [rule_val] if isinstance(rule_val, str) else []
            joined = " ".join(str(x) for x in rule_val).lower()
            if dl in joined:
                name = (str(r.get("rule_name") or "IOC de threat intel")).strip()
                ts = r.get("authored_timestamp")
                return name, (_fmt_ioc_ts(ts) if ts else None)
        return None

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # Token desde el store local (gestionable en la UI) con fallback al .env.
        from app.core.secrets_store import resolve
        token = resolve("github_token")
        if not token:
            self._log.info("github_secrets: sin token configurado — colector omitido.")
            return []

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.text-match+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        try:
            data = await self.get(
                client, SEARCH_URL,
                params={"q": f'"{domain}"', "per_page": MAX_ITEMS},
                headers=headers, expect="json",
            )
        except Exception as exc:
            self._log.info("github_secrets: busqueda fallo: %s", exc)
            return []

        items = (data or {}).get("items", []) if isinstance(data, dict) else []
        findings: list[FindingData] = []
        ti_fetches = 0
        for it in items[:MAX_ITEMS]:
            repo = (it.get("repository") or {}).get("full_name", "?")
            path = it.get("path", "?")
            html_url = it.get("html_url", "")
            # Texto de los fragmentos coincidentes
            fragments = " \n".join(
                tm.get("fragment", "") for tm in (it.get("text_matches") or [])
            )

            # Motor de secretos YA CALIBRADO (default_creds): descarta el genérico que parece
            # expresión de código (property-access / polyfill de URL) para no reintroducir FPs.
            secret_hits = [
                h for h in _scan_secrets(fragments, f"{repo}/{path}")
                if not (h["slug"] == "generic_secret" and _looks_like_code(h["value"]))
            ]

            if secret_hits:
                top = min(secret_hits, key=lambda h: _SEV_RANK.get(h["sev"], 9))
                secret_label, secret_slug = top["label"], top["slug"]   # label ya incluye Maps si aplica
                sev = top["sev"]                                        # severidad calibrada por tipo
                reco = settings.secret_remediation_by_type.get(secret_slug, _GH_RECO)
                preview = _redact_secret(top["value"])
                findings.append(FindingData(
                    category="exposure",
                    source=self.name,
                    severity=sev,
                    title=f"Posible secreto filtrado en GitHub: {repo}/{path}",
                    description=(
                        f"En el repositorio publico {repo} aparece el dominio del cliente "
                        f"junto a un patron de secreto ({secret_label}). Puede ser una "
                        f"credencial real filtrada en codigo. Requiere verificacion manual. "
                        f"(No se prueba la clave: eso seria usar la credencial.)"
                    ),
                    evidence=f"Tipo: {secret_label} · {repo}/{path} · Valor: {preview}\n{html_url}",
                    recommendation=reco,
                    fingerprint=f"exposure|gh_secret|{repo}/{path}",
                ))
            else:
                # SIN secreto detectado: una mención NO es una exposición del cliente -> INFO
                # (peso 0 en el score). Se distinguen 3 casos por contexto del repo/fragmento:
                #  - IOC MALICIOSO en threat-intel -> "compromiso histórico" (contexto para outreach).
                #  - LISTA pública (blocklist/adblock/IOC) -> el dominio aparece porque ES una lista.
                #  - Mención simple -> contexto, revisar solo si expone datos internos.
                repo_path = f"{repo}/{path}".lower()
                frag_low = fragments.lower()
                # 1) Threat-intel RULE (ArkThor .ark): la familia y la fecha del IOC NO vienen en
                #    el fragmento de búsqueda -> se baja el archivo de regla y se extraen. Acotado.
                ti = None
                if (path.lower().endswith(".ark") or ("arkthor" in repo_path and '"rule"' in frag_low)) \
                        and ti_fetches < MAX_TI_FETCHES:
                    ti_fetches += 1
                    ti = await self._threat_intel_rule(client, it.get("url", ""), domain, headers)
                # 2) Si no hay regla, marcador de malicia en el PROPIO fragmento (otro threat-intel).
                mal = (None if ti else _malicious_ioc_label(frag_low, repo_path))
                if ti or mal:
                    rule_name, ioc_date = ti if ti else (mal, _extract_ioc_date(fragments))
                    fecha = f" ({ioc_date})" if ioc_date else ""
                    title = f"Indicio de compromiso histórico (threat intel): {rule_name}{fecha}"
                    desc = (
                        f"El dominio figura en un ruleset/IOC de threat-intel ({repo}) asociado a "
                        f"«{rule_name}»{(' — IOC de ' + ioc_date) if ioc_date else ''}. Es INTELIGENCIA "
                        "HISTÓRICA, NO una exposición actual del sitio: sirve como contexto para el "
                        "acercamiento. Si el indicio es viejo, probablemente ya no aplica."
                    )
                    reco = ("Contexto para el acercamiento (no es una fuga ni infla el riesgo actual): "
                            "verificar si el indicio sigue vigente; si es antiguo, suele estar resuelto.")
                elif any(h in repo_path for h in _NOISE_HINTS):
                    title = f"Dominio en lista pública (blocklist / filtros / IOC): {repo}"
                    desc = (
                        f"El dominio aparece en {repo} porque ESE repo ES una lista (bloqueo/adblock/"
                        "hosts/IOC), no por una fuga del cliente. Es CONTEXTO, no una exposición."
                    )
                    reco = "Sin acción: aparecer en una blocklist/IOC pública no es una exposición del sitio."
                else:
                    title = f"Dominio mencionado en repo público: {repo}/{path}"
                    desc = (
                        f"El dominio del cliente aparece en el repositorio público {repo}. NO se "
                        "detectó un secreto: es contexto, no una fuga. Revisar solo si la mención "
                        "expone datos internos (config, endpoints, infraestructura)."
                    )
                    reco = "Revisar el contexto de la mención; sin secreto, no es una exposición del sitio."
                findings.append(FindingData(
                    category="exposure",
                    source=self.name,
                    severity="info",   # SIN secreto = INFO (peso 0): nunca medium
                    title=title,
                    description=desc,
                    evidence=f"{repo}/{path}\n{html_url}",
                    recommendation=reco,
                    fingerprint=f"exposure|gh_mention|{repo}/{path}",
                ))
        return findings
