"""Inteligencia de credenciales filtradas (fase 2 del scan).

Señal de filtraciones a nivel dominio y a nivel email. Fuentes:
  - HIBP breachedaccount (con `hibp_api_key`): metadatos por brecha (nombre, fecha,
    clases de datos, verificada, URL para validar). NO trae la contraseña.
  - LeakCheck público (sin key): en cuántas filtraciones aparece + nombres/fechas.
  - LeakCheck PRO (con `leakcheck_api_key`): la CONTRASEÑA real en claro + la fuente.

SEPARACIÓN DE VISIBILIDAD (clave):
  - El HALLAZGO (title/description/evidence) que va a los REPORTES descargables (teaser e
    informe) es GENÉRICO: "un correo/el dominio aparece en filtraciones que incluyeron
    contraseñas". NUNCA el correo, el origen, la URL ni la contraseña.
  - El DETALLE SENSIBLE (correo, origen, URL del leak, clases de datos, CONTRASEÑA real) va
    en `FindingData.sensitive` — se ve SOLO en la app (esta vista), nunca en un reporte.

Pasivo: consulta bases públicas de terceros; no toca al objetivo. Respeta rate-limits
(emails acotados, espaciado, 429/Retry-After en cada fuente).
"""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import quote

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.core import hibp
from config import settings

logger = logging.getLogger(__name__)

LEAKCHECK_PUBLIC = "https://leakcheck.io/api/public"
LEAKCHECK_PRO = "https://leakcheck.io/api/v2/query/{q}"
MAX_EMAILS = 5            # cuantos emails cosechados chequeamos como maximo
RATE_LIMIT_SECONDS = 3.0  # espaciado entre consultas (API publica ~3 req/min)

# Si un dominio tiene >MAX_EMAILS correos conocidos, priorizamos estos prefijos de alto
# valor ANTES de cortar (no dejar afuera admin@/ceo@/soporte@ por orden alfabético).
_PRIORITY_LOCALS = (
    "admin", "administrator", "root", "ceo", "cto", "cfo", "gerencia", "it", "ti",
    "sysadmin", "soporte", "support", "security", "seguridad", "webmaster",
    "info", "contacto", "ventas", "rrhh", "finanzas", "billing",
)


def _email_rank(email: str) -> tuple[int, str]:
    """Clave de orden: primero los prefijos de alto valor (en su orden), luego alfabético."""
    local = email.split("@", 1)[0]
    for i, p in enumerate(_PRIORITY_LOCALS):
        if local == p or local.startswith(p):
            return (i, email)
    return (len(_PRIORITY_LOCALS), email)


class _LeakClient(BaseCollector):
    """No se registra como collector normal: el scanner lo usa en fase 2 (necesita
    los emails ya descubiertos). Hereda de BaseCollector para reutilizar el GET
    robusto (retry/backoff) y el cache HTTP."""
    name = "leak_check"
    category = "exposure"
    rate_limit_seconds = RATE_LIMIT_SECONDS
    request_timeout = 20.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        return await enrich(domain, set(), client, collector=self)

    async def _query(self, check: str, client: httpx.AsyncClient) -> dict | None:
        try:
            data = await self.get(client, LEAKCHECK_PUBLIC, params={"check": check}, expect="json")
        except Exception:
            return None
        return data if isinstance(data, dict) and data.get("success") else None


def _public_sources(data: dict) -> list[dict]:
    """Normaliza las fuentes de LeakCheck público a la forma común de `sources`."""
    out: list[dict] = []
    for s in (data.get("sources") or []):
        if isinstance(s, dict) and (s.get("name") or s.get("date")):
            out.append({
                "name": s.get("name") or "?", "date": s.get("date") or "?",
                "url": "", "data_classes": [], "verified": None, "site": "",
            })
    return out


def _public_has_pw(data: dict) -> bool:
    return "password" in [str(f).lower() for f in (data.get("fields") or [])]


async def _leakcheck_pro(query: str, client: httpx.AsyncClient) -> list[dict]:
    """Tier PRO de LeakCheck (requiere `leakcheck_api_key`): devuelve credenciales REALES
    (incluida la CONTRASEÑA en claro) + la fuente. Devuelve [] si no hay key o ante error.
    El valor sale SOLO en `sensitive` (vista de la app), nunca en reportes."""
    key = settings.leakcheck_api_key
    if not key:
        return []
    url = LEAKCHECK_PRO.format(q=quote(query, safe=""))
    for _attempt in range(2):
        try:
            r = await client.get(url, headers={"X-API-Key": key, "Accept": "application/json"}, timeout=20.0)
        except Exception as exc:
            logger.warning("LeakCheck PRO %s: %s", query, exc)
            return []
        if r.status_code in (401, 403):     # key inválida / sin permiso != "sin filtraciones"
            logger.warning("LeakCheck PRO: key inválida o sin permiso (HTTP %s)", r.status_code)
            return []
        if r.status_code == 429:            # rate-limit: respetar Retry-After y reintentar
            ra = str(r.headers.get("retry-after", "")).strip()
            wait = min((float(ra) if ra.isdigit() else 2.0) + 0.5, 10.0)
            logger.info("LeakCheck PRO rate-limit; espero %.1fs", wait)
            await asyncio.sleep(wait)
            continue
        if r.status_code != 200:
            logger.warning("LeakCheck PRO %s -> HTTP %s", query, r.status_code)
            return []
        try:
            data = r.json()
        except Exception:
            return []
        out: list[dict] = []
        for item in (data.get("result") or []):
            if not isinstance(item, dict):
                continue
            pw = item.get("password")
            if not pw:
                continue
            src = item.get("source")
            name = (src.get("name") if isinstance(src, dict) else None) or item.get("origin") or "?"
            out.append({"value": str(pw), "source": str(name)})
        if not out and (data.get("result") or data.get("found")):
            # 200 CON datos pero 0 contraseñas parseadas: la shape de la API pudo cambiar.
            # Logueamos las claves (sin valores) para detectar el drift sin exponer secretos.
            logger.info("LeakCheck PRO %s: 200 sin passwords parseados; claves=%s",
                        query, list(data.keys())[:10])
        return out
    return []


async def _email_breaches(email: str, col: "_LeakClient", client: httpx.AsyncClient) -> tuple[list[dict], int, bool]:
    """Origen/metadatos de las brechas del correo: HIBP (con key) o LeakCheck público.
    Devuelve (sources_normalizadas, found, has_passwords)."""
    hibp_breaches = await hibp.breachedaccount(email, client)
    if hibp_breaches is not None:                       # HIBP respondió (hay key)
        sources = [hibp.normalize(b) for b in hibp_breaches]
        return sources, len(sources), any(s["has_passwords"] for s in sources)
    data = await col._query(email, client)              # fallback: LeakCheck público
    if not data or int(data.get("found") or 0) <= 0:
        return [], 0, False
    return _public_sources(data), int(data.get("found") or 0), _public_has_pw(data)


def _sensitive_payload(*, scope: str, found: int, has_pw: bool, sources: list[dict],
                       passwords: list[dict], email: str | None = None, domain: str | None = None) -> dict:
    """Payload SOLO-OPERADOR (esta vista): correo, origen, URL del leak, clases de datos y
    la CONTRASEÑA real. Nunca se incluye en reportes descargables."""
    payload = {
        "scope": scope,
        "email": email,
        "domain": domain,
        "found": found,
        "has_passwords": has_pw,
        "sources": sources,        # [{name,date,url,data_classes,verified,site}]
        "passwords": passwords,    # [{value, source}]  (vacío si no hay tier PRO)
    }
    if has_pw and not passwords:
        payload["note"] = ("La brecha incluía contraseñas. Para ver el VALOR real configurá un "
                           "tier PRO (LEAKCHECK_API_KEY o Dehashed); HIBP/público solo confirman el campo.")
    return payload


def _email_finding(email: str, sources: list[dict], found: int, has_pw: bool, passwords: list[dict]) -> FindingData:
    """Hallazgo por correo. Texto GENÉRICO (para reportes); el detalle (correo, origen, URL,
    contraseña) va en `sensitive` y se ve solo en la app."""
    # has_pw EFECTIVO: si el tier PRO trajo contraseñas reales, hay contraseñas aunque HIBP
    # no lo haya marcado (evita el payload contradictorio has_passwords=False + passwords=[...]).
    has_pw = has_pw or bool(passwords)
    return FindingData(
        category="exposure",
        source="leak_check",
        severity="high" if (has_pw or passwords) else "medium",
        # Texto report-safe: SIN correo, origen, URL ni contraseña.
        title="Correo del personal en filtraciones de datos",
        description=(
            "Un correo del personal aparece en filtraciones de datos públicas. "
            + ("Las filtraciones INCLUYERON contraseñas: alto riesgo de robo de cuentas "
               "(credential stuffing) y phishing dirigido." if (has_pw or passwords)
               else "Sin contraseñas confirmadas entre los datos expuestos.")
        ),
        evidence=None,   # todo el detalle es sensible (solo-operador)
        recommendation=(
            "Resetear la contraseña de la cuenta afectada, habilitar 2FA y avisar al titular. "
            "El detalle (cuál filtración, qué se expuso, la credencial) está en la app, no en el informe."
        ),
        # Fingerprint estable y CONTINUO con el histórico (igual que contact|email|{email}).
        # No se hashea: el fingerprint es interno (jamás va a reportes) y hashearlo rompía la
        # correspondencia con hallazgos previos -> el leak se duplicaba en cada rescan.
        fingerprint=f"exposure|leak_email|{email}",
        sensitive=_sensitive_payload(scope="correo", found=found, has_pw=has_pw,
                                     sources=sources, passwords=passwords, email=email),
    )


async def enrich(
    domain: str,
    emails: set[str],
    client: httpx.AsyncClient,
    *,
    collector: "_LeakClient | None" = None,
) -> list[FindingData]:
    """Chequea el dominio y (acotado) los emails cosechados. El hallazgo es genérico; el
    detalle sensible queda en `sensitive` (solo la app lo muestra)."""
    col = collector or _LeakClient()
    findings: list[FindingData] = []

    # --- Nivel dominio (1 consulta pública) ---
    data = await col._query(domain, client)
    if data and int(data.get("found") or 0) > 0:
        sources = _public_sources(data)
        has_pw = _public_has_pw(data)
        found = int(data.get("found") or 0)
        findings.append(FindingData(
            category="exposure",
            source="leak_check",
            severity="high" if has_pw else "medium",
            title="Credenciales del dominio en filtraciones de datos",
            description=(
                "Cuentas asociadas al dominio aparecen en filtraciones de datos públicas. "
                + ("Las filtraciones INCLUYERON contraseñas: riesgo de credential stuffing y "
                   "acceso no autorizado." if has_pw
                   else "No se confirmó exposición de contraseñas en la fuente pública.")
            ),
            evidence=None,
            recommendation=(
                "Forzar reseteo de contraseñas de las cuentas corporativas, habilitar 2FA y "
                "verificar reuso. El detalle de las filtraciones está en la app."
            ),
            fingerprint=f"exposure|leak_domain|{domain}",
            sensitive=_sensitive_payload(scope="dominio", found=found, has_pw=has_pw,
                                         sources=sources, passwords=[], domain=domain),
        ))

    # --- Por email cosechado (acotado, priorizando relevancia antes de cortar) ---
    target_emails = sorted({e.strip().lower() for e in emails if e and "@" in e},
                           key=_email_rank)[:MAX_EMAILS]
    for email in target_emails:
        sources, found, has_pw = await _email_breaches(email, col, client)
        passwords = await _leakcheck_pro(email, client)   # valores reales solo con tier PRO
        if not sources and not passwords:
            continue                                       # no está en brechas: no fabricar
        findings.append(_email_finding(email, sources, found or len(passwords), has_pw, passwords))

    logger.info("leak_check: %d hallazgos (dominio + %d emails) para %s",
                len(findings), len(target_emails), domain)
    return findings
