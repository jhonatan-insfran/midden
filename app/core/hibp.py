"""Have I Been Pwned (HIBP) — metadatos de brechas por cuenta de correo.

`breachedaccount/{email}?truncateResponse=false` devuelve, en UNA sola llamada, TODAS
las brechas donde aparece el correo CON sus metadatos: Title, BreachDate, DataClasses
(qué se expuso), IsVerified, Domain, PwnCount. Eso es justo lo que enriquece el hallazgo.

Seguridad/privacidad: NUNCA se trae ni se almacena la contraseña real — solo el HECHO de
que la brecha incluía contraseñas (vía DataClasses). Requiere la API key (header
`hibp-api-key`) y respeta su rate-limit (429 + Retry-After). El catálogo público de
metadatos por brecha (/breach/{name}, /breaches) NO requiere key.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from urllib.parse import quote

import httpx

from app.core import http_cache
from config import settings

logger = logging.getLogger(__name__)

_ACCOUNT_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{acct}"

# Throttle GLOBAL de las llamadas REALES a HIBP (los cache hits no cuentan): el tier
# free/básico admite ~1 req cada 1.5-10s; espaciamos proactivamente para no chocar el 429
# cuando un dominio tiene varios correos o se re-escanea seguido.
_HIBP_MIN_INTERVAL = 1.6
_hibp_last = 0.0
_hibp_lock = asyncio.Lock()


async def _throttle() -> None:
    global _hibp_last
    async with _hibp_lock:
        wait = _HIBP_MIN_INTERVAL - (time.monotonic() - _hibp_last)
        if wait > 0:
            await asyncio.sleep(wait)
        _hibp_last = time.monotonic()
# Clases de datos cuya exposición indica que la brecha INCLUÍA contraseñas (no las muestra).
_PASSWORD_CLASSES = {"passwords", "password hints", "security questions and answers"}


def has_passwords(data_classes) -> bool:
    return bool({str(d).lower() for d in (data_classes or [])} & _PASSWORD_CLASSES)


def breach_url(name: str) -> str:
    """URL pública de HIBP con TODA la info de la brecha (para validar con el cliente si
    es real): la página 'Pwned websites' ancla cada brecha por su Name."""
    return f"https://haveibeenpwned.com/PwnedWebsites#{name}" if name else "https://haveibeenpwned.com/PwnedWebsites"


def normalize(b: dict) -> dict:
    """Extrae SOLO los campos que mostramos (sin contraseñas reales)."""
    name = b.get("Name") or ""
    dcs = [str(d) for d in (b.get("DataClasses") or [])]
    return {
        "name": name,
        "title": b.get("Title") or name or "Brecha desconocida",
        "date": b.get("BreachDate") or "?",
        "data_classes": dcs,
        "verified": bool(b.get("IsVerified")),
        "domain": b.get("Domain") or "",
        "pwn": int(b.get("PwnCount") or 0),
        "has_passwords": has_passwords(dcs),
        "url": breach_url(name),
    }


async def breachedaccount(email: str, client: httpx.AsyncClient, *, key: str | None = None) -> list[dict] | None:
    """Brechas (objetos crudos con metadatos) donde aparece `email`.

    Devuelve:
      - list (posiblemente vacía) si HIBP respondió: [] = el correo NO está en ninguna brecha.
      - None si no hay API key, o hubo un error/clave inválida (el llamador puede caer a otra fuente).

    Respeta el rate-limit: ante 429 espera el Retry-After (acotado) y reintenta.
    """
    api_key = key if key is not None else settings.hibp_api_key
    if not api_key:
        return None
    url = _ACCOUNT_URL.format(acct=quote(email, safe=""))
    params = {"truncateResponse": "false"}

    # Cache en disco: un rescan del mismo correo dentro del TTL NO re-pega a HIBP (ahorra
    # cuota y evita el baneo de la key). El 404 (sin brechas) se cachea como lista vacía.
    hit = http_cache.get_cached(url, params)
    if hit is not None:
        try:
            cached = json.loads(hit.get("body") or "[]")
            if isinstance(cached, list):
                return cached
        except Exception:
            pass  # cache corrupto: seguir al fetch normal

    headers = {"hibp-api-key": api_key, "user-agent": settings.user_agent}
    for _attempt in range(3):
        await _throttle()                   # espaciado proactivo (solo llamadas reales)
        try:
            r = await client.get(url, params=params, headers=headers, timeout=20.0)
        except Exception as exc:
            logger.warning("HIBP breachedaccount(%s): %s", email, exc)
            return None
        if r.status_code == 404:
            http_cache.set_cached(url, params, status=200,
                                  content_type="application/json", body="[]")
            return []                       # sin brechas (buena señal)
        if r.status_code == 200:
            http_cache.set_cached(url, params, status=200,
                                  content_type="application/json", body=r.text)
            try:
                data = r.json()
            except Exception:
                return []
            return data if isinstance(data, list) else []
        if r.status_code == 429:            # rate-limit: respetar Retry-After (validado)
            ra = str(r.headers.get("retry-after", "")).strip()
            wait = min((float(ra) if ra.isdigit() else 2.0) + 0.5, 10.0)
            logger.info("HIBP rate-limit en %s; espero %.1fs", email, wait)
            await asyncio.sleep(wait)
            continue
        if r.status_code in (401, 403):
            logger.warning("HIBP key inválida o sin permiso (HTTP %s)", r.status_code)
            return None
        logger.warning("HIBP breachedaccount(%s) -> HTTP %s", email, r.status_code)
        return None
    return None
