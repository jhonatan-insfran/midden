"""Cache en disco para respuestas HTTP de los collectors.

Objetivo: que un rescan del mismo dominio dentro del TTL no vuelva a pegarle a
fuentes con cuota estricta (hackertarget, crt.sh, etc.), mitigando el rate-limit
que aparece al re-escanear seguido. Es un cache best-effort: si algo falla
(disco, json corrupto), simplemente se ignora y se hace el fetch normal.

Clave = sha256(url + params ordenados). Valor = JSON {fetched_at, status,
content_type, body}. Solo se cachean respuestas 2xx; nunca errores.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

from config import settings

logger = logging.getLogger(__name__)

_CACHE_DIR = settings.data_dir / "cache"


def _key(url: str, params: dict | None) -> str:
    basis = url
    if params:
        # Orden estable para que el mismo request mapee a la misma clave
        basis += "?" + "&".join(f"{k}={params[k]}" for k in sorted(params))
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _path(key: str) -> Path:
    return _CACHE_DIR / f"{key}.json"


def get_cached(url: str, params: dict | None) -> dict | None:
    """Devuelve {status, content_type, body} si hay entrada fresca; None si no."""
    if not settings.http_cache_enabled:
        return None
    p = _path(_key(url, params))
    try:
        if not p.exists():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    fetched_at = data.get("fetched_at", 0)
    ttl = settings.http_cache_ttl_hours * 3600
    if time.time() - fetched_at > ttl:
        return None
    return data


def set_cached(url: str, params: dict | None, *, status: int,
               content_type: str, body: str) -> None:
    """Guarda una respuesta 2xx en el cache. Best-effort: ignora fallos de disco."""
    if not settings.http_cache_enabled:
        return
    if not (200 <= status < 300):
        return
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _path(_key(url, params)).write_text(
            json.dumps({
                "fetched_at": time.time(),
                "status": status,
                "content_type": content_type,
                "body": body,
            }),
            encoding="utf-8",
        )
    except Exception as exc:
        logger.debug("http_cache: no se pudo guardar %s: %s", url, exc)
