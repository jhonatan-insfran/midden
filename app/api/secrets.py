"""Gestión de tokens / API keys desde la UI. Guardar / ver-enmascarado / borrar / probar.

El valor en claro NUNCA sale por estos endpoints (solo enmascarado). El almacenamiento
es local (data/secrets.json, fuera del repo)."""
from __future__ import annotations

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.core import secrets_store
from config import settings

router = APIRouter(prefix="/api/secrets", tags=["secrets"])


class SecretIn(BaseModel):
    value: str


def _one(key: str) -> dict:
    return next(s for s in secrets_store.status() if s["key"] == key)


@router.get("")
async def list_secrets() -> list[dict]:
    """Estado de todas las claves soportadas (enmascarado, nunca en claro)."""
    return secrets_store.status()


@router.put("/{key}")
async def save_secret(key: str, payload: SecretIn) -> dict:
    """Guarda el token localmente. Devuelve solo el estado enmascarado de esa clave."""
    if not secrets_store.is_supported(key):
        raise HTTPException(404, "Clave no soportada")
    secrets_store.set_secret(key, payload.value)
    return _one(key)


@router.delete("/{key}")
async def clear_secret(key: str) -> dict:
    """Borra el token guardado (vuelve a 'no configurado' o al fallback del .env)."""
    if not secrets_store.is_supported(key):
        raise HTTPException(404, "Clave no soportada")
    secrets_store.delete_secret(key)
    return _one(key)


@router.post("/{key}/test")
async def test_secret(key: str) -> dict:
    """Verificación autenticada liviana (sin exponer el token). Hoy: GitHub."""
    if not secrets_store.is_supported(key):
        raise HTTPException(404, "Clave no soportada")
    token = secrets_store.resolve(key)
    if not token:
        return {"ok": False, "detail": "Sin token configurado."}

    if key == "github_token":
        try:
            async with httpx.AsyncClient(timeout=12) as c:
                r = await c.get(
                    "https://api.github.com/rate_limit",
                    headers={"Authorization": f"Bearer {token}",
                             "User-Agent": settings.user_agent,
                             "Accept": "application/vnd.github+json"},
                )
            if r.status_code == 200:
                core = (r.json().get("resources") or {}).get("core") or {}
                return {"ok": True,
                        "detail": f"Token válido · {core.get('remaining', '?')}/{core.get('limit', '?')} requests restantes."}
            if r.status_code == 401:
                return {"ok": False, "detail": "Token inválido o revocado (401)."}
            return {"ok": False, "detail": f"GitHub respondió {r.status_code}."}
        except Exception as exc:
            return {"ok": False, "detail": f"No se pudo verificar ({exc.__class__.__name__})."}

    if key == "virustotal_api_key":
        # Verificación liviana: 1 request al report de un dominio conocido (consume 1 de cuota).
        try:
            async with httpx.AsyncClient(timeout=12) as c:
                r = await c.get("https://www.virustotal.com/api/v3/domains/google.com",
                                headers={"x-apikey": token, "User-Agent": settings.user_agent})
            if r.status_code == 200:
                return {"ok": True, "detail": "Key válida (VirusTotal respondió OK)."}
            if r.status_code == 401:
                return {"ok": False, "detail": "Key inválida o revocada (401)."}
            if r.status_code == 429:
                return {"ok": True, "detail": "Key válida, pero cuota agotada (429). Reintentá más tarde."}
            return {"ok": False, "detail": f"VirusTotal respondió {r.status_code}."}
        except Exception as exc:
            return {"ok": False, "detail": f"No se pudo verificar ({exc.__class__.__name__})."}

    if key == "urlhaus_auth_key":
        try:
            async with httpx.AsyncClient(timeout=12) as c:
                r = await c.post("https://urlhaus-api.abuse.ch/v1/host/",
                                 data={"host": "google.com"},
                                 headers={"Auth-Key": token, "User-Agent": settings.user_agent})
            qs = ""
            try:
                qs = (r.json() or {}).get("query_status", "") if r.status_code == 200 else ""
            except Exception:
                qs = ""
            if r.status_code == 200 and qs in ("ok", "no_results"):
                return {"ok": True, "detail": f"Auth-Key válida (URLhaus: {qs})."}
            if r.status_code in (401, 403) or "auth" in (qs or "").lower():
                return {"ok": False, "detail": "Auth-Key inválida."}
            return {"ok": False, "detail": f"URLhaus respondió {r.status_code} ({qs or 's/d'})."}
        except Exception as exc:
            return {"ok": False, "detail": f"No se pudo verificar ({exc.__class__.__name__})."}

    return {"ok": False, "detail": "Esta clave no tiene prueba disponible."}
