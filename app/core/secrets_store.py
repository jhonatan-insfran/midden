"""Almacén LOCAL de tokens / API keys, gestionable desde la UI.

Se guarda en data/secrets.json (la carpeta data/ está gitignored: FUERA del repo). El
colector lee de acá PRIMERO y, si no hay, cae al .env (settings) — así nada queda
hardcodeado en el código.

SEGURIDAD (no negociable):
  - El valor en claro NUNCA se loggea, exporta ni se devuelve al frontend: solo se
    expone ENMASCARADO (últimos 4). `resolve()` es el único que devuelve el valor real,
    y lo usan únicamente los colectores / la prueba autenticada.
  - ESCALABLE: soportar una clave nueva = agregar un dict a SUPPORTED.
"""
from __future__ import annotations

import json
import threading

from config import settings

_LOCK = threading.Lock()


def _path():
    return settings.data_dir / "secrets.json"


# Registro de claves soportadas. `env` = atributo de settings (.env) usado como fallback.
# `test` = la clave soporta el botón "Probar" (verificación autenticada liviana).
SUPPORTED: list[dict] = [
    {"key": "github_token", "label": "GitHub token", "env": "github_token", "test": True,
     "hint": "Code Search de secretos en repos públicos (ghp_… o github_pat_…)."},
    {"key": "hibp_api_key", "label": "Have I Been Pwned", "env": "hibp_api_key", "test": False,
     "hint": "Metadatos de brechas por email (breachedaccount)."},
    {"key": "otx_api_key", "label": "AlienVault OTX", "env": "otx_api_key", "test": False,
     "hint": "Pasivo DNS / indicadores de amenaza."},
    {"key": "urlscan_api_key", "label": "URLScan.io", "env": "urlscan_api_key", "test": False,
     "hint": "Búsquedas históricas de URLs / dominios."},
    {"key": "shodan_api_key", "label": "Shodan", "env": "shodan_api_key", "test": False,
     "hint": "Pivote por favicon (InternetDB no requiere key)."},
    {"key": "leakcheck_api_key", "label": "LeakCheck PRO", "env": "leakcheck_api_key", "test": False,
     "hint": "Credenciales filtradas (el tier público es sin key)."},
    {"key": "virustotal_api_key", "label": "VirusTotal", "env": "virustotal_api_key", "test": True,
     "hint": "Reputación de dominio (motores que lo marcan). Gratuita: 4 req/min, 500/día."},
    {"key": "urlhaus_auth_key", "label": "URLhaus (abuse.ch)", "env": "urlhaus_auth_key", "test": True,
     "hint": "URLs de malware asociadas al host (online/offline). Auth-Key gratuita."},
    {"key": "grayhatwarfare_api_key", "label": "GrayhatWarfare", "env": "grayhatwarfare_api_key", "test": False,
     "hint": "Buckets públicos S3/Azure/GCS por nombre de org/dominio (free tier). Solo índice, no contenido."},
    {"key": "securitytrails_api_key", "label": "SecurityTrails", "env": "securitytrails_api_key", "test": False,
     "hint": "Subdominios históricos / DNS pasivo (free tier). Para hallar subdominios olvidados."},
    {"key": "gitlab_token", "label": "GitLab token", "env": "gitlab_token", "test": False,
     "hint": "Code search de secretos en GitLab (read_api). OJO: la búsqueda global de código "
             "requiere GitLab Advanced Search (PLAN PAGO); en cuenta free da 403 aunque el token "
             "sea válido. Collector opt-in (off por defecto); en free usar el de GitHub."},
]
_BY_KEY = {s["key"]: s for s in SUPPORTED}


def is_supported(key: str) -> bool:
    return key in _BY_KEY


def _load() -> dict:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save(data: dict) -> None:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    tmp = _path().with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(_path())   # escritura atómica


def get_local(key: str) -> str | None:
    """Valor guardado localmente (sin fallback al .env). None si no hay."""
    v = _load().get(key)
    return v.strip() if (isinstance(v, str) and v.strip()) else None


def _env_value(key: str) -> str | None:
    attr = _BY_KEY.get(key, {}).get("env", key)
    v = (getattr(settings, attr, "") or "").strip()
    return v or None


def resolve(key: str) -> str:
    """Valor EFECTIVO: local primero, luego .env. '' si ninguno. Único punto que
    devuelve el valor en claro (lo consumen colectores / prueba, nunca el frontend)."""
    return get_local(key) or _env_value(key) or ""


def set_secret(key: str, value: str) -> None:
    if not is_supported(key):
        raise KeyError(key)
    value = (value or "").strip()
    with _LOCK:
        data = _load()
        if value:
            data[key] = value
        else:
            data.pop(key, None)
        _save(data)


def delete_secret(key: str) -> None:
    if not is_supported(key):
        raise KeyError(key)
    with _LOCK:
        data = _load()
        if data.pop(key, None) is not None:
            _save(data)


def mask(value: str | None) -> str | None:
    """'••••••1234' (solo últimos 4). None si no hay valor."""
    if not value:
        return None
    v = value.strip()
    return "•" * 6 + (v[-4:] if len(v) >= 4 else v)


def status() -> list[dict]:
    """Estado para la UI por clave. NUNCA incluye el valor en claro, solo enmascarado."""
    local = _load()
    out: list[dict] = []
    for meta in SUPPORTED:
        k = meta["key"]
        lv = local.get(k)
        lv = lv.strip() if (isinstance(lv, str) and lv.strip()) else None
        ev = _env_value(k)
        eff = lv or ev
        out.append({
            "key": k, "label": meta["label"], "hint": meta.get("hint", ""),
            "configured": bool(eff),
            "source": "local" if lv else ("env" if ev else None),
            "masked": mask(eff),
            "can_test": bool(meta.get("test")),
        })
    return out
