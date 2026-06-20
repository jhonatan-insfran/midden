"""Helpers compartidos por los collectors de Wayback (wayback.py / wayback_sensitive.py).

Centraliza tres cosas para que ambos las usen igual:
  - snapshot_url(): el link al SNAPSHOT de Wayback (web.archive.org/web/<ts>/<url>),
    que muestra QUÉ se archivó realmente (la URL viva suele dar 404).
  - is_noise(): filtro de ruido — archivos estándar (ads.txt, /.well-known/*),
    links de marketing con parámetros de tracking (UTM, gclid...), assets estáticos
    (css/js/imágenes/fuentes) y URLs malformadas. Eso NO es un hallazgo.
  - check_liveness()/check_many(): chequeo HTTP rápido de si la URL histórica sigue
    accesible HOY (para no contar como exposición activa lo que ya no existe).

Es 100% sobre fuentes públicas; el chequeo de liveness es un GET liviano (timeout
corto, sin reintentos, acotado en cantidad y concurrencia).

También centraliza is_sensitive_historical(): qué ruta histórica es GENUINAMENTE
sensible (backup/.env/.sql/.git/dump/panel admin) y debe contar (medium/high) vs.
qué es benigno por diseño (/.well-known/*, assets de plugins/themes, imágenes) ->
info. Lo usan el inventario de Wayback y la (re)calibración del puntaje, para no
inflar el score con archivos públicos estándar.
"""
from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse

import httpx


# ── Snapshot de Wayback ───────────────────────────────────────────────────────

def snapshot_url(timestamp: str, original: str) -> str:
    """Link al snapshot archivado (lo que de verdad se guardó). Sin timestamp, usa el
    selector '*' (Wayback muestra todas las capturas)."""
    ts = (timestamp or "").strip()
    if ts and ts.isdigit():
        return f"https://web.archive.org/web/{ts}/{original}"
    return f"https://web.archive.org/web/*/{original}"


# ── Filtro de ruido ───────────────────────────────────────────────────────────

# Archivos estándar de sitio (no son hallazgos)
_NOISE_FILES = {
    "ads.txt", "app-ads.txt", "sellers.json", "humans.txt", "robots.txt",
    "browserconfig.xml", "manifest.json", "favicon.ico",
}
# Parámetros de tracking de marketing (la URL es una página normal con UTM)
_TRACKING_PARAMS = ("utm_", "gclid", "fbclid", "mc_eid", "mc_cid", "_ga=", "yclid",
                    "msclkid", "igshid", "spm=")
# Assets estáticos (recursos, no contenido a verificar)
_STATIC_EXT = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".bmp", ".tiff", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".swf",
    ".mp4", ".mp3", ".avi", ".mov", ".webm", ".ogg", ".m4a", ".wav",
)


def is_noise(url: str) -> bool:
    """True si la URL es RUIDO (no un hallazgo): malformada, archivo estándar,
    cualquier /.well-known/* (descubrimiento/políticas, público por diseño), link de
    marketing (UTM/gclid...) o asset estático."""
    if not url:
        return True
    low = url.lower()
    # Malformada / basura del CDX (comilla codificada, dos esquemas embebidos)
    if "%22" in low or '"' in url or low.count("://") > 1:
        return True
    try:
        p = urlparse(url)
    except Exception:
        return True
    path = (p.path or "").lower()
    fname = path.rsplit("/", 1)[-1]
    if fname in _NOISE_FILES:
        return True
    # Todo /.well-known/* es de descubrimiento/políticas y público por diseño
    # (openid-configuration, assetlinks.json, gpc.json, security.txt, ...): nunca un hallazgo.
    if "/.well-known/" in path:
        return True
    if path.endswith(_STATIC_EXT):
        return True
    q = (p.query or "").lower()
    if any(t in q for t in _TRACKING_PARAMS):
        return True
    return False


# ── Sensibilidad de rutas históricas (Wayback) ────────────────────────────────

# Patrones de rutas GENUINAMENTE sensibles: backups, dumps de BD, .env, repos .git,
# config con credenciales, paneles de admin/BD. Reflejan los SENSITIVE_PATTERNS de
# wayback_sensitive.py (la detección VERIFICADA con liveness); acá se usan solo para
# clasificar el INVENTARIO histórico y (re)calibrar el score. Todo lo demás —incluido
# /.well-known/*, assets estáticos de plugins/themes e imágenes— es benigno (info).
_SENSITIVE_HIST_RE = re.compile(
    r"\.env$|/\.env[\./]"                              # .env (credenciales de la app)
    r"|wp-config\.php"                                  # credenciales de WordPress
    r"|\.(sql|dump|db)(\?|$|\.gz|\.zip|\.bz2)"          # dump/backup de base de datos
    r"|\.(bak|backup|old|orig|save)$"                   # backups de código
    r"|\.(zip|tar\.gz|tgz|rar|7z)$"                     # comprimidos (código/db/backup)
    r"|\.git/(config|HEAD|COMMIT_EDITMSG)|/\.git/?$"    # repositorio Git expuesto
    r"|/phpmyadmin/?|/pma/?|/mysql/?|/adminer"          # paneles de base de datos
    r"|/wp-admin/?|/wp-login\.php"                       # panel de administración WordPress
    r"|/phpinfo\.php|/info\.php|/test\.php|/php_info\.php"  # phpinfo()
    r"|/xmlrpc\.php",                                    # XML-RPC de WordPress
    re.I,
)


def is_sensitive_historical(url: str) -> bool:
    """True SOLO si la ruta histórica es GENUINAMENTE sensible (backup, dump de BD,
    .env, repo .git, config con credenciales, panel admin/BD): debe contar (medium/high).
    Benigno por diseño (/.well-known/*, assets estáticos de plugins/themes, imágenes,
    páginas normales) o ruido -> False. Es la autoridad para (re)calibrar el inventario
    de Wayback sin re-escanear, así los archivos públicos estándar no inflan el puntaje."""
    if not url or is_noise(url):
        return False
    low = url.lower()
    path = (urlparse(url).path or "").lower()
    return bool(_SENSITIVE_HIST_RE.search(path) or _SENSITIVE_HIST_RE.search(low))


# ── Liveness (¿sigue accesible HOY?) ──────────────────────────────────────────

async def check_liveness(client: httpx.AsyncClient, url: str, timeout: float = 6.0) -> str:
    """¿La URL responde HOY? -> 'alive' | 'dead' | 'unknown'.
      alive   = 2xx/3xx (sigue accesible)
      dead    = 4xx/5xx (404, etc.: ya no está)
      unknown = timeout / error de red / URL inválida (no se pudo confirmar)
    Un solo GET, sin reintentos, timeout corto. Nunca lanza."""
    if not url or url.lower().count("://") != 1:
        return "unknown"
    try:
        r = await client.get(url, timeout=timeout, follow_redirects=True)
    except Exception:
        return "unknown"
    return "alive" if 200 <= r.status_code < 400 else "dead"


async def check_many(
    client: httpx.AsyncClient, urls: list[str], *,
    concurrency: int = 4, cap: int = 20, timeout: float = 6.0,
) -> dict[str, str]:
    """Liveness de varias URLs, ACOTADO (concurrencia + tope) para que sea rápido y no
    martille al objetivo. Las que excedan el tope quedan 'unknown'. Devuelve {url: estado}."""
    uniq = list(dict.fromkeys(urls))          # dedup preservando orden
    to_check = uniq[:cap]
    sem = asyncio.Semaphore(concurrency)

    async def _one(u: str) -> tuple[str, str]:
        async with sem:
            return u, await check_liveness(client, u, timeout)

    results: dict[str, str] = {}
    if to_check:
        results = dict(await asyncio.gather(*[_one(u) for u in to_check]))
    for u in uniq[cap:]:
        results[u] = "unknown"                # no chequeada -> requiere verificación
    return results
