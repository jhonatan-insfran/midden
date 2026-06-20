"""Wayback Sensitive Files — archivos sensibles en Wayback Machine, VERIFICADOS.

Consulta el CDX de Wayback con patrones específicos (config, backups, paneles, .git,
.env...) y, para cada match, hace dos cosas clave:
  1. Adjunta el link al SNAPSHOT (web.archive.org/web/<ts>/<url>) — lo que de verdad
     se archivó (la URL viva suele dar 404).
  2. Verifica LIVENESS: ¿la URL sigue accesible HOY?
       - sigue VIVA  -> hallazgo ACTIVO (category=exposure, severidad media, con
         evidencia) — esto SÍ cuenta.
       - 404 / no responde / no se pudo confirmar -> HISTÓRICO (category=archive,
         severidad info) — "requiere verificación", NO infla el conteo/severidad.

Además filtra el RUIDO (ads.txt, /.well-known/*, assets, UTM, URLs malformadas).
100% sobre fuentes públicas; el chequeo de liveness es un GET liviano y acotado.
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.collectors.passive._wayback_common import check_many, is_noise, snapshot_url

CDX_URL = "http://web.archive.org/cdx/search/cdx"

# ── Patrones de archivos sensibles ────────────────────────────────────────────
# (patron_url, severidad, titulo, descripcion, recomendacion)
SENSITIVE_PATTERNS: list[tuple[str, str, str, str, str]] = [
    # Archivos de configuración con credenciales
    (
        r"\.env$|/\.env[\./]",
        "high",
        "Archivo .env expuesto (posibles credenciales)",
        "Se detectó un archivo .env en el historial público de Wayback Machine. "
        "Estos archivos suelen contener contraseñas de base de datos, claves de API "
        "y otros secretos de la aplicación.",
        "Eliminar el archivo .env del directorio web, agregar al .gitignore y "
        "rotar todas las credenciales que pudiera haber contenido.",
    ),
    (
        r"wp-config\.php",
        "high",
        "wp-config.php expuesto (credenciales WordPress)",
        "Se detectó el archivo de configuración principal de WordPress en Wayback. "
        "Contiene usuario y contraseña de la base de datos.",
        "Mover wp-config.php fuera del directorio web y asegurarse de que no "
        "sea accesible públicamente.",
    ),
    (
        r"\.(sql|dump|db)(\?|$|\.gz|\.zip|\.bz2)",
        "high",
        "Backup de base de datos expuesto",
        "Se encontró un archivo de backup de base de datos indexado en Wayback Machine. "
        "Puede contener toda la información de la empresa, usuarios y contraseñas.",
        "Eliminar el archivo del directorio web, verificar acceso y rotar credenciales "
        "si fue accesible. No almacenar backups en directorios públicos.",
    ),
    (
        r"\.(bak|backup|old|orig|save)$",
        "medium",
        "Archivo de backup expuesto",
        "Se encontró un archivo de backup en el historial de Wayback Machine. "
        "Los backups de código fuente pueden revelar lógica interna, claves y credenciales.",
        "Eliminar archivos de backup del directorio web. Usar sistemas de versionado "
        "(Git) en lugar de backups manuales con sufijos .bak o .old.",
    ),
    (
        r"\.git/(config|HEAD|COMMIT_EDITMSG)|/\.git/?$",
        "high",
        "Repositorio Git expuesto (.git/)",
        "El directorio .git del repositorio de código fuente está accesible "
        "públicamente. Permite descargar todo el código fuente de la aplicación, "
        "historial de commits y posiblemente credenciales hardcodeadas.",
        "Configurar el servidor web para bloquear el acceso al directorio .git. "
        "Agregar regla en .htaccess o configuración de Nginx.",
    ),
    (
        r"/phpmyadmin/?|/pma/?|/mysql/?|/adminer",
        "high",
        "Panel phpMyAdmin / Adminer expuesto",
        "Se detectó un panel de administración de base de datos (phpMyAdmin o Adminer) "
        "accesible públicamente. Si las credenciales son débiles o predeterminadas, "
        "un atacante puede acceder a toda la base de datos.",
        "Restringir el acceso a phpMyAdmin/Adminer por IP o moverlo a un puerto "
        "no estándar. Nunca dejarlo accesible desde internet sin autenticación adicional.",
    ),
    (
        r"/wp-admin/?|/wp-login\.php",
        "medium",
        "Panel de administración WordPress expuesto",
        "El panel de administración de WordPress está indexado en Wayback Machine "
        "y es accesible públicamente. Es un objetivo frecuente de ataques de fuerza bruta.",
        "Considerar limitar el acceso a /wp-admin/ por IP, usar autenticación "
        "de dos factores y un plugin de protección de login.",
    ),
    (
        r"/phpinfo\.php|/info\.php|/test\.php|/php_info\.php",
        "high",
        "phpinfo() expuesto",
        "Se detectó una página phpinfo() accesible. Revela la configuración completa "
        "del servidor, versiones de PHP, módulos cargados, variables de entorno "
        "y posiblemente rutas del sistema.",
        "Eliminar inmediatamente los archivos phpinfo.php, info.php o test.php "
        "del servidor de producción.",
    ),
    (
        r"\.(zip|tar\.gz|tgz|rar|7z)$",
        "medium",
        "Archivo comprimido expuesto",
        "Se encontró un archivo comprimido en el historial de Wayback. "
        "Puede contener código fuente, bases de datos o backups del sitio.",
        "Verificar si el archivo sigue accesible y, si es así, eliminarlo del "
        "directorio público del servidor.",
    ),
    (
        r"/xmlrpc\.php",
        "low",
        "XML-RPC de WordPress habilitado",
        "XML-RPC es una interfaz de WordPress que puede ser usada para ataques "
        "de fuerza bruta amplificados (un intento = miles de contraseñas probadas).",
        "Deshabilitar XML-RPC si no se usa (common en WordPress). "
        "Usar un plugin de seguridad o agregar regla en .htaccess.",
    ),
]

import re as _re


def _matches_patterns(url: str) -> tuple[str, str, str, str, str] | None:
    """Retorna el primer patrón que coincida con la URL."""
    for pattern, severity, title, description, recommendation in SENSITIVE_PATTERNS:
        if _re.search(pattern, url, _re.I):
            return severity, title, description, recommendation, pattern
    return None


class WaybackSensitiveCollector(BaseCollector):
    name = "wayback_sensitive"
    category = "exposure"
    # Igual que wayback: archive.org es inestable, reintentar con paciencia.
    max_retries = 8
    retry_backoff_start = 3.0
    retry_backoff_cap = 20.0
    request_timeout = 30.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # Consulta CDX filtrando solo URLs con status 200/301/302 archivado
        params = {
            "url": f"*.{domain}/*",
            "output": "json",
            "collapse": "urlkey",
            "fl": "original,statuscode,mimetype,timestamp",
            "limit": "500",
            "filter": "statuscode:200|301|302",
        }
        try:
            data = await self.get(client, CDX_URL, params=params, expect="json")
        except Exception:
            return []
        if not isinstance(data, list) or len(data) < 2:
            return []

        # 1) Recolectar candidatos: matchean un patrón sensible, no son ruido,
        #    deduplicados por patrón (un hallazgo por tipo).
        candidates: list[dict] = []
        seen_patterns: set[str] = set()
        seen_urls: set[str] = set()
        for row in data[1:]:
            original = row[0] if row else ""
            if not original or original in seen_urls:
                continue
            seen_urls.add(original)
            if is_noise(original):
                continue
            path = urlparse(original).path.lower()
            match = _matches_patterns(path) or _matches_patterns(original.lower())
            if not match:
                continue
            severity, title, description, recommendation, pattern = match
            dedup_key = f"{pattern}|{domain}"
            if dedup_key in seen_patterns:
                continue
            seen_patterns.add(dedup_key)
            candidates.append({
                "original": original,
                "timestamp": row[3] if len(row) > 3 else "",
                "severity": severity, "title": title, "description": description,
                "recommendation": recommendation, "pattern": pattern,
            })

        # 2) Verificar liveness HOY (acotado: pocos candidatos tras la dedup por patrón)
        live = await check_many(client, [c["original"] for c in candidates])

        # 3) Armar hallazgos según el estado de hoy
        findings: list[FindingData] = []
        for c in candidates:
            original, pattern = c["original"], c["pattern"]
            snap = snapshot_url(c["timestamp"], original)
            state = live.get(original, "unknown")

            if state == "alive":
                # Sigue accesible HOY -> exposición ACTIVA (cuenta). Cap a media: que
                # responda 200 no garantiza que el recurso sensible siga ahí (puede ser
                # un 200 genérico); por eso se mantiene conservador.
                sev = "medium" if c["severity"] in ("high", "medium") else c["severity"]
                findings.append(FindingData(
                    category="exposure", source=self.name, severity=sev,
                    title=f"{c['title']} — sigue accesible hoy",
                    description=(
                        c["description"] + "\n\nVERIFICADO: la URL TODAVÍA RESPONDE hoy "
                        "(visto primero en Wayback). Puede ser el recurso vigente o un 200 "
                        "genérico: confirmar manualmente con el snapshot."
                    ),
                    evidence=f"URL viva (responde hoy): {original}\nSnapshot Wayback: {snap}",
                    recommendation=c["recommendation"],
                    fingerprint=f"exposure|wayback_sensitive|{pattern}|{domain}",
                ))
            else:
                # 404 / no responde / no confirmable -> HISTÓRICO, NO cuenta (info).
                estado = ("no accesible hoy (404 / inactiva)" if state == "dead"
                          else "no se pudo confirmar hoy")
                findings.append(FindingData(
                    category="archive", source=self.name, severity="info",
                    title=f"{c['title']} — histórico, {estado}",
                    description=(
                        c["description"] + f"\n\nHISTÓRICO: detectado en Wayback pero "
                        f"{estado}. Requiere verificación manual; NO se cuenta como "
                        "exposición activa."
                    ),
                    evidence=f"Snapshot Wayback (lo archivado): {snap}\nURL histórica: {original}",
                    recommendation=c["recommendation"],
                    fingerprint=f"archive|wayback_sensitive_hist|{pattern}|{domain}",
                ))

        return findings
