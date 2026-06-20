"""Tech Fingerprint — Detección de tecnología y versiones con CVE linking.

Identifica el CMS, framework y versión del servidor a partir de cabeceras HTTP,
meta-tags del HTML, cookies y rutas conocidas en Wayback Machine.

Si detecta una versión, consulta la API gratuita de CIRCL (cve.circl.lu)
para buscar CVEs conocidos para esa tecnología. Solo retiene CVEs con
CVSS >= 7.0 para evitar ruido.

100% pasivo. Sin key. Sin costo.
CVE data: https://cve.circl.lu (CIRCL Luxembourg, API pública)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta

import httpx
from sqlalchemy import select

from app.collectors.base import BaseCollector, FindingData
from app.core.kev import refresh_kev
from storage.database import get_session
from storage.models import CveCache

# ── Firmas de detección ────────────────────────────────────────────────────────

@dataclass
class TechSignature:
    name: str          # nombre para el finding y para buscar en CIRCL
    vendor: str        # vendor para CIRCL API (ej: "wordpress", "apache")
    product: str       # producto para CIRCL API (ej: "wordpress", "http_server")
    # Regex sobre headers/HTML para detectar presencia
    patterns: list[tuple[str, str]]  # (campo, regex) campo: header_server, header_x_powered_by, html_meta, html_body, cookie
    # Regex para extraer versión del match
    version_regex: str | None = None


SIGNATURES: list[TechSignature] = [
    TechSignature(
        name="WordPress",
        vendor="wordpress",
        product="wordpress",
        patterns=[
            ("html_body", r"wp-content/"),
            ("html_body", r"wp-includes/"),
            ("html_meta", r'generator.*?WordPress'),
        ],
        # Exige la palabra completa "WordPress" + versión (el generator: "WordPress 6.4.2").
        # NO "wp" suelto: evita agarrar el ?ver= de assets como si fuera la versión del CMS.
        version_regex=r'WordPress\s+([\d.]+)',
    ),
    TechSignature(
        name="Joomla",
        vendor="joomla",
        product="joomla!",
        patterns=[
            ("html_body", r'/components/com_'),
            ("html_meta", r'generator.*?Joomla'),
        ],
        version_regex=r'Joomla[\s!]*?([\d.]+)',
    ),
    TechSignature(
        name="Drupal",
        vendor="drupal",
        product="drupal",
        patterns=[
            ("html_body", r'/sites/default/files/'),
            ("html_meta", r'generator.*?Drupal'),
            ("header_x_generator", r'Drupal'),
        ],
        version_regex=r'Drupal\s*([\d.]+)',
    ),
    TechSignature(
        name="PHP",
        vendor="php",
        product="php",
        patterns=[
            ("header_x_powered_by", r'PHP'),
        ],
        version_regex=r'PHP/([\d.]+)',
    ),
    TechSignature(
        name="Apache HTTP Server",
        vendor="apache",
        product="http_server",
        patterns=[
            ("header_server", r'Apache'),
        ],
        version_regex=r'Apache/([\d.]+)',
    ),
    TechSignature(
        name="Nginx",
        vendor="nginx",
        product="nginx",
        patterns=[
            ("header_server", r'nginx'),
        ],
        version_regex=r'nginx/([\d.]+)',
    ),
    TechSignature(
        name="Microsoft IIS",
        vendor="microsoft",
        product="internet_information_services",
        patterns=[
            ("header_server", r'Microsoft-IIS'),
        ],
        version_regex=r'Microsoft-IIS/([\d.]+)',
    ),
    TechSignature(
        name="ASP.NET",
        vendor="microsoft",
        product="asp.net",
        patterns=[
            ("header_x_aspnet_version", r'.+'),
            ("header_x_aspnetmvc_version", r'.+'),
        ],
        version_regex=r'([\d.]+)',
    ),
    TechSignature(
        name="OpenSSL",
        vendor="openssl",
        product="openssl",
        patterns=[
            ("header_server", r'OpenSSL'),
        ],
        version_regex=r'OpenSSL/([\d.]+[a-z]*)',
    ),
]

# Versiones conocidas EOL (sin soporte) — generan finding aunque no haya CVE
EOL_VERSIONS: dict[str, list[tuple[str, str]]] = {
    # formato: nombre_tech → [(version_max_EOL, fecha_EOL)]
    "PHP": [
        ("5.6", "2018-12-31"), ("7.0", "2018-12-03"), ("7.1", "2019-12-01"),
        ("7.2", "2020-11-30"), ("7.3", "2021-12-06"), ("7.4", "2022-11-28"),
    ],
    "WordPress": [
        ("4.9", "2022-01-01"), ("5.0", "2022-01-01"), ("5.1", "2022-01-01"),
        ("5.2", "2022-01-01"), ("5.3", "2022-01-01"), ("5.4", "2022-01-01"),
        ("5.5", "2022-01-01"), ("5.6", "2023-01-01"), ("5.7", "2023-01-01"),
        ("5.8", "2023-01-01"), ("5.9", "2023-01-01"), ("6.0", "2024-01-01"),
    ],
    "Apache HTTP Server": [
        ("2.2", "2017-12-31"), ("2.4.0", "2015-01-01"),
    ],
    "Microsoft IIS": [
        ("6.0", "2015-07-14"), ("7.0", "2020-01-14"), ("7.5", "2020-01-14"),
    ],
}

CIRCL_API = "https://cve.circl.lu/api/search/{vendor}/{product}"
MIN_CVSS = 7.0  # Solo CVEs de severidad alta o crítica

# Mayor "major" PLAUSIBLE por tecnología. El generator del HTML es SPOOFEABLE: si el número
# supera la rama real (p.ej. "WordPress 7.0" cuando la actual es 6.x), NO afirmamos el número
# (se reporta "versión no confirmada") ni se buscan CVEs sobre una versión inexistente.
# Subir el tope cuando salga una rama mayor nueva.
MAX_PLAUSIBLE_MAJOR: dict[str, int] = {
    "WordPress": 6,   # rama actual 6.x (2026); WordPress 7 todavía no existe
}


def _plausible_version(tech: str, version: str | None) -> str | None:
    """Devuelve la versión si es plausible para esa tecnología, o None si el número es
    inverosímil (generator falsificado/erróneo). None -> 'versión no confirmada'."""
    if not version:
        return None
    cap = MAX_PLAUSIBLE_MAJOR.get(tech)
    if cap is not None:
        try:
            major = int(version.split(".")[0])
        except (ValueError, IndexError):
            return None
        if major <= 0 or major > cap:
            return None
    return version


class TechFingerprintCollector(BaseCollector):
    name = "tech_fingerprint"
    category = "tech"
    request_timeout = 15.0
    max_retries = 2
    # Espaciado para no martillar CIRCL API
    rate_limit_seconds = 0.5

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        findings: list[FindingData] = []

        # ── 1. Obtener la página principal ────────────────────────────────────
        html_body = ""
        headers_lower: dict[str, str] = {}
        used_url = f"https://{domain}"

        for url in (f"https://{domain}", f"http://{domain}"):
            try:
                r = await client.get(url, timeout=self.request_timeout,
                                     follow_redirects=True)
                html_body = r.text[:150_000]  # primeros 150kb
                headers_lower = {k.lower(): v for k, v in r.headers.items()}
                used_url = url
                break
            except httpx.HTTPError:
                continue

        if not html_body and not headers_lower:
            return []

        # ── 2. Construir el contexto para las firmas ───────────────────────────
        ctx: dict[str, str] = {
            "header_server":            headers_lower.get("server", ""),
            "header_x_powered_by":      headers_lower.get("x-powered-by", ""),
            "header_x_generator":       headers_lower.get("x-generator", ""),
            "header_x_aspnet_version":  headers_lower.get("x-aspnet-version", ""),
            "header_x_aspnetmvc_version": headers_lower.get("x-aspnetmvc-version", ""),
            "html_meta":                " ".join(re.findall(r'<meta[^>]+>', html_body, re.I)),
            "html_body":                html_body,
            "cookie":                   headers_lower.get("set-cookie", ""),
        }

        # ── 3. Detectar tecnologías ────────────────────────────────────────────
        # (sig, version_validada, version_no_confirmada)
        detected: list[tuple[TechSignature, str | None, bool]] = []
        for sig in SIGNATURES:
            matched = False
            raw_version: str | None = None
            for field_key, pattern in sig.patterns:
                text = ctx.get(field_key, "")
                m = re.search(pattern, text, re.I)
                if m:
                    matched = True
                    if sig.version_regex and not raw_version:
                        vm = re.search(sig.version_regex, text, re.I)
                        if vm:
                            raw_version = vm.group(1)
                    break
            if matched:
                version = _plausible_version(sig.name, raw_version)
                # Se leyó un número pero es inverosímil (generator falso) -> no confirmar.
                unconfirmed = bool(raw_version) and version is None
                detected.append((sig, version, unconfirmed))

        # KEV (CISA): para elevar los CVE explotados de verdad y degradar el resto a
        # "potencial". Si falla la red, queda set vacío (todo potencial: lado seguro).
        kev = await refresh_kev(client)

        # ── 4. Generar findings de detección y buscar CVEs ─────────────────────
        for sig, version, unconfirmed in detected:
            # Finding base: detección de tecnología
            is_eol = _is_eol(sig.name, version) if version else False

            if version:
                ver_label = f" {version}"
            elif unconfirmed:
                ver_label = " (versión no confirmada)"
            else:
                ver_label = ""

            findings.append(FindingData(
                category="tech",
                source=self.name,
                severity="medium" if is_eol else "low",
                title=f"Tecnología detectada: {sig.name}{ver_label}",
                description=(
                    f"El sitio {used_url} corre {sig.name}"
                    + (f" versión {version}" if version
                       else " (el sitio reporta una versión que no corresponde a ninguna release "
                            "conocida; probablemente falsificada/oculta: no se confirma)" if unconfirmed
                       else "")
                    + (" — versión sin soporte oficial (EOL)." if is_eol else ".")
                ),
                evidence=(
                    f"Detectado en: {used_url}\n"
                    + (f"Versión: {version}\n" if version else "")
                    + ("EOL: sí — sin parches de seguridad desde la fecha de fin de vida." if is_eol else "")
                ),
                recommendation=(
                    f"Actualizar {sig.name} a la última versión estable." if is_eol else
                    f"Considerar ocultar la versión de {sig.name} en la respuesta HTTP."
                ),
                fingerprint=f"tech|detect|{sig.name.lower().replace(' ', '_')}|{domain}",
            ))

            # CVE lookup solo con versión VÁLIDA (no sobre un número inverosímil)
            if version:
                cve_findings = await self._fetch_cves(
                    client, sig, version, domain, kev
                )
                findings.extend(cve_findings)

        return findings

    async def _fetch_cves(
        self,
        client: httpx.AsyncClient,
        sig: TechSignature,
        version: str,
        domain: str,
        kev: set[str],
    ) -> list[FindingData]:
        """Consulta CIRCL CVE API y filtra CVEs que afectan la versión detectada.
        Usa caché local de SQLite para evitar consultas repetidas y rate-limiting."""
        cves_data = None
        cache_entry = None
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        # 1. Intentar cargar desde el caché local (sesión corta)
        try:
            async with get_session() as session:
                stmt = select(CveCache).where(
                    CveCache.vendor == sig.vendor,
                    CveCache.product == sig.product
                )
                res = await session.execute(stmt)
                db_entry = res.scalar_one_or_none()
                if db_entry:
                    cache_entry = {
                        "id": db_entry.id,
                        "vendor": db_entry.vendor,
                        "product": db_entry.product,
                        "cves_json": db_entry.cves_json,
                        "updated_at": db_entry.updated_at
                    }
                    if (now - db_entry.updated_at) < timedelta(days=7):
                        cves_data = _normalize_circl(json.loads(db_entry.cves_json))
                        self._log.debug("Caché hit para %s/%s", sig.vendor, sig.product)
        except Exception as exc:
            self._log.warning("Error leyendo base de datos de caché de CVEs: %s", exc)

        # 2. Si no hay cves_data (miss o expirado), hacer el request de red fuera de la sesión
        if cves_data is None:
            url = CIRCL_API.format(vendor=sig.vendor, product=sig.product)
            api_data = None
            try:
                self._log.info("Caché miss/expirado para %s/%s. Consultando CIRCL API...", sig.vendor, sig.product)
                api_data = await self.get(client, url, expect="json", max_retries=2)
            except Exception as exc:
                self._log.warning("Fallo al obtener CVEs para %s/%s desde CIRCL: %s", sig.vendor, sig.product, exc)

            normalized = _normalize_circl(api_data) if api_data is not None else []
            if normalized:
                cves_data = normalized
                # Guardar/actualizar en caché la lista YA normalizada (sesión corta)
                try:
                    async with get_session() as session:
                        if cache_entry:
                            # Re-obtener el registro en esta sesión para actualizarlo
                            stmt = select(CveCache).where(CveCache.id == cache_entry["id"])
                            res = await session.execute(stmt)
                            db_entry = res.scalar_one_or_none()
                            if db_entry:
                                db_entry.cves_json = json.dumps(normalized)
                                db_entry.updated_at = now
                        else:
                            new_cache = CveCache(
                                vendor=sig.vendor,
                                product=sig.product,
                                cves_json=json.dumps(normalized),
                                updated_at=now
                            )
                            session.add(new_cache)
                except Exception as exc:
                    self._log.warning("Error al guardar caché de CVEs en base de datos: %s", exc)
            else:
                # Respuesta vacia/no parseable: usar caché expirado como fallback si existe
                if api_data is not None:
                    self._log.info("CIRCL sin CVEs parseables para %s/%s", sig.vendor, sig.product)
                if cache_entry:
                    self._log.info("Usando caché expirado como fallback para %s/%s", sig.vendor, sig.product)
                    cves_data = _normalize_circl(json.loads(cache_entry["cves_json"]))

        if not cves_data or not isinstance(cves_data, list):
            return []

        # Priorizar los CVE de mayor CVSS (el cap de abajo se queda con los peores)
        cves_data = sorted(cves_data, key=lambda c: float(c.get("cvss", 0) or 0), reverse=True)

        findings: list[FindingData] = []
        major_minor = ".".join(version.split(".")[:2])

        for cve in cves_data:
            if not isinstance(cve, dict):
                continue
            cvss = float(cve.get("cvss", 0) or cve.get("cvss3", 0) or 0)
            if cvss < MIN_CVSS:
                continue
            cve_id = cve.get("id", "")
            summary = cve.get("summary", "")
            # Verificar si la descripción menciona la versión o si es general
            version_mentioned = (
                major_minor in summary
                or version in summary
                or "before" in summary.lower()
                or "prior to" in summary.lower()
                or not any(c.isdigit() for c in summary)  # sin versión específica = aplica a todas
            )
            if not version_mentioned:
                continue

            # KEV (explotada de verdad) -> ALTA y aparte. Resto -> POTENCIAL por versión
            # (el match es por versión y suele estar mitigado por backports/config; no es
            # una vulnerabilidad confirmada). Severidad del potencial SEGÚN CVSS: crítico
            # (>=9) -> MEDIA (para que el riesgo crítico cuente en el puntaje sin afirmar
            # "confirmado"); alto (7-9) -> BAJA.
            is_kev = cve_id.upper() in kev
            potential_sev = "medium" if cvss >= 9.0 else "low"
            if is_kev:
                findings.append(FindingData(
                    category="tech",
                    source=self.name,
                    severity="high",
                    title=f"{cve_id} — {sig.name} {version} (CISA KEV, explotada activamente)",
                    description=(
                        f"{sig.name} {version} es afectado por {cve_id}, una CVE del catálogo "
                        f"CISA KEV (se explota en la vida real). Prioritaria. {summary[:260]}"
                    ),
                    evidence=(
                        f"CVE: {cve_id} (CISA KEV)\n"
                        f"Tecnología: {sig.name} {version}\n"
                        f"CVSS Score: {cvss:.1f}\n"
                        f"Referencia: https://nvd.nist.gov/vuln/detail/{cve_id}"
                    ),
                    recommendation=(
                        f"Parchear con prioridad: actualizar {sig.name}. Esta CVE se explota "
                        f"activamente. Ver https://nvd.nist.gov/vuln/detail/{cve_id}"
                    ),
                    fingerprint=f"tech|kev|{cve_id}|{domain}",
                ))
            else:
                findings.append(FindingData(
                    category="tech",
                    source=self.name,
                    severity=potential_sev,
                    title=f"{cve_id} — {sig.name} {version} (CVSS {cvss:.1f}, potencial por versión)",
                    description=(
                        f"CVE asociada a la versión {sig.name} {version}: {summary[:260]} "
                        "POTENCIAL, no confirmada: puede estar mitigada por parches backporteados, "
                        "configuración o por no usar la función afectada. Requiere verificación."
                    ),
                    evidence=(
                        f"CVE: {cve_id} (asociada a la versión, requiere verificación)\n"
                        f"Tecnología: {sig.name} {version}\n"
                        f"CVSS Score: {cvss:.1f}\n"
                        f"Referencia: https://nvd.nist.gov/vuln/detail/{cve_id}"
                    ),
                    recommendation=(
                        f"Verificar si aplica (versión real y función activa). Como medida sólida, "
                        f"actualizar {sig.name} a la última versión estable."
                    ),
                    fingerprint=f"tech|cve|{cve_id}|{domain}",
                ))

            if len(findings) >= 6:  # tope por tecnología para no saturar
                break

        return findings


def _cve5_to_norm(rec: dict) -> dict | None:
    """Normaliza un registro CVE 5.x (formato actual de CIRCL) a {id, summary, cvss}."""
    if not isinstance(rec, dict):
        return None
    cve_id = (rec.get("cveMetadata") or {}).get("cveId") or ""
    if not cve_id:
        return None
    containers = rec.get("containers") or {}
    cna = containers.get("cna") or {}
    # Resumen: primera descripcion en ingles
    summary = ""
    for d in (cna.get("descriptions") or []):
        if isinstance(d, dict) and (d.get("lang") or "").lower().startswith("en") and d.get("value"):
            summary = d["value"]
            break
    # CVSS: mayor baseScore entre las metricas de cna y adp (cvssV4_0/V3_1/V3_0/V2_0)
    cvss = 0.0
    metric_sets = list(cna.get("metrics") or [])
    for adp in (containers.get("adp") or []):
        metric_sets += list((adp or {}).get("metrics") or [])
    for m in metric_sets:
        if not isinstance(m, dict):
            continue
        for k, v in m.items():
            if k.lower().startswith("cvssv") and isinstance(v, dict):
                try:
                    cvss = max(cvss, float(v.get("baseScore", 0) or 0))
                except (TypeError, ValueError):
                    pass
    return {"id": cve_id, "summary": summary, "cvss": cvss}


def _normalize_circl(api_data) -> list[dict]:
    """Normaliza la respuesta de CIRCL a una lista de {id, summary, cvss}, soportando
    el formato NUEVO ({'results': {'nvd': [[id, rec], ...], 'cvelistv5': [...]}}) y el
    VIEJO (lista plana de dicts con id/summary/cvss). Deduplica por CVE."""
    # Formato viejo: lista plana
    if isinstance(api_data, list):
        out = []
        for c in api_data:
            if isinstance(c, dict) and c.get("id"):
                out.append({
                    "id": c.get("id", ""),
                    "summary": c.get("summary", ""),
                    "cvss": float(c.get("cvss", 0) or c.get("cvss3", 0) or 0),
                })
        return out
    # Formato nuevo: {'results': {'nvd': [...], 'cvelistv5': [...]}}
    if isinstance(api_data, dict):
        results = api_data.get("results") or {}
        out: list[dict] = []
        seen: set[str] = set()
        for key in ("nvd", "cvelistv5"):
            for item in (results.get(key) or []):
                rec = item[1] if isinstance(item, (list, tuple)) and len(item) > 1 else item
                norm = _cve5_to_norm(rec)
                if norm and norm["id"] not in seen:
                    seen.add(norm["id"])
                    out.append(norm)
        return out
    return []


def _is_eol(tech_name: str, version: str) -> bool:
    """Verifica si la versión detectada coincide con una versión EOL conocida."""
    eol_list = EOL_VERSIONS.get(tech_name, [])
    for eol_ver, _ in eol_list:
        if version.startswith(eol_ver):
            return True
    return False
