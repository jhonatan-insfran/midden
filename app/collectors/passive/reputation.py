"""Reputación / threat-intel PASIVO — ¿el dominio está marcado como malicioso?

Consulta BASES DE TERCEROS de reputación, NUNCA toca al objetivo (no se hace fetch de la
URL maliciosa: solo se pregunta a las bases). Encaja en modo pasivo.

FUENTES (gratuitas, requieren key — se gestionan desde el panel de Tokens):
  - URLhaus (abuse.ch): lookup por host -> URLs de malware asociadas, amenaza, online/offline.
  - VirusTotal API pública: domain report -> ratio de motores que lo marcan + fecha de análisis.
    LÍMITE 4 req/min, 500/día -> throttle (rate_limit_seconds) + CACHÉ por dominio (N días).

SCORING calibrado (actual vs residual; no inflar por detección vieja):
  - HIGH  = malicioso HOY: VirusTotal >= 2 motores (reciente) o URLhaus con URL ONLINE.
  - MEDIUM= señal débil/residual reciente: 1 motor, o solo URLs OFFLINE.
  - INFO  = limpio ("sin detección") o IOC VIEJO (> reputation_stale_days): residual, no infla.
Siempre se muestra FUENTE + FECHA + RATIO de motores + ONLINE/OFFLINE.

Es la versión AUTORITATIVA de la señal de reputación. La "mención en repo IOC/blocklist"
(github_secrets) queda como INFO/contexto y no se suma aparte (evita el doble conteo).
"""
from __future__ import annotations

import datetime

import httpx

from app.collectors.base import BaseCollector, FindingData, RateLimitError, SourceUnavailableError
from config import settings

VT_URL = "https://www.virustotal.com/api/v3/domains/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"


def _now_ts() -> int:
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


def _fmt_date(ts) -> str | None:
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return None


def _motores(n: int) -> str:
    """'N motor(es) de VirusTotal' con plural correcto."""
    return f"{n} motor{'es' if n != 1 else ''} de VirusTotal"


# ── Parsers (PUROS: testeables sin red) ──────────────────────────────────────────────
def parse_vt(report: dict | None) -> dict | None:
    """Normaliza el domain report de VirusTotal v3. None si no hay datos usables."""
    if not isinstance(report, dict):
        return None
    attrs = ((report.get("data") or {}).get("attributes")) or {}
    if not attrs:
        return None
    stats = attrs.get("last_analysis_stats") or {}
    results = attrs.get("last_analysis_results") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    total = sum(int(v or 0) for v in stats.values()) or len(results)
    engines = sorted(
        name for name, v in results.items()
        if isinstance(v, dict) and v.get("category") in ("malicious", "suspicious")
    )
    return {
        "malicious": malicious, "suspicious": suspicious, "total": total,
        "engines": engines[:12], "date": attrs.get("last_analysis_date"),
    }


def parse_urlhaus(resp: dict | None) -> dict | None:
    """Normaliza la respuesta host/ de URLhaus. None si no hay datos usables."""
    if not isinstance(resp, dict):
        return None
    qs = resp.get("query_status")
    if qs == "no_results":
        return {"query_status": qs, "urls": [], "online": 0, "offline": 0, "threats": [], "latest": None}
    if qs != "ok":
        return None
    urls = resp.get("urls") or []
    online = sum(1 for u in urls if (u.get("url_status") == "online"))
    threats = sorted({u.get("threat") for u in urls if u.get("threat")})
    dates = []
    for u in urls:
        d = (u.get("date_added") or "")[:10]
        if d:
            try:
                dates.append(int(datetime.datetime.strptime(d, "%Y-%m-%d")
                                 .replace(tzinfo=datetime.timezone.utc).timestamp()))
            except Exception:
                pass
    return {
        "query_status": qs, "urls": urls[:10], "count": len(urls), "online": online,
        "offline": len(urls) - online, "threats": threats[:6], "latest": (max(dates) if dates else None),
    }


# ── Clasificación (PURA: actual vs residual) ──────────────────────────────────────────
def classify(domain: str, vt: dict | None, urlhaus: dict | None,
             vt_unverified: bool, now_ts: int, uh_unverified: bool = False) -> FindingData:
    """Arma el ÚNICO hallazgo de reputación, calibrado. Función pura (sin red/DB) -> testeable."""
    stale_secs = settings.reputation_stale_days * 86400
    fp = f"exposure|reputation|{domain}"

    vt_mal = (vt or {}).get("malicious", 0)
    vt_total = (vt or {}).get("total", 0)
    vt_date = (vt or {}).get("date")
    vt_sus = (vt or {}).get("suspicious", 0)
    vt_engines = (vt or {}).get("engines", []) or []
    # Conteo a MOSTRAR = los motores que efectivamente NOMBRAMOS (malicious + suspicious).
    # Debe COINCIDIR con la lista de nombres; si VT no trajo el desglose por-motor, cae al stat.
    vt_count = len(vt_engines) if vt_engines else (vt_mal + vt_sus)
    uh_online = (urlhaus or {}).get("online", 0)
    uh_offline = (urlhaus or {}).get("offline", 0)
    uh_latest = (urlhaus or {}).get("latest")
    uh_threats = (urlhaus or {}).get("threats", []) or []

    # Fecha del INDICIO de amenaza para decidir actual vs residual: se PREFIERE la de URLhaus
    # (date_added = cuándo se reportó la URL maliciosa). La last_analysis_date de VT es "cuándo
    # re-escaneó VT", NO cuándo fue malicioso, así que no sirve de fecha de amenaza salvo fallback.
    latest = uh_latest if uh_latest else vt_date
    is_stale = bool(latest) and (now_ts - latest) > stale_secs
    # Señal EXPLÍCITA de residual: URLhaus tiene URLs pero TODAS están OFFLINE (malware ya no se
    # sirve). Contradice "activo" aunque VT marque -> no se eleva a HIGH por reputación de VT.
    residual_signal = (uh_offline >= 1 and uh_online == 0)

    has_detection = (vt_mal > 0) or ((urlhaus or {}).get("count", 0) > 0)

    # ── Evidencia (SIEMPRE: fuente + fecha + ratio + estado) ─────────────────────────
    parts = []
    if vt is not None:
        vt_d = _fmt_date(vt_date)
        names = ""
        if vt_engines:
            shown = ", ".join(vt_engines[:5])
            extra = vt_count - min(len(vt_engines), 5)
            names = f" — {shown}" + (f" (+{extra} más)" if extra > 0 else "")
        parts.append(f"VirusTotal: {vt_count}/{vt_total} motores lo marcan"
                     + (f" (análisis {vt_d})" if vt_d else "") + names)
    elif vt_unverified:
        parts.append("VirusTotal: no verificado (cuota agotada; se conserva el último resultado)")
    if urlhaus is not None:
        uh_note = " — no verificado (último resultado en caché)" if uh_unverified else ""
        if (urlhaus.get("count", 0) or 0) > 0:
            uh_d = _fmt_date(uh_latest)
            estado = (f"{uh_online} online / {uh_offline} offline")
            parts.append(f"URLhaus: {urlhaus['count']} URL(s) de malware [{estado}]"
                         + (f" — {', '.join(uh_threats)}" if uh_threats else "")
                         + (f" (visto {uh_d})" if uh_d else "") + uh_note)
        else:
            parts.append("URLhaus: sin resultados" + uh_note)
    elif uh_unverified:
        parts.append("URLhaus: no verificado (cuota/sin respuesta; se conserva el último resultado)")
    evidence = " · ".join(parts) if parts else "Sin fuentes de reputación consultadas."

    # ── Severidad calibrada ──────────────────────────────────────────────────────────
    if not has_detection:
        return FindingData(
            category="exposure", source="reputation", severity="info",
            title="Sin detección de reputación (limpio)",
            description=("Ninguna base de threat-intel consultada marca este dominio como "
                         "malicioso. Señal LIMPIA (no es un hallazgo de riesgo; se incluye como "
                         "contexto/verificación)."),
            evidence=evidence,
            recommendation="Sin acción: el dominio no figura como malicioso en las fuentes consultadas.",
            fingerprint=fp,
        )

    # ACTIVO = malware online (URLhaus) o varios motores VT SIN señal de residual que lo contradiga.
    active = (uh_online >= 1) or (vt_mal >= 2 and not residual_signal)
    fecha_txt = (f" — indicio más reciente: {_fmt_date(latest)}" if latest else "")

    if active and not is_stale:
        sev, title = "high", "Dominio marcado como MALICIOSO (reputación activa)"
        desc = ("Bases de threat-intel marcan el dominio como malicioso con actividad RECIENTE "
                + ("(URL de malware ONLINE)" if uh_online else f"({_motores(vt_count)})")
                + f".{fecha_txt}. Indicador de compromiso/abuso ACTUAL: priorizar.")
        reco = ("Investigar de inmediato (posible compromiso o abuso del dominio sirviendo "
                "malware/phishing). NO se hizo fetch de la URL maliciosa; verificar en consola.")
    elif is_stale:
        sev, title = "info", "Indicio de reputación HISTÓRICO (residual, sin actividad reciente)"
        desc = ("El dominio figuró como malicioso pero el indicio es VIEJO (no hay actividad "
                f"reciente).{fecha_txt}. Es residual/histórico: NO indica abuso actual y no infla "
                "el riesgo. Útil como contexto para el acercamiento.")
        reco = ("Contexto histórico: verificar que no quede contenido comprometido, pero "
                "probablemente ya esté resuelto (indicio antiguo).")
    else:
        sev, title = "medium", "Dominio con señal de reputación (débil / residual)"
        why = (_motores(vt_count) if (vt_mal == 1 and not uh_offline) else
               "URL(s) de malware OFFLINE" if (uh_offline and not uh_online) else
               "señal débil")
        desc = (f"Señal de reputación DÉBIL o residual ({why}).{fecha_txt}. No es una detección "
                "fuerte y actual: se reporta con su fecha y conteo de motores para contexto, sin "
                "inflar el riesgo (residual ≠ activo).")
        reco = ("Revisar con su fecha/conteo: una sola detección o URLs offline suele ser residual. "
                "Confirmar en la consola del proveedor si persiste.")

    return FindingData(
        category="exposure", source="reputation", severity=sev,
        title=title, description=desc, evidence=evidence,
        recommendation=reco, fingerprint=fp,
    )


class ReputationCollector(BaseCollector):
    name = "reputation"
    category = "exposure"
    classification = "passive"
    # Usa DOS keys; corre si hay AL MENOS UNA (is_available override). requires_key informa la UI.
    requires_key = "virustotal_api_key"
    rate_limit_seconds = 16.0      # VirusTotal 4/min -> >=15s entre requests VT (self.get)
    request_timeout = 20.0
    use_cache = False              # caché propia por dominio (DB, N días) — no el de disco genérico
    descripcion = ("Consulta bases de reputación/threat-intel (URLhaus + VirusTotal) para ver si "
                   "el dominio está marcado como malicioso. 100% pasivo: pregunta a las bases, "
                   "NUNCA hace fetch de la URL maliciosa.")
    como_funciona = ("Lookup por host en URLhaus (online/offline) + domain report de VirusTotal "
                     "(ratio de motores). Cachea por dominio N días (respeta la cuota de VT) y "
                     "calibra la severidad por actual-vs-residual (IOC viejo = info, no medium).")

    @classmethod
    def is_available(cls) -> bool:
        from app.core.secrets_store import resolve
        return bool(resolve("virustotal_api_key") or resolve("urlhaus_auth_key"))

    async def _cached(self, domain: str, source: str):
        """(data, fetched_at_ts) del caché, o (None, None)."""
        from sqlalchemy import select
        from storage.database import get_session
        from storage.models import ReputationCache
        async with get_session() as session:
            row = (await session.execute(
                select(ReputationCache).where(
                    ReputationCache.domain == domain, ReputationCache.source == source)
            )).scalars().first()
            if not row:
                return None, None
            ts = int(row.fetched_at.replace(tzinfo=datetime.timezone.utc).timestamp())
            return row.data, ts

    async def _store(self, domain: str, source: str, data: dict | None) -> None:
        from sqlalchemy import select
        from storage.database import get_session
        from storage.models import ReputationCache
        async with get_session() as session:
            row = (await session.execute(
                select(ReputationCache).where(
                    ReputationCache.domain == domain, ReputationCache.source == source)
            )).scalars().first()
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            if row:
                row.data = data
                row.fetched_at = now
                row.status = "ok" if data is not None else "no_data"
            else:
                session.add(ReputationCache(domain=domain, source=source, data=data,
                                            status="ok" if data is not None else "no_data",
                                            fetched_at=now))

    async def _fresh_or_query(self, domain, source, querier):
        """Devuelve (data, unverified). Usa caché si es FRESCO (< cache_days). Si no, consulta;
        si la consulta falla por cuota/red, hace carry-forward del caché (marcado unverified)."""
        cached, fetched = await self._cached(domain, source)
        fresh = fetched is not None and (_now_ts() - fetched) < settings.reputation_cache_days * 86400
        if fresh:
            return cached, False
        try:
            data = await querier()
        except RateLimitError:
            self._log.info("%s: cuota agotada — carry-forward del caché", source)
            return cached, True          # cuota: usar último resultado, marcar no verificado
        except Exception as exc:
            self._log.info("%s: consulta falló (%s) — carry-forward", source, exc)
            return cached, (cached is not None)
        # La consulta NO levantó pero devolvió None (payload malformado / auth error / cuerpo
        # inesperado). NO pisar un veredicto bueno previo con None: sería 'cache poisoning' que
        # descartaría una detección real por reputation_cache_days. Carry-forward del último bueno.
        if data is None and cached is not None:
            self._log.info("%s: respuesta no usable — carry-forward del caché (no se pisa)", source)
            return cached, True
        await self._store(domain, source, data)
        return data, False

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        from app.core.secrets_store import resolve
        vt_key = resolve("virustotal_api_key")
        uh_key = resolve("urlhaus_auth_key")
        if not (vt_key or uh_key):
            return []

        vt = urlhaus = None
        vt_unverified = uh_unverified = False

        if uh_key:
            async def _uh():
                r = await client.post(URLHAUS_URL, data={"host": domain},
                                      headers={"Auth-Key": uh_key, "User-Agent": settings.user_agent},
                                      timeout=self.request_timeout)
                if r.status_code == 429:        # señal de cuota PRECISA -> carry-forward 'no verificado'
                    raise RateLimitError("urlhaus: 429")
                r.raise_for_status()
                return parse_urlhaus(r.json())
            urlhaus, uh_unverified = await self._fresh_or_query(domain, "urlhaus", _uh)

        if vt_key:
            async def _vt():
                # max_retries=1: un 429 de VT = cuota agotada; reintentar al toque no ayuda.
                rep = await self.get(client, VT_URL + domain,
                                     headers={"x-apikey": vt_key}, expect="json", max_retries=1)
                return parse_vt(rep)
            vt, vt_unverified = await self._fresh_or_query(domain, "virustotal", _vt)

        # Ninguna fuente entregó datos (ni caché): no se puede verificar -> carry-forward del
        # hallazgo previo (no romper el scan, no afirmar "limpio" sin haber consultado).
        if vt is None and urlhaus is None:
            raise SourceUnavailableError(
                f"reputación: sin datos de VirusTotal/URLhaus para {domain} (cuota/sin respuesta)")

        return [classify(domain, vt, urlhaus, vt_unverified, _now_ts(), uh_unverified=uh_unverified)]
