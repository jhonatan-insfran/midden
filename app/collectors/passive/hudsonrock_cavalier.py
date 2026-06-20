"""Infostealer / HudsonRock Cavalier — PASIVO, gratis, sin API key.

Por cada dominio, pregunta a la API pública de HudsonRock Cavalier (osint-tools
search-by-domain) si hay credenciales del dominio en logs de INFOSTEALERS (dispositivos
infectados por malware que capturó los logins guardados del navegador). Devuelve CONTEOS
(empleados / usuarios-clientes / terceros), RECENCIA de la última infección, familias de
stealer y las APPS afectadas. 100% pasivo: solo pregunta a la base de HudsonRock, NUNCA
toca al objetivo.

MISMA DISCIPLINA que leak_check (detectar y reportar, sin tocar credenciales):
  - El tier gratuito de HudsonRock NO expone las contraseñas en claro; reportamos el conteo,
    la recencia, las familias y las apps. Igual aplicamos REDACCIÓN: las URLs afectadas se
    reducen a HOST (sin ruta/query/credenciales embebidas) y NUNCA se persiste un valor de
    credencial completo ni se muestra en teaser/informe (esos usan `evidence`, redactada).
  - JAMÁS se usa/testea una credencial (sería acceso no autorizado): el hallazgo es
    "rotar/forzar reset", nunca un intento de login.

Severidad por CANTIDAD + RECENCIA: empleados (acceso corporativo) pesan más que usuarios.
Caché por dominio (cavalier_cache_days): no se reconsulta antes de N días. Si la API falla
y no hay caché, se hace CARRY-FORWARD (SourceUnavailableError) para no romper el scan ni
borrar un hallazgo previo.
"""
from __future__ import annotations

import datetime
from urllib.parse import urlparse

import httpx

from app.collectors.base import BaseCollector, FindingData, RateLimitError, SourceUnavailableError
from config import settings

CAVALIER_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
_SOURCE = "hudsonrock_cavalier"

# Umbrales de severidad (cantidad). La RECENCIA (cavalier_recent_days) eleva a high/medium.
_HIGH_EMPLOYEES = 3        # >= 3 empleados comprometidos -> high aunque no sea reciente
_MEDIUM_USERS = 50         # >= 50 usuarios/clientes -> al menos medium aunque no sea reciente
_MAX_APPS = 6              # apps afectadas a listar (redactadas a host)


def _now_ts() -> int:
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


def _iso_ts(s) -> int | None:
    """'2026-05-29T00:00:00.000Z' -> epoch UTC. None si no parsea."""
    if not s or not isinstance(s, str):
        return None
    try:
        return int(datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except Exception:
        return None


def _fmt_date(ts) -> str | None:
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return None


def _host(url: str) -> str | None:
    """Host de una URL, SIN userinfo/puerto/ruta/query (redacción: nada de credenciales
    embebidas ni paths con identificadores/tokens)."""
    try:
        net = urlparse(url if "://" in url else "https://" + url).netloc
    except Exception:
        return None
    net = net.split("@")[-1].split(":")[0].strip().lower()
    return net or None


def _affected_hosts(report: dict, key: str) -> list[str]:
    """Hosts ÚNICOS (redactados) de data[key] (employees_urls / clients_urls), preservando
    el orden por ocurrencia que ya trae la API. Cap a _MAX_APPS."""
    items = ((report.get("data") or {}).get(key)) or []
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        h = _host((it or {}).get("url", "")) if isinstance(it, dict) else None
        if h and h not in seen:
            seen.add(h)
            out.append(h)
        if len(out) >= _MAX_APPS:
            break
    return out


# ── Parser PURO (testeable sin red) ───────────────────────────────────────────────────
def parse_cavalier(report: dict | None) -> dict | None:
    """Normaliza la respuesta de search-by-domain a un resumen REDACCIÓN-SAFE (sin contraseñas).
    None si la respuesta no es usable (error/cuerpo inesperado) -> el caller hace carry-forward.
    Un dominio LIMPIO devuelve un dict con employees=users=0 (resultado válido, no None)."""
    if not isinstance(report, dict) or report.get("error"):
        return None
    # Debe traer los conteos esperados; si no, no es la respuesta que entendemos.
    if "employees" not in report and "users" not in report:
        return None
    fams = report.get("stealerFamilies") or {}
    families = [k for k in fams if k != "total"][:6] if isinstance(fams, dict) else []
    empass = report.get("employeePasswords") or {}
    weak = None
    if isinstance(empass, dict) and empass.get("has_stats"):
        tw = (empass.get("too_weak") or {}).get("perc")
        w = (empass.get("weak") or {}).get("perc")
        weak = {"too_weak_pct": tw, "weak_pct": w, "total": empass.get("totalPass")}
    return {
        "employees": int(report.get("employees") or 0),
        "users": int(report.get("users") or 0),
        "third_parties": int(report.get("third_parties") or 0),
        "total": int(report.get("total") or 0),
        "last_employee": report.get("last_employee_compromised"),
        "last_user": report.get("last_user_compromised"),
        "families": families,
        "employee_apps": _affected_hosts(report, "employees_urls"),
        "user_apps": _affected_hosts(report, "clients_urls"),
        "employee_pw_weakness": weak,
    }


# ── Clasificación PURA (cantidad + recencia) ───────────────────────────────────────────
def classify(domain: str, p: dict, now_ts: int, unverified: bool = False) -> FindingData | None:
    """Arma el hallazgo de infostealer (o None si no hay resultados). Función pura -> testeable.
    REDACCIÓN: la evidencia (reportes) NO lleva credenciales; las apps van por HOST. El detalle
    para el operador (apps afectadas, debilidad de contraseñas) va en `sensitive`."""
    emp, usr, tp = p["employees"], p["users"], p["third_parties"]
    if emp == 0 and usr == 0:
        return None                                  # sin resultados -> no se genera hallazgo

    window = settings.cavalier_recent_days * 86400
    le_ts, lu_ts = _iso_ts(p["last_employee"]), _iso_ts(p["last_user"])
    recent_emp = le_ts is not None and (now_ts - le_ts) <= window
    recent_usr = lu_ts is not None and (now_ts - lu_ts) <= window

    if emp >= 1 and (recent_emp or emp >= _HIGH_EMPLOYEES):
        sev = "high"
        title = "Credenciales de EMPLEADOS del dominio en logs de infostealer"
    elif emp >= 1 or (usr >= 1 and recent_usr) or usr >= _MEDIUM_USERS:
        sev = "medium"
        title = "Credenciales del dominio en logs de infostealer"
    else:
        sev = "low"
        title = "Indicio de credenciales de usuarios en logs de infostealer (residual)"

    # Evidencia REPORT-SAFE: conteos + recencia + familias + apps (HOST redactado). Sin credenciales.
    parts = [f"HudsonRock Cavalier: {emp} empleado(s) y {usr} usuario(s)/cliente(s) del dominio "
             f"con credenciales en logs de infostealers (malware)"]
    if tp:
        parts.append(f"{tp} dominio(s) de terceros relacionados")
    fechas = []
    if _fmt_date(le_ts):
        fechas.append(f"empleado más reciente {_fmt_date(le_ts)}")
    if _fmt_date(lu_ts):
        fechas.append(f"usuario más reciente {_fmt_date(lu_ts)}")
    if fechas:
        parts.append("últimas infecciones: " + ", ".join(fechas))
    if p["families"]:
        parts.append("familias: " + ", ".join(p["families"][:5]))
    apps = (p["employee_apps"] or [])[:3]
    if apps:
        extra = max(0, len(p["employee_apps"]) - len(apps))
        parts.append("logins afectados (redactados): " + ", ".join(apps)
                     + (f" (+{extra} más)" if extra else ""))
    if unverified:
        parts.append("no verificado (último resultado en caché)")
    evidence = " · ".join(parts)

    desc = ("Dispositivos infectados con un infostealer (malware que roba los logins y cookies "
            "guardados del navegador) filtraron credenciales asociadas a este dominio; HudsonRock "
            "las indexa desde logs de malware. Las credenciales de EMPLEADOS implican riesgo de "
            "acceso corporativo; las de usuarios/clientes, robo de sus cuentas. Importante: las "
            "cookies/sesiones robadas pueden seguir válidas aunque se cambie la contraseña. "
            "(No se recuperan ni se prueban las credenciales.)")
    reco = ("Forzar reset de contraseña e INVALIDAR sesiones de las cuentas afectadas (empleados "
            "primero); exigir MFA; y tratar como comprometido el dispositivo infectado (limpiar/"
            "reimagen), porque seguirá filtrando hasta sanearse. NO probamos las credenciales.")

    return FindingData(
        category="exposure",
        source=_SOURCE,
        severity=sev,
        title=title,
        description=desc,
        evidence=evidence,
        recommendation=reco,
        fingerprint=f"exposure|infostealer|{domain}",
        sensitive={
            "kind": "infostealer",
            "summary": {
                "employees": emp, "users": usr, "third_parties": tp,
                "last_employee": _fmt_date(le_ts), "last_user": _fmt_date(lu_ts),
                "families": p["families"], "employee_pw_weakness": p["employee_pw_weakness"],
            },
            # Apps afectadas REDACTADAS a host (sin ruta/query). No hay contraseñas: el tier
            # gratuito de HudsonRock no las expone y nunca las recuperamos.
            "affected_logins_employees": p["employee_apps"],
            "affected_logins_users": p["user_apps"],
            "note": ("Conteos y apps de HudsonRock Cavalier (tier gratuito): NO incluye las "
                     "contraseñas en claro y no las recuperamos. Apps redactadas a host. "
                     "Verificá/forzá reset del lado del proveedor: no probamos credenciales."),
        },
    )


class HudsonRockCavalierCollector(BaseCollector):
    name = "hudsonrock_cavalier"
    category = "exposure"
    classification = "passive"
    requires_key = None            # gratis, sin API key
    rate_limit_seconds = 1.5       # educado con la API pública (igual casi no se llama: caché N días)
    request_timeout = 25.0
    use_cache = False              # caché propia por dominio (DB, N días); no el de disco genérico
    descripcion = ("Consulta HudsonRock Cavalier (gratis, sin key) por credenciales del dominio en "
                   "logs de INFOSTEALERS: empleados/usuarios cuyos logins aparecen en logs de malware. "
                   "100% pasivo; reporta conteo/recencia/apps con credenciales REDACTADAS.")
    como_funciona = ("Pregunta a la API pública search-by-domain de HudsonRock por el dominio. "
                     "Cachea por dominio N días (no reconsulta antes) y, si la API falla, hace "
                     "carry-forward del último resultado (no rompe el scan). Nunca toca al objetivo "
                     "ni usa/prueba las credenciales.")

    @classmethod
    def is_available(cls) -> bool:
        return True                # API pública gratuita, sin key

    async def _cached(self, domain: str):
        """(data, fetched_at_ts) del caché por dominio, o (None, None)."""
        from sqlalchemy import select
        from storage.database import get_session
        from storage.models import ReputationCache
        async with get_session() as session:
            row = (await session.execute(
                select(ReputationCache).where(
                    ReputationCache.domain == domain, ReputationCache.source == _SOURCE)
            )).scalars().first()
            if not row:
                return None, None
            ts = int(row.fetched_at.replace(tzinfo=datetime.timezone.utc).timestamp())
            return row.data, ts

    async def _store(self, domain: str, data: dict | None) -> None:
        from sqlalchemy import select
        from storage.database import get_session
        from storage.models import ReputationCache
        async with get_session() as session:
            row = (await session.execute(
                select(ReputationCache).where(
                    ReputationCache.domain == domain, ReputationCache.source == _SOURCE)
            )).scalars().first()
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            if row:
                row.data, row.fetched_at = data, now
                row.status = "ok" if data is not None else "no_data"
            else:
                session.add(ReputationCache(domain=domain, source=_SOURCE, data=data,
                                            status="ok" if data is not None else "no_data",
                                            fetched_at=now))

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        cached, fetched = await self._cached(domain)
        fresh = fetched is not None and (_now_ts() - fetched) < settings.cavalier_cache_days * 86400

        parsed = None
        unverified = False
        if fresh:
            parsed = cached                          # dentro de la ventana: NO reconsultar
        else:
            try:
                rep = await self.get(client, CAVALIER_URL, params={"domain": domain},
                                     expect="json", max_retries=2)
                parsed = parse_cavalier(rep)
            except RateLimitError:
                self._log.info("cavalier: rate limit — carry-forward del caché")
                parsed, unverified = cached, cached is not None
            except Exception as exc:
                self._log.info("cavalier: consulta falló (%s) — carry-forward", exc)
                parsed, unverified = cached, cached is not None
            else:
                if parsed is None and cached is not None:
                    # Respuesta no usable: NO pisar un resultado bueno previo (no cache poisoning).
                    self._log.info("cavalier: respuesta no usable — carry-forward del caché")
                    parsed, unverified = cached, True
                elif parsed is not None:
                    await self._store(domain, parsed)

        if parsed is None:
            # Sin datos NUEVOS ni en caché: no romper el scan ni borrar un hallazgo previo.
            raise SourceUnavailableError(
                f"hudsonrock_cavalier: sin datos para {domain} (API sin respuesta y sin caché)")

        finding = classify(domain, parsed, _now_ts(), unverified=unverified)
        return [finding] if finding else []
