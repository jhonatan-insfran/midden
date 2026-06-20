"""Confianza UNIFICADA por hallazgo: confirmado | probable | posible.

UNA fuente de verdad. Reemplaza el manejo ad-hoc de "confirmado vs potencial" del puntaje.
El score canónico (exposure.py) PESA por confianza: confirmado pleno, probable parcial,
posible casi nulo (no infla). Se DERIVA de los atributos del finding (categoría/fuente/
severidad/título/fingerprint), así no requiere una columna nueva ni migración, y sirve igual
para el ORM Finding, el FindingData de un collector y el FindingOut de la API.

Niveles:
  - confirmado: exposición REAL y atribuible al objetivo, observada directamente o de una fuente
    de breach/credenciales/takeover/reputación-activa, o CVE KEV con IP atribuible al target.
  - probable: hallazgo real pero con impacto/atribución no plenamente confirmados (config de
    correo, tecnología/versión, dominio gemelo ARMADO, reputación residual, puertos atribuibles…).
  - posible: inferido o NO atribuible (CVE por versión, KEV en IP compartida/CDN "atribución no
    confirmada", dominio gemelo solo registrado, histórico de Wayback, dorks sin validar).
"""
from __future__ import annotations

CONFIRMED = "confirmado"
PROBABLE = "probable"
POSSIBLE = "posible"

LEVELS = (CONFIRMED, PROBABLE, POSSIBLE)
RANK = {CONFIRMED: 0, PROBABLE: 1, POSSIBLE: 2}

# Peso en el puntaje canónico, por severidad. confirmado pleno; posible casi no pesa (no infla).
# (Para HIGH, probable=0.5 conserva la antigua calibración de "high potencial".)
WEIGHT_HIGH = {CONFIRMED: 1.0, PROBABLE: 0.5, POSSIBLE: 0.15}
WEIGHT_MED = {CONFIRMED: 1.0, PROBABLE: 1.0, POSSIBLE: 0.3}

# Fuentes cuyo hallazgo es una exposición REAL y atribuible (credenciales/breach/secreto/
# takeover/infostealer). Su severidad alta es "confirmada". (email/tech/headers/ssl/dns NO van
# acá: son hallazgos reales pero de impacto no confirmado -> 'probable'.)
_CONFIRMED_SOURCES = {
    "leak_check", "breach_check", "github_secrets", "default_creds",
    "subdomain_takeover", "hudsonrock_cavalier",
}


def _a(f, name: str) -> str:
    return (getattr(f, name, "") or "")


def confidence_of(f) -> str:
    """Confianza unificada del finding (confirmado/probable/posible). Pura: solo lee atributos."""
    src = _a(f, "source").lower()
    fp = _a(f, "fingerprint").lower()
    sev = _a(f, "severity").lower()
    cat = _a(f, "category").lower()
    t = (_a(f, "title") + " " + _a(f, "evidence")).lower()

    # Histórico (Wayback): inventario, no exposición activa — salvo "accesible hoy" (vivo).
    if cat == "archive" or "wayback_sensitive_hist" in fp:
        return CONFIRMED if "accesible hoy" in t else POSSIBLE

    # KEV (CISA): por ATRIBUCIÓN. IP compartida/CDN ("atribución no confirmada") -> posible.
    if "|kev|" in fp or "cisa kev" in t:
        return POSSIBLE if "no confirmada" in t else CONFIRMED

    # CVE potencial por versión (inferida, no confirmada explotable) -> posible.
    if ("cve_potential" in fp or fp.startswith(("tech|cve|", "infra|cve|"))
            or ("cve" in t and "potencial" in t)):
        return POSSIBLE

    # internetdb / reverse_ip (puertos, vecinos): no atribuible / hosting compartido -> posible.
    if src in ("internetdb", "reverse_ip"):
        if "no confirmada" in t or "hosting compartido" in t or "comparte ip" in t:
            return POSSIBLE
        return PROBABLE

    # Dominio parecido / typosquatting: ARMADO/activo -> probable; solo registrado -> posible.
    if cat == "brand" or fp.startswith("brand|"):
        return PROBABLE if any(k in t for k in ("armada", "armado", "activa", "activo")) else POSSIBLE

    # Dorks de revisión manual (sin validar) -> posible.
    if "dork" in src and ("manual" in fp or "sin validar" in t or "revisi" in t):
        return POSSIBLE

    # Reputación: activa(high)=confirmado, residual(medium)=probable, info/limpio=posible.
    if src == "reputation":
        return {"high": CONFIRMED, "medium": PROBABLE}.get(sev, POSSIBLE)

    # Exposición real / observación atribuible -> confirmado.
    if src in _CONFIRMED_SOURCES:
        return CONFIRMED

    # Resto (correo/tecnología/headers/TLS/DNS/infra): real pero impacto no confirmado -> probable.
    return PROBABLE


def weight(f) -> float:
    """Peso del finding en el score según su severidad y confianza (0 si no es high/medium)."""
    sev = _a(f, "severity").lower()
    conf = confidence_of(f)
    if sev == "high":
        return WEIGHT_HIGH.get(conf, 0.5)
    if sev == "medium":
        return WEIGHT_MED.get(conf, 1.0)
    return 0.0
