"""Puntaje de exposición — ÚNICA FUENTE DE VERDAD (0-10) + etiqueta.

Toda vista (resultado del escaneo, fila de escaneo, tarjeta de cliente, listados)
muestra ESTE puntaje: se calcula una vez al cerrar el scan (sobre los hallazgos ACTIVOS
acumulados del target) y se GUARDA en scans.exposure_score; las vistas lo referencian (no
recalculan). La etiqueta se deriva de los umbrales en config (settings.exposure_thresholds).

El score lo DOMINA la SEVERIDAD CONFIRMADA, no el volumen:
  - INFO: peso CERO (inventario/contexto, no riesgo). Nunca sube el nivel.
  - LOW: peso casi nulo, con techo bajo (cientos de low no llegan ni cerca de crítico).
  - MEDIUM: peso moderado con RENDIMIENTOS DECRECIENTES (los primeros suman, satura suave).
  - HIGH: el driver. HIGH CONFIRMADO (breach con credenciales, CVE KEV, secreto/credencial/
    panel confirmado, CNAME colgante) pesa más que HIGH "potencial". Solo VARIOS high
    confirmados llegan a Crítico (9-10); 10.0 queda para el caso extremo.
DEBE coincidir con computeRisk (TS).
"""
from __future__ import annotations

from app.core.confidence import CONFIRMED, confidence_of, weight as confidence_weight
from config import settings

# ── Pesos (severidad-driven, rendimientos decrecientes) ─────────────────────────────
# HIGH: aporte = HIGH_MAX·(1 - HIGH_DECAY^eff), eff = Σ peso_por_confianza de cada high.
# MEDIUM: aporte = MED_MAX·(1 - MED_DECAY^effM), effM = Σ peso_por_confianza de cada medium.
# El PESO por confianza vive en confidence.py (confirmado pleno, posible casi nulo): así un
# hallazgo de baja confianza (KEV en CDN, CVE por versión, histórico) NO infla el puntaje.
HIGH_MAX = 7.5
HIGH_DECAY = 0.5
MED_MAX = 2.5
MED_DECAY = 0.75
# LOW: lineal con techo muy bajo (contexto, casi sin riesgo).
LOW_EACH = 0.03
LOW_CAP = 0.5
# INFO: 0 (no se cuenta).

# Orden de severidad de los niveles, para agregaciones y comparaciones.
LEVEL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "minimal": 4}
LEVEL_LABEL = {"critical": "CRÍTICO", "high": "ALTO", "medium": "MEDIO", "low": "BAJO", "minimal": "MÍNIMO"}


def level_from_score(score: float | None) -> str | None:
    """Mapea 0-10 -> etiqueta usando los umbrales de config (>=). None si no hay puntaje."""
    if score is None:
        return None
    t = settings.exposure_thresholds
    s = max(0.0, min(float(score), 10.0))
    if s >= t.get("critical", 9.0):
        return "critical"
    if s >= t.get("high", 7.0):
        return "high"
    if s >= t.get("medium", 4.0):
        return "medium"
    if s >= t.get("low", 2.0):
        return "low"
    return "minimal"


def is_confirmed_high(f) -> bool:
    """¿HIGH de confianza CONFIRMADA? (compat) Ahora se deriva de la confianza unificada:
    breach/credenciales/secreto/takeover, CVE KEV con IP atribuible, reputación activa, etc.
    Una KEV en IP compartida/CDN ("atribución no confirmada") YA NO es confirmada (baja a posible)."""
    return (f.severity or "") == "high" and confidence_of(f) == CONFIRMED


def compute_exposure(findings) -> tuple[float, str]:
    """Puntaje canónico (0-10, 1 decimal) + etiqueta a partir de los hallazgos ACTIVOS del
    target. Lo domina la severidad CONFIRMADA, PESADA POR CONFIANZA: los hallazgos de baja
    confianza (posible) casi no aportan; el volumen (info/low) tampoco."""
    eff_high = sum(confidence_weight(f) for f in findings if f.severity == "high")
    eff_med = sum(confidence_weight(f) for f in findings if f.severity == "medium")
    lows = sum(1 for f in findings if f.severity == "low")
    # info -> 0 (no se cuenta: es inventario/contexto, no riesgo)

    high_score = HIGH_MAX * (1 - HIGH_DECAY ** eff_high) if eff_high > 0 else 0.0
    med_score = MED_MAX * (1 - MED_DECAY ** eff_med) if eff_med > 0 else 0.0
    low_score = min(lows * LOW_EACH, LOW_CAP)

    s = min(high_score + med_score + low_score, 10.0)
    s = round(s * 10) / 10
    return s, level_from_score(s)  # type: ignore[return-value]
