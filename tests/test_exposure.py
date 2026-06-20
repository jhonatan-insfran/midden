"""Guardia ANTI-DRIFT del puntaje de exposición (app/core/exposure.py).

Sin pytest: `python tests/test_exposure.py`.

La fórmula vive DUPLICADA: compute_exposure (Python, el número CANÓNICO) y computeRisk (TS,
en frontend/src/components/RiskSummary.tsx). Este test FIJA la salida del motor Python.

El score lo DOMINA la severidad CONFIRMADA, no el volumen:
  INFO = 0 · LOW lineal con techo 0.5 · MEDIUM MED_MAX·(1-0.75^N) (decreciente)
  HIGH HIGH_MAX·(1-0.5^eff), eff = confirmados·1.0 + potenciales·0.5
  Confirmado = leak_check/breach_check/github_secrets/default_creds/subdomain_takeover, |kev|,
  o wayback_sensitive "accesible hoy". Solo VARIOS high confirmados llegan a Crítico; 10 extremo.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.exposure import compute_exposure, is_confirmed_high, level_from_score  # noqa: E402


class F:
    """Stub mínimo con los atributos que lee compute_exposure."""
    def __init__(self, category, severity, source="x", status="existing",
                 title="", description="", evidence="", fingerprint=""):
        self.category = category
        self.severity = severity
        self.source = source
        self.status = status
        self.title = title
        self.description = description
        self.evidence = evidence
        self.fingerprint = fingerprint


def _fixtures():
    return {
        "vacio": [],
        # 1 high POTENCIAL (DMARC ausente) -> bajo (un solo high no es crítico).
        "dmarc_alto": [F("email", "high", source="email_security", title="Correo suplantable — DMARC ausente")],
        "spf_y_dmarc": [F("email", "high", source="email_security", title="Correo suplantable — DMARC ausente"),
                        F("email", "medium", source="email_security", title="x")],
        # 1 CONFIRMADO (leak) + 2 potenciales -> medio.
        "leak_pw_3highs": [F("exposure", "high", source="leak_check"),
                           F("exposure", "high", source="x"),
                           F("exposure", "high", source="x")],
        # 1 CONFIRMADO (takeover) sin medias -> bajo (un high solo aporta poco).
        "takeover": [F("infra", "high", source="subdomain_takeover")],
        # higiene pura (5 medias, 0 high) -> mínimo: sin high, el volumen casi no pesa.
        "cinco_medias": [F("tech", "medium") for _ in range(5)],
        # 5 medias + 215 info (info=0) + 3 low -> bajo. El info NO sube el nivel.
        "farmedis_like": ([F("tech", "medium") for _ in range(5)]
                          + [F("archive", "info") for _ in range(215)]
                          + [F("tech", "low") for _ in range(3)]),
        "primer_scan": ([F("tech", "medium", status="new") for _ in range(5)]
                        + [F("tech", "low", status="new") for _ in range(3)]),
        # EXTREMO: solo VARIOS high CONFIRMADOS (+ medias) llegan a crítico.
        "extremo": ([F("exposure", "high", source="leak_check") for _ in range(3)]
                    + [F("infra", "high", source="subdomain_takeover") for _ in range(3)]
                    + [F("tech", "medium") for _ in range(25)]),
    }


# Salida CANÓNICA fijada (capturada del motor actual). Cambiar un peso/umbral mueve esto.
_EXPECTED = {
    "vacio": (0.0, "minimal"),
    "dmarc_alto": (2.2, "low"),
    "spf_y_dmarc": (2.8, "low"),
    "leak_pw_3highs": (5.6, "medium"),
    "takeover": (3.8, "low"),
    "cinco_medias": (1.9, "minimal"),
    "farmedis_like": (2.0, "low"),
    "primer_scan": (2.0, "low"),
    "extremo": (9.9, "critical"),
}


def test_exposure_fixtures_pinned():
    fixtures = _fixtures()
    for name, expected in _EXPECTED.items():
        got = compute_exposure(fixtures[name])
        assert got == expected, f"{name}: {got} != {expected} (¿cambió la fórmula? revisá también computeRisk en TS)"


def test_confirmed_vs_potential():
    # MISMA cantidad de high (3) pero confirmados pesan MÁS que potenciales.
    conf = [F("exposure", "high", source="leak_check") for _ in range(3)]
    pot = [F("exposure", "high", source="x") for _ in range(3)]
    assert compute_exposure(conf)[0] > compute_exposure(pot)[0]
    # is_confirmed_high reconoce las fuentes confirmadas + KEV.
    assert is_confirmed_high(F("tech", "high", source="x", fingerprint="tech|kev|CVE-1|d"))
    assert not is_confirmed_high(F("tech", "high", source="tech_fingerprint", fingerprint="tech|cve|x"))


def test_info_and_low_dont_inflate():
    # 500 info + 200 low, 0 high, 0 medium -> NUNCA crítico ni alto (techo bajo).
    fs = [F("archive", "info") for _ in range(500)] + [F("tech", "low") for _ in range(200)]
    score, level = compute_exposure(fs)
    assert score <= 0.5 + 0.001, f"info/low inflan: {score}"
    assert level in ("minimal", "low")


def test_level_thresholds():
    # Umbrales: critical>=9, high>=7, medium>=4, low>=2, minimal<2.
    assert level_from_score(9.0) == "critical"
    assert level_from_score(7.0) == "high"
    assert level_from_score(6.9) == "medium"
    assert level_from_score(4.0) == "medium"
    assert level_from_score(2.0) == "low"
    assert level_from_score(1.9) == "minimal"
    assert level_from_score(None) is None
    assert level_from_score(99) == "critical"


def test_cap_at_10():
    # Caso masivo (10 high confirmados + 40 medias): el tope a 10 funciona.
    fs = ([F("exposure", "high", source="leak_check") for _ in range(10)]
          + [F("tech", "medium") for _ in range(40)])
    score, _ = compute_exposure(fs)
    assert score == 10.0


def main():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ok  {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {name}: {e}")
        except Exception as e:
            failed += 1
            print(f"ERR   {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
