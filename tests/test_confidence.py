"""Tests de la confianza unificada (app/core/confidence.py) + atribución de IP (ip_intel) +
su efecto en el puntaje (exposure.py). Sin pytest ni red: `python tests/test_confidence.py`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.confidence import CONFIRMED, POSSIBLE, PROBABLE, confidence_of  # noqa: E402
from app.core.exposure import compute_exposure, is_confirmed_high  # noqa: E402
from app.core.ip_intel import _attribution, _ip_in_cloud  # noqa: E402


class F:
    def __init__(self, category="infra", severity="high", source="x", title="", evidence="", fingerprint=""):
        self.category, self.severity, self.source = category, severity, source
        self.title, self.evidence, self.fingerprint = title, evidence, fingerprint


def test_confidence_kev_by_attribution():
    kev_ok = F(source="internetdb", fingerprint="infra|kev|1.2.3.4",
               title="1 CVE explotada activamente (CISA KEV) en 1.2.3.4")
    kev_no = F(source="internetdb", fingerprint="infra|kev|3.88.0.1",
               title="1 CVE explotada activamente (CISA KEV) en 3.88.0.1 - atribucion no confirmada")
    assert confidence_of(kev_ok) == CONFIRMED
    assert confidence_of(kev_no) == POSSIBLE


def test_confidence_levels():
    assert confidence_of(F(fingerprint="infra|cve_potential|1.2.3.4", title="5 CVE potenciales")) == POSSIBLE
    assert confidence_of(F(category="archive", title="Backup histórico")) == POSSIBLE
    assert confidence_of(F(category="archive", title="Panel accesible hoy")) == CONFIRMED
    assert confidence_of(F(category="brand", title="Nombre 'x' 2 activa(s) o armada(s)")) == PROBABLE
    assert confidence_of(F(category="brand", title="Nombre 'x' (solo registradas)")) == POSSIBLE
    assert confidence_of(F(category="exposure", source="leak_check")) == CONFIRMED
    assert confidence_of(F(category="email", source="email_security", title="DMARC ausente")) == PROBABLE
    assert confidence_of(F(source="reputation", severity="high")) == CONFIRMED
    assert confidence_of(F(source="reputation", severity="medium")) == PROBABLE
    assert confidence_of(F(source="reputation", severity="info")) == POSSIBLE
    assert confidence_of(F(source="internetdb", severity="medium", fingerprint="infra|ports|9.9.9.9",
                           title="Puertos abiertos en 9.9.9.9")) == PROBABLE


def test_possible_high_does_not_inflate():
    # Un HIGH 'posible' pesa mucho menos que uno 'confirmado'.
    confirm = compute_exposure([F(category="exposure", severity="high", source="leak_check")])[0]
    posible = compute_exposure([F(category="brand", severity="high", title="solo registradas")])[0]
    assert posible < confirm, (posible, confirm)
    # KEV no-confirmada (medium) casi no aporta vs un medium confirmado.
    kev_med = compute_exposure([F(severity="medium", source="internetdb", fingerprint="infra|kev|3.88.0.1",
                                  title="CISA KEV en 3.88.0.1 - atribucion no confirmada")])[0]
    conf_med = compute_exposure([F(category="email", severity="medium", source="email_security", title="x")])[0]
    assert kev_med < conf_med, (kev_med, conf_med)


def test_is_confirmed_high_wrapper():
    assert is_confirmed_high(F(severity="high", source="leak_check"))
    assert not is_confirmed_high(F(severity="high", source="internetdb",
                                   fingerprint="infra|kev|3.88.0.1", title="CISA KEV - atribucion no confirmada"))
    assert not is_confirmed_high(F(severity="medium", source="leak_check"))  # no es high


def test_attribution_cloud_vs_dedicated():
    # Nube/CDN -> NO atribuida (baja a media): AWS por PTR, AWS/Azure/GCP por CIDR, CF por netname.
    assert _attribution("3.88.218.115", {}, "ec2-3-88-218-115.compute-1.amazonaws.com")[0] is False
    assert _attribution("35.170.129.233", {})[0] is False          # AWS CIDR
    assert _attribution("15.229.100.50", {})[0] is False           # AWS CIDR
    assert _attribution("4.228.124.89", {})[0] is False            # Azure CIDR
    assert _attribution("35.247.213.253", {})[0] is False          # GCP CIDR
    assert _attribution("104.16.5.5", {"netname": "CLOUDFLARENET"})[0] is False
    # ISP dedicado/atribuible -> atribuida (sube a alta).
    assert _attribution("200.108.136.16", {"org": "Nucleo S.A.", "netname": "NUCLEO-PY"})[0] is True
    assert _attribution("190.110.230.233", {"org": "Telecom", "netname": "TASA"}, "host.x.com.ar")[0] is True
    # La nota SIEMPRE incluye la IP.
    ok, note = _attribution("3.88.218.115", {}, "ec2-x.amazonaws.com")
    assert "3.88.218.115" in note and "no confirmada" in note.lower()


def test_ip_in_cloud():
    assert _ip_in_cloud("3.88.218.115") and _ip_in_cloud("104.16.0.1")
    assert not _ip_in_cloud("200.108.136.16")     # ISP PY, no cloud
    assert not _ip_in_cloud("no-es-ip")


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
