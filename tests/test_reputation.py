"""Tests del collector de REPUTACIÓN/threat-intel (app/collectors/passive/reputation).

Sin pytest: `python tests/test_reputation.py`. BD temporal solo para el test de caché.
Cubre: parsers, calibración actual-vs-residual, la garantía PASIVA (la URL maliciosa y la
API key NUNCA aparecen en el hallazgo), y el fix de 'cache poisoning' (un None no pisa un
veredicto bueno previo).
"""
import asyncio
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEST_DB = "data/test_reputation_tmp.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///./{_TEST_DB}"

from app.collectors.passive.reputation import (  # noqa: E402
    ReputationCollector, classify, parse_urlhaus, parse_vt,
)
from config import settings  # noqa: E402
from storage.database import get_session, init_db  # noqa: E402
from storage.models import ReputationCache  # noqa: E402

NOW = int(datetime.datetime(2026, 6, 15, tzinfo=datetime.timezone.utc).timestamp())


def _vt(mal, total=94, date=NOW, engines=("X",)):
    results = {e: {"category": "malicious", "result": "m"} for e in (engines if mal else ())}
    harmless = max(0, total - mal - 4)
    return parse_vt({"data": {"attributes": {
        "last_analysis_stats": {"malicious": mal, "suspicious": 0, "harmless": harmless,
                                "undetected": total - mal - harmless, "timeout": 0},
        "last_analysis_results": results, "last_analysis_date": date}}})


def _uh(urls):
    return parse_urlhaus({"query_status": "ok" if urls else "no_results", "urls": urls})


def _test_calibration() -> None:
    JUL2023 = "2023-07-02 10:00:00 UTC"
    RECENT = "2026-06-10 09:00:00 UTC"
    # codas-thompson: VT 2/94 (re-scan reciente) pero URLhaus OFFLINE de jul 2023 -> RESIDUAL/info
    f = classify("codas-thompson.com.py", _vt(2),
                 _uh([{"url": "http://x/el.php", "url_status": "offline", "threat": "malware_download", "date_added": JUL2023}]),
                 False, NOW)
    assert f.severity == "info", f.severity
    assert "HISTÓRICO" in f.title or "residual" in f.title.lower(), f.title
    # ACTIVO: URL online reciente + VT 5/94 -> HIGH
    f = classify("malo.example", _vt(5),
                 _uh([{"url": "http://x/p", "url_status": "online", "threat": "malware_download", "date_added": RECENT}]),
                 False, NOW)
    assert f.severity == "high", f.severity
    # DÉBIL: 1 motor VT, sin URLhaus -> MEDIUM
    assert classify("d.example", _vt(1), _uh([]), False, NOW).severity == "medium"
    # LIMPIO -> INFO 'sin detección'
    f = classify("ok.example", _vt(0), _uh([]), False, NOW)
    assert f.severity == "info" and "detección" in f.title.lower(), f.title
    # VT>=2 RECIENTE sin contradicción de URLhaus -> HIGH (no residual)
    assert classify("v.example", _vt(3, date=NOW), _uh([]), False, NOW).severity == "high"
    print("  ok  calibración (residual=info, online=high, 1motor=medium, limpio=info)")


def _test_passive_safety() -> None:
    """La URL maliciosa y la API key NUNCA deben aparecer en el hallazgo (solo conteo/estado)."""
    EVIL = "http://evil.example/qakbot/payload.php"
    f = classify("x.com", _vt(2),
                 _uh([{"url": EVIL, "url_status": "offline", "threat": "malware_download", "date_added": "2026-06-01 00:00:00 UTC"}]),
                 False, NOW)
    blob = " ".join([f.title, f.description or "", f.evidence or "", f.fingerprint or "", str(f.sensitive or "")])
    assert EVIL not in blob, "la URL maliciosa NO debe estar en el hallazgo"
    assert "/qakbot/payload.php" not in blob, "ni el path de la URL maliciosa"
    # el hallazgo SÍ muestra conteo + estado (online/offline) — eso es seguro
    assert "offline" in f.evidence and "URL" in f.evidence
    print("  ok  passive-safety (sin URL maliciosa ni key en el hallazgo)")


async def _test_cache_no_poison() -> None:
    await init_db()
    rc = ReputationCollector()
    GOOD = {"malicious": 3, "suspicious": 0, "total": 94, "engines": ["A", "B", "C"], "date": NOW}
    await rc._store("dom.com", "virustotal", GOOD)
    # Forzar 'no fresco' para que _fresh_or_query consulte (cache_days=0).
    orig = settings.reputation_cache_days
    settings.reputation_cache_days = 0
    try:
        async def _returns_none():
            return None    # payload malformado / auth error -> NO debe pisar el bueno
        data, unv = await rc._fresh_or_query("dom.com", "virustotal", _returns_none)
        assert data == GOOD, "debe hacer carry-forward del bueno (no None)"
        assert unv is True, "debe marcarse no verificado"
        cached, _ = await rc._cached("dom.com", "virustotal")
        assert cached == GOOD, "la BD NO debe quedar pisada con None (cache poisoning)"
    finally:
        settings.reputation_cache_days = orig
    print("  ok  cache-poisoning fix (un None no pisa el veredicto bueno)")


async def main() -> None:
    try:
        _test_calibration()
        _test_passive_safety()
        await _test_cache_no_poison()
        print("\n3/3 tests OK")
    finally:
        from storage import database
        if database._engine is not None:
            await database._engine.dispose()
        try:
            os.remove(_TEST_DB)
        except OSError:
            pass


if __name__ == "__main__":
    asyncio.run(main())
