"""Tests del manejo mejorado de Wayback (histórico).

Sin pytest: corre con `python tests/test_wayback.py`. Cubre:
  - snapshot_url() y el filtro de ruido is_noise()
  - check_liveness() (con un cliente HTTP falso): alive / dead / unknown
  - report_data.analyze(): un histórico "muerto" (no accesible hoy) NO infla el conteo
    ni la severidad y queda separado como "requiere verificación"; un sensible que
    sigue accesible HOY (category=exposure) SÍ cuenta.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.collectors.passive._wayback_common import (  # noqa: E402
    check_liveness, check_many, is_noise, is_sensitive_historical, snapshot_url,
)
from app.export.report_data import analyze  # noqa: E402
from storage.models import Finding  # noqa: E402


def F(category, severity, title, fingerprint, source, description="", evidence=""):
    return Finding(category=category, severity=severity, title=title, description=description,
                   evidence=evidence, source=source, recommendation=None, fingerprint=fingerprint)


# ── snapshot + ruido ──────────────────────────────────────────────────────────

def test_snapshot_url():
    assert snapshot_url("20210507", "http://x.com.py/a") == "https://web.archive.org/web/20210507/http://x.com.py/a"
    assert snapshot_url("", "http://x.com.py/a") == "https://web.archive.org/web/*/http://x.com.py/a"
    assert snapshot_url("nodigits", "http://x.com.py/a").startswith("https://web.archive.org/web/*/")


def test_is_noise():
    noise = [
        "http://x.com.py/ads.txt", "http://x.com.py/app-ads.txt",
        "http://x.com.py/.well-known/security.txt", "http://x.com.py/.well-known/dnt-policy.txt",
        "http://x.com.py/.well-known/nodeinfo", "http://x.com.py/p?utm_source=fb",
        "http://x.com.py/p?gclid=123", "http://x.com.py/style.css", "http://x.com.py/app.js",
        "http://x.com.py/logo.png", "http://x.com.py/banner.swf",
        # /.well-known/* completo es público por diseño (descubrimiento/políticas), incluso
        # los que no estaban en la lista vieja: assetlinks.json, gpc.json, openid-configuration.
        "http://x.com.py/.well-known/assetlinks.json", "http://x.com.py/.well-known/gpc.json",
        "http://x.com.py/.well-known/openid-configuration", "http://x.com.py/.well-known/algo-nuevo",
        'http://x.com.py/%22https://siteassets.parastorage.com/p',  # malformada (CDX junk)
    ]
    real = [
        "http://x.com.py/wp-config.php.bak", "http://x.com.py/backup.sql",
        "http://x.com.py/a-la-cancha", "http://x.com.py/?cat=10", "http://x.com.py/admin/login",
    ]
    for u in noise:
        assert is_noise(u), f"debería ser ruido: {u}"
    for u in real:
        assert not is_noise(u), f"NO debería ser ruido: {u}"


def test_is_sensitive_historical():
    # Benignas por diseño -> NO sensibles (los falsos positivos del clasificador viejo):
    # /.well-known/*, assets estáticos de plugins/themes, imágenes y páginas normales.
    benign = [
        "https://www.codas-thompson.com.py/.well-known/assetlinks.json",
        "https://www.codas-thompson.com.py/.well-known/gpc.json",
        "https://www.codas-thompson.com.py/.well-known/openid-configuration",
        "http://codas-thompson.com.py/gfx/fotos/mapita_01_t.jpg",
        "https://www.codas-thompson.com.py/wp-content/plugins/mailchimp-for-wp/assets/js/forms-api.min.js",
        "http://x.com.py/wp-content/plugins/mailchimp-for-wp/assets/js/forms-api.min.js?ver=4.0.12",
        "https://x.com.py/wp-content/themes/foo/style.css",
        "http://x.com.py/about", "http://x.com.py/data/info.json",
    ]
    # Genuinamente sensibles -> SÍ deben contar (medium/high).
    sensitive = [
        "http://x.com.py/backup.sql", "http://x.com.py/db.sql.gz",
        "http://x.com.py/.env", "http://x.com.py/config/.env.bak",
        "http://x.com.py/wp-config.php.bak", "http://x.com.py/site.zip",
        "http://x.com.py/.git/config", "http://x.com.py/.git/",
        "http://x.com.py/phpmyadmin/", "http://x.com.py/adminer.php",
        "http://x.com.py/wp-admin/", "http://x.com.py/phpinfo.php",
    ]
    for u in benign:
        assert not is_sensitive_historical(u), f"NO debería ser sensible: {u}"
    for u in sensitive:
        assert is_sensitive_historical(u), f"debería ser sensible: {u}"


# ── liveness con cliente falso ────────────────────────────────────────────────

class _Resp:
    def __init__(self, code): self.status_code = code


class _FakeClient:
    """Cliente HTTP falso: mapea url -> código o Exception."""
    def __init__(self, mapping): self.mapping = mapping

    async def get(self, url, timeout=None, follow_redirects=None):
        v = self.mapping.get(url, 404)
        if isinstance(v, Exception):
            raise v
        return _Resp(v)


async def _test_liveness():
    cli = _FakeClient({
        "http://x.com.py/alive": 200,
        "http://x.com.py/redir": 301,
        "http://x.com.py/gone": 404,
        "http://x.com.py/err500": 503,
        "http://x.com.py/timeout": TimeoutError("boom"),
    })
    assert await check_liveness(cli, "http://x.com.py/alive") == "alive"
    assert await check_liveness(cli, "http://x.com.py/redir") == "alive"
    assert await check_liveness(cli, "http://x.com.py/gone") == "dead"
    assert await check_liveness(cli, "http://x.com.py/err500") == "dead"
    assert await check_liveness(cli, "http://x.com.py/timeout") == "unknown"
    assert await check_liveness(cli, "") == "unknown"
    # check_many respeta el tope (las que exceden quedan 'unknown')
    urls = [f"http://x.com.py/alive" for _ in range(1)] + ["http://x.com.py/gone"]
    res = await check_many(cli, urls, cap=1)
    assert res["http://x.com.py/alive"] == "alive"
    assert res["http://x.com.py/gone"] == "unknown"   # excedió el cap -> no chequeada
    print("  ok  test_liveness (alive/dead/unknown + cap)")


# ── report_data: muertos no inflan; vivos sí; separados ───────────────────────

def test_dead_historical_does_not_inflate():
    base = [
        F("email", "high", "Sin registro DMARC", "email|dmarc|x.com.py", "email_security"),
    ]
    # Histórico sensible MUERTO (no accesible hoy) -> archive/info, "requiere verificación"
    dead = F("archive", "info", "Backup de base de datos expuesto — histórico, no accesible hoy (404)",
             "archive|wayback_sensitive_hist|sqlpat|x.com.py", "wayback_sensitive")
    # Inventario histórico normal -> archive/info
    inv = F("archive", "info", "http://x.com.py/about", "archive|http://x.com.py/about", "wayback")

    a_base = analyze(base)
    a_with_dead = analyze(base + [dead, inv])
    # El histórico muerto + inventario NO cambian el conteo accionable ni la severidad
    assert a_with_dead.actionable_total == a_base.actionable_total, (
        a_with_dead.actionable_total, a_base.actionable_total)
    assert a_with_dead.sev_counts == a_base.sev_counts, a_with_dead.sev_counts
    # Quedan como informativos, separados, con etiqueta "requieren verificación"
    keys = {it.key for it in a_with_dead.informational}
    assert "g:archive_sensitive_hist" in keys, keys
    sens = next(it for it in a_with_dead.informational if it.key == "g:archive_sensitive_hist")
    assert sens.historical is True
    assert "requieren verificación" in sens.title.lower() or "verificaci" in sens.title.lower()


def test_alive_sensitive_counts_as_active():
    # Sensible que SIGUE accesible hoy -> exposure/medium -> cuenta como accionable
    alive = F("exposure", "medium", "Backup de base de datos expuesto — sigue accesible hoy",
              "exposure|wayback_sensitive|sqlpat|x.com.py", "wayback_sensitive")
    a = analyze([alive])
    assert a.actionable_total == 1, a.actionable_total
    assert a.sev_counts["medium"] == 1, a.sev_counts
    # NO es histórico (es exposición activa confirmada)
    assert all(not it.historical for it in a.actionable)


def test_legacy_archive_medium_still_grouped():
    # Compat: un archive medium viejo (pre-mejora) se sigue agrupando como histórico
    legacy = F("archive", "medium", "http://x.com.py/_api/x", "archive|http://x.com.py/_api/x", "wayback")
    a = analyze([legacy])
    # Es histórico; si bien cuenta (severidad media legacy), queda marcado historical
    assert any(it.key == "g:archive_sensitive" and it.historical for it in a.actionable + a.informational)


def main():
    sync = [(n, f) for n, f in sorted(globals().items())
            if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in sync:
        try:
            fn(); print(f"  ok  {name}")
        except AssertionError as e:
            failed += 1; print(f"FAIL  {name}: {e}")
    try:
        asyncio.run(_test_liveness())
    except AssertionError as e:
        failed += 1; print(f"FAIL  test_liveness: {e}")
    total = len(sync) + 1
    print(f"\n{total - failed}/{total} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
