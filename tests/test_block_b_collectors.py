"""Tests de los 4 collectors PASIVOS de exposición (Bloque B): grayhat_buckets, urlscan_search,
securitytrails, gitlab_secrets. Sin pytest ni red: `python tests/test_block_b_collectors.py`.

Cubre lo crítico del pedido:
  - índice SOLO: ningún collector consulta el sistema del objetivo (https://<dominio>), solo el
    índice de terceros (GrayhatWarfare / urlscan.io / SecurityTrails / GitLab);
  - parsers puros (filtro de relevancia, conteos, armado de hosts);
  - subdominios de nombre sensible marcados 'a verificar';
  - secretos REDACTADOS (nunca el valor completo) y exclusión de falsos positivos calibrada;
  - carry-forward: si la fuente falla -> SourceUnavailableError (no se borran hallazgos previos).
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app.core.secrets_store as ss  # noqa: E402
from app.collectors.base import SourceUnavailableError  # noqa: E402
from app.collectors.passive.grayhat_buckets import (  # noqa: E402
    GrayhatBucketsCollector, _org_keyword, _parse,
)
from app.collectors.passive.securitytrails import SecurityTrailsCollector, _hosts  # noqa: E402
from app.collectors.passive.urlscan_search import UrlscanSearchCollector  # noqa: E402
from app.collectors.passive.gitlab_secrets import GitlabSecretsCollector, _real_hits  # noqa: E402
from app.core.recon_hints import sensitive_sub_label  # noqa: E402

DOMAIN = "acme.com.py"


def _run(coro):
    return asyncio.run(coro)


def _stub_collect(inst, domain, *, canned=None, raises=None, recorder=None):
    """Corre inst.collect() con self.get parcheado: devuelve `canned` o lanza `raises`,
    registrando en `recorder` cada URL pedida (para verificar que NO se toca el objetivo)."""
    async def _get(client, url, *, params=None, headers=None, max_retries=None, expect="auto"):
        if recorder is not None:
            recorder.append(url)
        if raises is not None:
            raise raises
        return canned
    inst.get = _get  # type: ignore[assignment]
    return _run(inst.collect(domain, client=None))


def _no_target_contact(recorder, domain):
    """Ningún URL consultado apunta al sistema del objetivo (solo índices de terceros).
    El dominio puede ir como parámetro de búsqueda (?q=domain:acme...), pero NUNCA como host."""
    from urllib.parse import urlparse
    for u in recorder:
        host = (urlparse(u).hostname or "").lower()
        assert host != domain and not host.endswith("." + domain), \
            f"el collector tocó el objetivo (host={host}): {u}"


# ── recon_hints: detección de subdominios sensibles ──────────────────────────────────
def test_sensitive_sub_label():
    assert sensitive_sub_label("dev.acme.com", "acme.com") == "dev"
    assert sensitive_sub_label("vpn.acme.com", "acme.com") == "vpn"
    assert sensitive_sub_label("admin.panel.acme.com", "acme.com") in ("admin", "panel")
    assert sensitive_sub_label("jenkins-ci.acme.com", "acme.com") in ("jenkins", "ci")
    # Negativos: producción normal, el apex, o host ajeno al dominio.
    assert sensitive_sub_label("www.acme.com", "acme.com") is None
    assert sensitive_sub_label("shop.acme.com", "acme.com") is None
    assert sensitive_sub_label("acme.com", "acme.com") is None
    assert sensitive_sub_label("dev.evil.com", "acme.com") is None


# ── GrayhatWarfare ────────────────────────────────────────────────────────────────────
def test_grayhat_org_keyword():
    assert _org_keyword("techenterprise.com.py") == "techenterprise"
    assert _org_keyword("acme.com") == "acme"


def test_grayhat_parse_relevance_and_counts():
    data = {"buckets": [
        {"bucket": "acme-backups", "type": "s3", "fileCount": 1200},
        {"bucket": "acme-static", "type": "azure", "files": 3},
        {"bucket": "unrelated-corp", "type": "s3", "fileCount": 99},   # no contiene 'acme' -> fuera
        {"bucket": "acme-backups", "fileCount": 5},                    # duplicado por nombre -> fuera
        "no-es-dict",
    ]}
    out = _parse(data, "acme")
    names = [b["bucket"] for b in out]
    assert names == ["acme-backups", "acme-static"]          # relevancia + dedup
    assert out[0]["files"] == 1200 and out[1]["files"] == 3
    assert _parse(None, "acme") == [] and _parse({"x": 1}, "acme") == []


def test_grayhat_severity_and_index_only():
    canned = {"buckets": [
        {"bucket": "acme-secret-dump", "type": "s3", "fileCount": 5000},
        {"bucket": "acme-assets", "type": "gcs", "fileCount": 2},
        {"bucket": "acme-empty", "type": "s3", "fileCount": 0},
    ]}
    ss.resolve = lambda k: "FAKEKEY"                          # parchear gestor de tokens
    try:
        rec: list[str] = []
        out = _stub_collect(GrayhatBucketsCollector(), DOMAIN, canned=canned, recorder=rec)
    finally:
        pass
    sevs = {f.severity for f in out}
    assert {"high", "medium", "info"} == sevs                 # 5000->high, 2->medium, 0->info
    # SOLO índice: la URL es la API de GrayhatWarfare, nunca el objetivo.
    assert rec and all("buckets.grayhatwarfare.com" in u for u in rec)
    _no_target_contact(rec, DOMAIN)
    for f in out:
        assert f.fingerprint.startswith("exposure|bucket|")
        assert "NO se accedió" in f.description or "NO se accede" in f.recommendation


def test_grayhat_no_key_returns_empty():
    ss.resolve = lambda k: ""
    out = _stub_collect(GrayhatBucketsCollector(), DOMAIN, canned={"buckets": []})
    assert out == []


def test_grayhat_carry_forward_on_failure():
    ss.resolve = lambda k: "FAKEKEY"
    try:
        _stub_collect(GrayhatBucketsCollector(), DOMAIN, raises=RuntimeError("boom"))
        assert False, "debería haber lanzado SourceUnavailableError"
    except SourceUnavailableError:
        pass


# ── urlscan.io (búsqueda, índice) ─────────────────────────────────────────────────────
def test_urlscan_search_subdomains_and_index_only():
    canned = {"results": [
        {"page": {"domain": "dev.acme.com.py", "url": "https://dev.acme.com.py/x", "server": "nginx"}},
        {"page": {"domain": "www.acme.com.py", "url": "https://www.acme.com.py/"}},
        {"task": {"domain": "shop.acme.com.py"}},
        {"page": {"domain": "otrodominio.com"}},               # ajeno -> se ignora
    ]}
    rec: list[str] = []
    out = _stub_collect(UrlscanSearchCollector(), DOMAIN, canned=canned, recorder=rec)
    forgotten = [f for f in out if f.fingerprint.startswith("exposure|forgotten_sub|")]
    subs = [f for f in out if f.fingerprint.startswith("subdomain|")]
    assert any("dev.acme.com.py" in f.title for f in forgotten)    # sensible -> a verificar
    assert any(f.severity == "low" for f in forgotten)
    assert {f.title for f in subs} == {"www.acme.com.py", "shop.acme.com.py"}
    assert any(f.fingerprint == f"infra|urlscan_pages|{DOMAIN}" for f in out)   # páginas (info)
    assert any(f.fingerprint == f"tech|urlscan_server|{DOMAIN}" for f in out)   # tech (info)
    # SOLO índice: urlscan.io, jamás el objetivo.
    assert rec and all("urlscan.io" in u for u in rec)
    _no_target_contact(rec, DOMAIN)


def test_urlscan_search_carry_forward():
    try:
        _stub_collect(UrlscanSearchCollector(), DOMAIN, raises=RuntimeError("down"))
        assert False
    except SourceUnavailableError:
        pass


# ── SecurityTrails (DNS histórico) ─────────────────────────────────────────────────────
def test_securitytrails_hosts_builds_full_and_dedups():
    data = {"subdomains": ["dev", "www", "dev", "", "vpn"]}
    hosts = _hosts(data, "acme.com")
    assert hosts == ["dev.acme.com", "www.acme.com", "vpn.acme.com"]
    assert _hosts(None, "acme.com") == []


def test_securitytrails_flags_sensitive_and_index_only():
    ss.resolve = lambda k: "FAKEKEY"
    canned = {"subdomains": ["staging", "vpn", "www", "blog"]}
    rec: list[str] = []
    out = _stub_collect(SecurityTrailsCollector(), DOMAIN, canned=canned, recorder=rec)
    forgotten = [f for f in out if f.fingerprint.startswith("exposure|forgotten_sub|")]
    normal = [f for f in out if f.fingerprint.startswith("subdomain|")]
    assert {f.title.split()[0] for f in forgotten}  # hay sensibles
    assert any("staging.acme.com.py" in f.evidence for f in forgotten)
    assert any("vpn.acme.com.py" in f.evidence for f in forgotten)
    assert {f.title for f in normal} == {"www.acme.com.py", "blog.acme.com.py"}
    assert all(f.severity == "low" for f in forgotten)
    assert rec and all("securitytrails.com" in u for u in rec)
    _no_target_contact(rec, DOMAIN)


def test_securitytrails_no_key_returns_empty():
    ss.resolve = lambda k: ""
    out = _stub_collect(SecurityTrailsCollector(), DOMAIN, canned={"subdomains": ["dev"]})
    assert out == []


def test_securitytrails_carry_forward():
    ss.resolve = lambda k: "FAKEKEY"
    try:
        _stub_collect(SecurityTrailsCollector(), DOMAIN, raises=RuntimeError("429"))
        assert False
    except SourceUnavailableError:
        pass


# ── GitLab code search (secretos calibrados + redacción) ───────────────────────────────
def test_gitlab_real_hits_detects_and_excludes_code_fp():
    # Secreto real (AWS AKIA) -> detectado.
    hits = _real_hits('cfg = { aws: "AKIAIOSFODNN7EXAMPLE" }', "proj/x.py")
    assert any(h["slug"] == "aws_akia" for h in hits)
    # Falso positivo de código (polyfill de URL minificado): genérico que es property-access -> fuera.
    fp = _real_hits('password=ur.password,xr.host=ur.host', "proj/url.min.js")
    assert not any(h["slug"] == "generic_secret" for h in fp)


def test_gitlab_redacts_and_index_only():
    ss.resolve = lambda k: "glpat-FAKE"
    canned = [
        {"data": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"', "path": "config/prod.py", "project_id": 42},
        {"data": "solo menciona acme.com.py sin secreto", "path": "README.md", "project_id": 7},
    ]
    rec: list[str] = []
    out = _stub_collect(GitlabSecretsCollector(), DOMAIN, canned=canned, recorder=rec)
    assert len(out) == 1                                       # la mención sin secreto no se reporta
    f = out[0]
    assert f.severity == "high" and f.category == "exposure"
    assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence            # REDACTADO en evidencia
    assert "AKIAIOSFODNN7EXAMPLE" not in str(f.sensitive)      # nunca el valor completo
    assert f.sensitive["secrets"][0]["value"] is None          # no se persiste el valor (repo de terceros)
    assert "****" in f.evidence
    assert f.fingerprint.startswith("exposure|gitlab_secret|")
    assert rec and all("gitlab.com" in u for u in rec)         # SOLO índice de GitLab
    _no_target_contact(rec, DOMAIN)


def test_gitlab_no_token_returns_empty():
    ss.resolve = lambda k: ""
    out = _stub_collect(GitlabSecretsCollector(), DOMAIN, canned=[])
    assert out == []


def test_gitlab_carry_forward():
    ss.resolve = lambda k: "glpat-FAKE"
    try:
        _stub_collect(GitlabSecretsCollector(), DOMAIN, raises=RuntimeError("502"))
        assert False
    except SourceUnavailableError:
        pass


def test_gitlab_403_plan_gated_is_graceful():
    # 403 en la búsqueda global de blobs = GitLab Advanced Search (plan pago); con token VÁLIDO en
    # free igual da 403. Debe manejarse con gracia (SourceUnavailableError -> no_data informativo),
    # con un mensaje que explique que es por plan (no por el token) e incluya status + URL.
    import httpx as _httpx
    ss.resolve = lambda k: "glpat-VALIDO"
    req = _httpx.Request("GET", "https://gitlab.com/api/v4/search?scope=blobs&search=%22acme%22")
    err = _httpx.HTTPStatusError("403", request=req, response=_httpx.Response(403, request=req))
    try:
        _stub_collect(GitlabSecretsCollector(), DOMAIN, raises=err)
        assert False, "debió lanzar SourceUnavailableError"
    except SourceUnavailableError as e:
        msg = str(e).lower()
        assert "advanced search" in msg and "plan pago" in msg
        assert "403" in msg and "gitlab.com/api/v4/search" in msg
        assert "github_secrets" in msg                       # apunta a la fuente real en free


def test_gitlab_off_by_default_but_selectable():
    from app.collectors.registry import all_collectors
    assert GitlabSecretsCollector.enabled_by_default is False
    assert "gitlab_secrets" not in [c.name for c in all_collectors()]                    # off por defecto
    assert "gitlab_secrets" in [c.name for c in all_collectors(include_optional=True)]   # opt-in seleccionable


_REAL_RESOLVE = ss.resolve   # guardar el original para restaurar al final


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
        finally:
            ss.resolve = _REAL_RESOLVE   # no contaminar otras pruebas/proceso
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
