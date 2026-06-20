"""Tests de la detección de CDN por rango y la CONSOLIDACIÓN de IPs de borde en ip_intel.
Sin pytest ni red: `python tests/test_ip_cdn_consolidation.py`.

Cubre el caso: un host detrás de un CDN (un subdominio -> decenas de IPs 2600:9000:*
de Amazon CloudFront) generaba un hallazgo "dueno desconocido" por CADA IP. Ahora:
  - la IP se atribuye al proveedor por RANGO (Amazon CloudFront), no "dueno desconocido";
  - las IPs de borde del mismo proveedor se COLAPSAN en UN solo hallazgo;
  - es INFO/contexto y NO se le imputan puertos/CVE (InternetDB) a esas IPs del CDN.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app.core.ip_intel as ipi  # noqa: E402
from app.core.ip_intel import (  # noqa: E402
    IpIntelCollector, _canonical_provider, _provider_for_ip, enrich,
)

# IPs de ejemplo de un host detrás de CloudFront (12 IPs).
CF_V4 = ["18.155.21.78", "18.155.21.23", "18.155.21.129", "18.155.21.90"]
CF_V6 = [f"2600:9000:294e:{h}:1:8bf3:ef80:93a1"
         for h in ("1e00", "5c00", "7600", "6a00", "8400", "4200", "9000", "3000")]
DED = "200.108.136.16"   # IP dedicada de un ISP de Paraguay (Nucleo S.A.)


# ── Detección de proveedor por rango / PTR / netname ─────────────────────────────────
def test_provider_for_ip_ranges():
    assert _provider_for_ip("2600:9000:294e::1") == ("Amazon CloudFront", True)  # IPv6 del bug
    assert _provider_for_ip("18.155.21.78") == ("Amazon CloudFront", True)       # CF gana a AWS general
    assert _provider_for_ip("3.88.218.115") == ("Amazon AWS", False)             # AWS general (no CF)
    assert _provider_for_ip("104.16.5.5") == ("Cloudflare", True)
    assert _provider_for_ip("151.101.1.1") == ("Fastly", True)
    assert _provider_for_ip("2.16.1.1") == ("Akamai", True)
    assert _provider_for_ip("35.247.213.253") == ("Google", False)
    assert _provider_for_ip(DED) == (None, False)                                # ISP dedicado
    assert _provider_for_ip("no-es-ip") == (None, False)


def test_canonical_via_ptr_and_netname():
    assert _canonical_provider("1.2.3.4", {}, "ec2-1-2-3-4.compute-1.amazonaws.com") == ("Amazon AWS", False)
    assert _canonical_provider("1.2.3.4", {}, "server-1-2-3-4.cloudfront.net") == ("Amazon CloudFront", True)
    assert _canonical_provider("9.9.9.9", {"netname": "CLOUDFLARENET"}) == ("Cloudflare", True)
    # El rango manda sobre todo: una IP de CloudFront aunque el netname diga "AMAZON".
    assert _canonical_provider("18.155.21.78", {"netname": "AMAZON-AES"}) == ("Amazon CloudFront", True)
    assert _canonical_provider(DED, {"org": "Nucleo S.A.", "netname": "NUCLEO-PY"}) == (None, False)


# ── Helpers para correr enrich() con todo stubbeado (sin red ni DNS) ──────────────────
def _run(coro):
    return asyncio.run(coro)


_ORIG = {
    "_resolve_ips": ipi._resolve_ips, "_reverse_dns": ipi._reverse_dns,
    "_internetdb": ipi._internetdb, "_reverse_ip": ipi._reverse_ip,
    "refresh_kev": ipi.refresh_kev, "lookup_ip": IpIntelCollector.lookup_ip,
}


def _restore():
    ipi._resolve_ips = _ORIG["_resolve_ips"]
    ipi._reverse_dns = _ORIG["_reverse_dns"]
    ipi._internetdb = _ORIG["_internetdb"]
    ipi._reverse_ip = _ORIG["_reverse_ip"]
    ipi.refresh_kev = _ORIG["refresh_kev"]
    IpIntelCollector.lookup_ip = _ORIG["lookup_ip"]


def _setup(host_ips: dict, rdap: dict, internetdb: dict, kev: set):
    async def _resolve(host):
        return set(host_ips.get(host, set()))

    async def _rev(ip):
        return None

    async def _idb(ip, client, col):
        return internetdb.get(ip)

    async def _revip(ip, client, col):
        return None

    async def _kev(client):
        return set(kev)

    async def _lookup(self, ip, client):
        return rdap.get(ip, {})

    ipi._resolve_ips = _resolve
    ipi._reverse_dns = _rev
    ipi._internetdb = _idb
    ipi._reverse_ip = _revip
    ipi.refresh_kev = _kev
    IpIntelCollector.lookup_ip = _lookup


def _enrich(host_ips, rdap=None, internetdb=None, kev=None, domain="acme.com"):
    _setup(host_ips, rdap or {}, internetdb or {}, kev or set())
    try:
        return _run(enrich(domain, set(host_ips), client=None))
    finally:
        _restore()


# ── El bug: 12 IPs de CloudFront -> UN solo hallazgo, sin duplicados ni KEV imputada ──
def test_cloudfront_consolidated_into_single_finding():
    host = "estado-cuenta.acme.com"
    host_ips = {host: CF_V4 + CF_V6, "acme.com": [DED]}
    rdap = {DED: {"org": "Nucleo S.A.", "netname": "NUCLEO-PY", "country": "PY", "cidr": "200.108.0.0/16"}}
    # KEV tanto en una IP de CloudFront (debe IGNORARSE) como en la dedicada (debe aparecer).
    idb = {CF_V4[0]: {"ports": [443], "vulns": ["CVE-2021-44228"]},
           DED: {"ports": [22, 443], "vulns": ["CVE-2021-44228"]}}
    f = _enrich(host_ips, rdap, idb, {"CVE-2021-44228"})

    cdn = [x for x in f if (x.fingerprint or "").startswith("infra|cdn|")]
    assert len(cdn) == 1, [x.fingerprint for x in f]
    c = cdn[0]
    assert c.fingerprint == "infra|cdn|amazon_cloudfront"
    assert c.severity == "info"
    assert "Amazon CloudFront" in c.title and host in c.title
    assert "12 IPs de borde" in c.title
    assert "dueno desconocido" not in (c.title + c.evidence).lower()

    # NINGÚN hallazgo per-IP ni KEV/puertos/CVE para las IPs de CloudFront (consolidadas).
    cf_ips = set(CF_V4 + CF_V6)
    bad_prefixes = ("infra|ip|", "infra|kev|", "infra|ports|", "infra|cve_potential|")
    for x in f:
        fp = x.fingerprint or ""
        if fp.startswith(bad_prefixes):
            assert not any(ip in fp for ip in cf_ips), f"hallazgo per-IP imputado a CDN: {fp}"


def test_dedicated_ip_still_individual_and_attributed():
    host_ips = {"estado-cuenta.acme.com": CF_V4 + CF_V6, "acme.com": [DED]}
    rdap = {DED: {"org": "Nucleo S.A.", "netname": "NUCLEO-PY", "country": "PY"}}
    idb = {DED: {"ports": [22, 443], "vulns": ["CVE-2021-44228"]}}
    f = _enrich(host_ips, rdap, idb, {"CVE-2021-44228"})

    # La IP dedicada sigue como hallazgo individual, con dueño nombrado (no "dueno desconocido").
    ded = [x for x in f if x.fingerprint == f"infra|ip|{DED}"]
    assert len(ded) == 1
    assert "Nucleo S.A." in ded[0].evidence
    # Su KEV SÍ se reporta y, al ser IP dedicada/atribuible, es ALTA.
    kev = [x for x in f if x.fingerprint == f"infra|kev|{DED}"]
    assert len(kev) == 1 and kev[0].severity == "high"


def test_two_general_cloud_ips_consolidate():
    # 2 IPs de AWS general (mismo proveedor, NO CDN puro) -> se CONSOLIDA el propietario (un solo
    # hallazgo, sin per-IP), PERO la exposición (KEV) SÍ se reporta y DEMOTADA (podría ser del
    # propio objetivo: no se oculta, se pondera con cautela).
    host_ips = {"app.acme.com": ["3.88.0.1", "3.89.0.1"]}
    idb = {"3.88.0.1": {"ports": [443], "vulns": ["CVE-2021-44228"]}}
    f = _enrich(host_ips, {}, idb, {"CVE-2021-44228"})
    cdn = [x for x in f if x.fingerprint == "infra|cdn|amazon_aws"]
    assert len(cdn) == 1 and "(2 IPs)" in cdn[0].title          # nube general -> "IPs", no "de borde"
    assert not [x for x in f if (x.fingerprint or "").startswith("infra|ip|")]   # propietario consolidado
    # InternetDB NO se omite en nube general: la KEV aparece, demotada (atribución no confirmada).
    kev = [x for x in f if x.fingerprint == "infra|kev|3.88.0.1"]
    assert len(kev) == 1 and kev[0].severity == "medium" and "no confirmada" in kev[0].title.lower()


def test_single_cloud_ip_not_consolidated():
    # 1 sola IP de nube general (EC2 dedicado) -> NO se consolida: hallazgo per-IP + InternetDB.
    host_ips = {"acme.com": ["3.88.0.1"]}
    idb = {"3.88.0.1": {"ports": [443], "vulns": ["CVE-2021-44228"]}}
    f = _enrich(host_ips, {}, idb, {"CVE-2021-44228"})
    assert not [x for x in f if (x.fingerprint or "").startswith("infra|cdn|")]
    assert [x for x in f if x.fingerprint == "infra|ip|3.88.0.1"]
    # KEV en IP de nube general AISLADA -> se reporta pero DEMOTADA (atribución no confirmada).
    kev = [x for x in f if x.fingerprint == "infra|kev|3.88.0.1"]
    assert len(kev) == 1 and kev[0].severity == "medium" and "no confirmada" in kev[0].title.lower()


def main():
    tests = [(n, fn) for n, fn in sorted(globals().items()) if n.startswith("test_") and callable(fn)]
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
            _restore()
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
