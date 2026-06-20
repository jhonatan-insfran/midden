"""Inteligencia de IPs: resuelve hosts a IPs e identifica al dueno (RDAP / PTR).

Fase de enriquecimiento posterior al descubrimiento de subdominios. Toma los
hosts hallados (apex + subdominios + dominios que comparten certificado), los
resuelve a IPs, y para cada IP unica consulta:
  - RDAP de IP (rdap.org -> RIR correspondiente): organizacion, red, CIDR, pais.
  - DNS inverso (PTR): hostname que el proveedor publica para esa IP.
Todo pasivo y gratuito, sin Shodan/Censys. Sirve para responder "de quien es la
IP" y para confirmar si dos hosts comparten infraestructura (misma IP/proveedor).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

import dns.asyncresolver
import dns.resolver
import dns.reversename
import httpx

from app.collectors.base import BaseCollector, FindingData, is_under, normalize_cert_name
from app.core.kev import refresh_kev

# Proveedores de nube / hosting compartido / CDN. Si la IP es de uno de estos, su
# atribucion al objetivo NO es segura: las CVE de esa IP pueden ser de otro inquilino,
# asi que no se le imputan a la organizacion (se marca "atribucion no confirmada").
# Se matchea por PALABRA COMPLETA (word boundary) sobre el org/netname del RDAP, para
# no marcar por substring (ej. 'render' no debe disparar con 'renderforest').
_SHARED_PROVIDERS = (
    "digitalocean", "cloudflare", "amazon", "aws", "ec2", "google", "microsoft", "msft",
    "azure", "ovh", "hetzner", "linode", "akamai", "fastly", "godaddy", "hostinger",
    "namecheap", "contabo", "vultr", "oracle", "leaseweb", "scaleway", "hostgator",
    "bluehost", "dreamhost", "gandi", "ionos", "wix", "squarespace",
    "shopify", "fastcomet", "siteground", "kinsta", "wpengine", "vercel",
    "netlify", "heroku", "alibaba", "tencent",
)
_SHARED_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(re.escape(p) for p in _SHARED_PROVIDERS) + r")(?![a-z0-9])"
)
# Netnames RDAP (handle del registro) que delatan nube/CDN aun CONCATENADOS, donde el word
# boundary de arriba falla (ej. "CLOUDFLARENET", "AMAZON-AES", "GOOGLE", "MSFT-..."): match por PREFIJO.
_CLOUD_NETNAME_PREFIX = (
    "cloudflare", "amazon", "amazo", "google", "microsoft", "msft", "akamai", "fastly",
    "digitalocean", "ovh", "hetzner", "linode", "azure",
)
# PTR (DNS inverso) que delata nube/CDN aunque el RDAP no lo diga: es la señal más fuerte para
# EC2/Compute (sus IPs llevan estos sufijos en el PTR).
_CLOUD_PTR = (
    "amazonaws.com", "googleusercontent.com", "1e100.net", "cloudapp.azure.com", "cloudapp.net",
    "cloudfront.net", "akamaitechnologies.com", "akamai.net", "fastly.net", "digitalocean.com",
    "linode.com", "ovh.net", "your-server.de",
)
# ── Proveedores CDN / nube por RANGO de IP (además de RDAP/PTR) ───────────────────────
# (proveedor, es_cdn_puro, [cidrs]). El ORDEN IMPORTA en _provider_for_ip (primer match gana):
# primero los CDN "puros" y disjuntos (Cloudflare/Fastly/Akamai), luego Amazon CloudFront ANTES
# que Amazon AWS general (los rangos de CloudFront son SUBCONJUNTO del espacio AWS), y las nubes
# generales al final. es_cdn_puro=True: red SOLO de borde/CDN (nunca una VM del inquilino) -> se
# consolida y NO se le imputan puertos/CVE al objetivo. Rangos curados de fuentes OFICIALES (AWS
# ip-ranges.json service=CLOUDFRONT, Cloudflare ips-v4/v6, Fastly public-ip-list, Azure Service
# Tags, Google goog.json) — no exhaustivos (PTR/netname cubren el resto). Pueden cambiar: las
# listas de los CDN derivan semanalmente, re-verificar periódicamente.
_PROVIDER_RANGES: tuple[tuple[str, bool, tuple[str, ...]], ...] = (
    ("Cloudflare", True, (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )),
    ("Fastly", True, (
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
        "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
        "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
        "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
        "2a04:4e40::/32", "2a04:4e42::/32",
    )),
    ("Akamai", True, (
        # 23.72.0.0/13 omitido a propósito: reasignado tras 2025-07-01 (ya no es Akamai).
        "2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.192.0.0/11", "95.100.0.0/15",
        "96.6.0.0/15", "104.64.0.0/10", "184.24.0.0/13", "184.50.0.0/15", "88.221.0.0/16",
        "72.246.0.0/15", "60.254.128.0/18",
        "2600:1400::/24", "2a02:26f0::/32", "2405:9600::/32",
    )),
    ("Amazon CloudFront", True, (
        "3.160.0.0/13", "3.168.0.0/14", "13.224.0.0/14", "18.64.0.0/14", "108.156.0.0/14",
        "3.174.0.0/15", "13.32.0.0/15", "18.154.0.0/15", "18.160.0.0/15", "18.164.0.0/15",
        "18.172.0.0/15", "18.238.0.0/15", "18.244.0.0/15", "52.84.0.0/15", "108.138.0.0/15",
        "3.173.0.0/16", "13.35.0.0/16", "13.249.0.0/16", "15.158.0.0/16", "18.68.0.0/16",
        "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16", "65.8.0.0/16", "99.84.0.0/16",
        "99.86.0.0/16", "130.176.0.0/16", "143.204.0.0/16", "144.220.0.0/16",
        "64.252.64.0/18", "205.251.192.0/19",
        "2600:9000::/28", "2600:f0f0:5504::/46", "2400:7fc0:500::/40",
        "2404:c2c0:500::/40", "2001:3fc6:20::/43",
    )),
    ("Google", False, (
        "8.8.4.0/24", "8.8.8.0/24", "23.236.48.0/20", "23.251.128.0/19", "34.0.0.0/9",
        "34.128.0.0/10", "35.184.0.0/13", "35.192.0.0/11", "35.224.0.0/11", "35.240.0.0/13",
        "64.233.160.0/19", "66.102.0.0/20", "66.249.64.0/19", "72.14.192.0/18", "74.125.0.0/16",
        "104.154.0.0/15", "104.196.0.0/14", "108.170.192.0/18", "108.177.0.0/17", "130.211.0.0/16",
        "136.64.0.0/11", "142.250.0.0/15", "146.148.0.0/17", "162.120.128.0/17", "172.217.0.0/16",
        "172.253.0.0/16", "173.194.0.0/16", "192.178.0.0/15", "209.85.128.0/17", "216.58.192.0/19",
        "216.239.32.0/19",
        "2001:4860::/32", "2404:6800::/32", "2404:f340::/32", "2600:1900::/28", "2605:ef80::/32",
        "2606:40::/32", "2606:73c0::/32", "2607:f8b0::/32", "2620:11a:a000::/40",
        "2620:120:e000::/40", "2800:3f0::/32", "2a00:1450::/32", "2c0f:fb50::/32",
    )),
    ("Microsoft Azure", False, (
        "4.224.0.0/11", "13.64.0.0/11", "20.0.0.0/11", "20.36.0.0/14", "20.40.0.0/13",
        "20.48.0.0/12", "20.64.0.0/10", "20.160.0.0/12", "20.184.0.0/13", "40.64.0.0/10",
        "40.76.0.0/14", "40.80.0.0/12", "40.112.0.0/13", "40.120.0.0/14", "48.192.0.0/10",
        "52.112.0.0/14", "52.120.0.0/14", "52.136.0.0/13", "52.148.0.0/14", "52.152.0.0/13",
        "52.160.0.0/11", "52.224.0.0/11", "74.224.0.0/11", "104.40.0.0/13", "104.208.0.0/13",
        "172.160.0.0/11", "172.200.0.0/13", "191.232.0.0/13",
        "2603:1000::/24", "2a01:111::/32", "2602:fd5e::/32",
    )),
    ("Amazon AWS", False, (
        "3.0.0.0/8", "13.32.0.0/12", "13.48.0.0/12", "13.112.0.0/13", "13.208.0.0/12",
        "15.152.0.0/13", "15.160.0.0/12", "15.176.0.0/12", "15.220.0.0/14", "15.228.0.0/14",
        "16.0.0.0/12", "16.24.0.0/13", "18.32.0.0/11", "18.64.0.0/10", "18.128.0.0/9",
        "34.192.0.0/10", "35.71.64.0/18", "35.80.0.0/12", "35.96.0.0/12", "35.152.0.0/13",
        "35.160.0.0/12", "43.192.0.0/11", "43.224.16.0/20", "44.192.0.0/10", "50.16.0.0/14",
        "51.16.0.0/15", "52.0.0.0/10", "52.64.0.0/12", "52.84.0.0/14", "52.92.0.0/14",
        "52.119.128.0/17", "52.192.0.0/11", "54.64.0.0/11", "54.144.0.0/12", "54.160.0.0/11",
        "54.192.0.0/12", "54.224.0.0/11", "56.125.0.0/16", "99.77.128.0/17", "99.78.0.0/18",
        "99.80.0.0/12", "107.20.0.0/14", "108.128.0.0/13", "176.32.0.0/12",
        "2600:1f00::/24", "2406:da00::/24", "2a05:d000::/25",
    )),
)

# Expandir a (proveedor, es_cdn_puro, red) preservando el ORDEN (primer match gana).
_PROVIDER_NETS: list = []
for _name, _pure, _cidrs in _PROVIDER_RANGES:
    for _c in _cidrs:
        try:
            _PROVIDER_NETS.append((_name, _pure, ipaddress.ip_network(_c)))
        except ValueError:
            pass
# Conjunto plano para _ip_in_cloud (cualquier proveedor cuenta como "nube/CDN").
_CLOUD_NETS = [net for _n, _p, net in _PROVIDER_NETS]

# Sufijos PTR -> (proveedor canónico, es_cdn_puro). PTR es la señal más confiable para EC2/Akamai.
_PTR_TO_PROVIDER = (
    ("cloudfront.net", "Amazon CloudFront", True),
    ("amazonaws.com", "Amazon AWS", False),
    ("akamaitechnologies.com", "Akamai", True),
    ("akamai.net", "Akamai", True),
    ("fastly.net", "Fastly", True),
    ("1e100.net", "Google", False),
    ("googleusercontent.com", "Google", False),
    ("googlebot.com", "Google", False),
    ("cloudapp.azure.com", "Microsoft Azure", False),
    ("cloudapp.net", "Microsoft Azure", False),
)
# Prefijo de netname RDAP -> (proveedor canónico, es_cdn_puro).
_NETNAME_TO_PROVIDER = (
    ("cloudflare", "Cloudflare", True),
    ("amazon", "Amazon AWS", False),
    ("amazo", "Amazon AWS", False),
    ("google", "Google", False),
    ("akamai", "Akamai", True),
    ("fastly", "Fastly", True),
    ("microsoft", "Microsoft Azure", False),
    ("msft", "Microsoft Azure", False),
    ("azure", "Microsoft Azure", False),
)


def _ip_in_cloud(ip: str) -> bool:
    """True si la IP cae en un rango de nube/CDN conocido (_CLOUD_NETS)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CLOUD_NETS if net.version == addr.version)


def _provider_for_ip(ip: str) -> tuple[str | None, bool]:
    """(proveedor, es_cdn_puro) si la IP cae en un rango CDN/nube conocido; (None, False) si no.
    El orden de _PROVIDER_NETS garantiza que CloudFront gane ANTES que AWS general."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, False
    for name, pure, net in _PROVIDER_NETS:
        if net.version == addr.version and addr in net:
            return name, pure
    return None, False


def _canonical_provider(ip: str, info: dict, ptr: str | None = None) -> tuple[str | None, bool]:
    """Proveedor CDN/nube CANÓNICO de la IP combinando rango (lo más fiable para CDN) -> PTR ->
    netname RDAP. Devuelve (nombre, es_cdn_puro), o (None, False) si no es de un proveedor conocido
    (IP dedicada / ISP). Se usa para NOMBRAR al dueño (evita "dueno desconocido") y para CONSOLIDAR
    las IPs de borde de un mismo proveedor en un único hallazgo."""
    name, pure = _provider_for_ip(ip)
    if name:
        return name, pure
    ptr_l = (ptr or "").strip().lower().rstrip(".")
    for suf, pname, ppure in _PTR_TO_PROVIDER:
        if ptr_l == suf or ptr_l.endswith("." + suf):
            return pname, ppure
    netname = (info.get("netname") or "").strip().lower()
    for pref, pname, ppure in _NETNAME_TO_PROVIDER:
        if netname.startswith(pref):
            return pname, ppure
    return None, False


def _provider_slug(name: str) -> str:
    """Slug estable para el fingerprint del hallazgo consolidado (Amazon CloudFront -> amazon_cloudfront)."""
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


MAX_CVE_SHOWN = 10   # CVE potenciales mostradas en la evidencia; el resto se colapsa

# Limites para que el enriquecimiento no se dispare en dominios con cientos de subs
MAX_HOSTS = 200      # cuantos hostnames resolvemos
MAX_IPS = 40         # cuantas IPs unicas consultamos en RDAP
RESOLVE_CONCURRENCY = 10
# Reverse-IP: hackertarget tiene cuota diaria, asi que limitamos a pocas IPs;
# y capeamos vecinos por IP para no inundar con co-tenants de hosting masivo.
REVERSE_IP_MAX_IPS = 8
REVERSE_IP_MAX_HOSTS = 60
# Si una IP tiene mas vecinos que esto, es hosting compartido masivo: los vecinos
# son co-tenants sin relacion (ruido). Se reportan como un unico hallazgo resumen.
SHARED_HOSTING_THRESHOLD = 25


async def _resolve_ips(host: str) -> set[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 8.0
    ips: set[str] = set()
    for rtype in ("A", "AAAA"):
        try:
            ans = await resolver.resolve(host, rtype)
            for r in ans:
                ips.add(r.to_text())
        except Exception:
            continue
    return ips


async def _reverse_dns(ip: str) -> str | None:
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 5.0
        resolver.lifetime = 8.0
        ans = await resolver.resolve(dns.reversename.from_address(ip), "PTR")
        return str(ans[0]).rstrip(".")
    except Exception:
        return None


async def _reverse_ip(ip: str, client: httpx.AsyncClient, col: "IpIntelCollector") -> set[str] | None:
    """Reverse-IP: que otros hosts resuelven a esta IP. Usa la API publica de
    hackertarget (texto plano, un host por linea). None si falla o se agoto la cuota."""
    try:
        text = await col.get(
            client,
            "https://api.hackertarget.com/reverseiplookup/",
            params={"q": ip},
            expect="text",
        )
    except Exception:
        return None
    if not isinstance(text, str):
        return None
    low = text.lower()
    # Mensajes de error/cuota de hackertarget (no son listados de hosts)
    if "api count exceeded" in low or "error" in low or "invalid" in low:
        return None
    return {h for line in text.splitlines() if (h := normalize_cert_name(line))}


async def _internetdb(ip: str, client: httpx.AsyncClient, col: "IpIntelCollector") -> dict | None:
    """Shodan InternetDB (sin API key): puertos abiertos, CPEs y CVEs conocidos
    por IP. Consulta la base pasiva de Shodan, NO escanea el objetivo.
    Devuelve el dict JSON o None (404 = sin datos / cualquier fallo)."""
    try:
        data = await col.get(client, f"https://internetdb.shodan.io/{ip}", expect="json")
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _is_public(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return not (obj.is_private or obj.is_loopback
                    or obj.is_reserved or obj.is_link_local)
    except ValueError:
        return False


def _attribution(ip: str, info: dict, ptr: str | None = None) -> tuple[bool, str]:
    """(atribuida, nota). atribuida=False si la IP es de nube/hosting compartido/CDN: ahí no se
    le imputan las CVE al objetivo (podrían ser de otro inquilino). Combina CUATRO señales para
    no fallar como el solo match de org: (1) org/netname por palabra, (2) netname por PREFIJO
    (CLOUDFLARENET, AMAZON-*, MSFT-*…), (3) PTR de nube (…amazonaws.com/…cloudapp.azure.com), y
    (4) rango CIDR de nube conocido. Solo es 'atribuida' (sube a alta) si NINGUNA señal dispara."""
    org = (info.get("org") or info.get("netname") or "").strip()
    blob = (str(info.get("org") or "") + " " + str(info.get("netname") or "")).lower()
    netname = (info.get("netname") or "").strip().lower()
    ptr_l = (ptr or "").strip().lower()

    why = ""
    if _SHARED_RE.search(blob):
        why = org or "un proveedor de nube/hosting"
    elif netname and any(netname.startswith(tok) for tok in _CLOUD_NETNAME_PREFIX):
        why = org or info.get("netname") or "un proveedor de nube/CDN"
    elif ptr_l and any(s in ptr_l for s in _CLOUD_PTR):
        why = f"nube/CDN (PTR {ptr})"
    elif _ip_in_cloud(ip):
        why = "un rango de nube/CDN conocido"
    if why:
        return False, (
            f"Atribucion no confirmada: la IP {ip} pertenece a {why} (infraestructura "
            "compartida/CDN); las CVE podrian corresponder a otro inquilino, no al objetivo."
        )
    return True, ""


def _cve_year(cve: str) -> int:
    """Año de un CVE-YYYY-NNNN (para priorizar por recencia). 0 si no parsea."""
    try:
        return int(cve.split("-")[1])
    except (IndexError, ValueError):
        return 0


class IpIntelCollector(BaseCollector):
    """No se registra como collector normal: el scanner lo usa en fase 2 porque
    necesita los hosts ya descubiertos. Hereda de BaseCollector solo para
    reutilizar el GET robusto (retry/backoff) contra RDAP."""
    name = "ip_intel"
    category = "infra"
    request_timeout = 20.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # Modo standalone (solo el apex). La fase de scan usa enrich() con todos los hosts.
        return await enrich(domain, {domain}, client, collector=self)

    async def lookup_ip(self, ip: str, client: httpx.AsyncClient) -> dict:
        """RDAP de IP -> {org, netname, cidr, country}. {} si falla."""
        try:
            data = await self.get(client, f"https://rdap.org/ip/{ip}", expect="json")
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}

        out = {
            "netname": data.get("name") or "",
            "country": data.get("country") or "",
            "cidr": "",
            "org": "",
        }

        cidrs: list[str] = []
        for c in data.get("cidr0_cidrs", []) or []:
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix and length is not None:
                cidrs.append(f"{prefix}/{length}")
        if not cidrs and data.get("startAddress") and data.get("endAddress"):
            cidrs.append(f"{data['startAddress']} - {data['endAddress']}")
        out["cidr"] = ", ".join(cidrs)

        # Organizacion: preferimos entidad registrant/administrative; si no, la primera
        org = ""
        for ent in data.get("entities", []) or []:
            roles = ent.get("roles") or []
            vcard = (ent.get("vcardArray") or [None, []])[1]
            name = next((it[3] for it in vcard if it and it[0] == "fn"), "")
            if name and ("registrant" in roles or "administrative" in roles):
                org = name
                break
            if name and not org:
                org = name
        out["org"] = org
        return out


async def enrich(
    domain: str,
    hostnames: set[str],
    client: httpx.AsyncClient,
    *,
    collector: IpIntelCollector | None = None,
) -> list[FindingData]:
    """Resuelve `hostnames` a IPs y devuelve un hallazgo por IP unica con su dueno."""
    col = collector or IpIntelCollector()
    hosts = sorted({h.strip().lower() for h in hostnames if h and h.strip()})[:MAX_HOSTS]
    sem = asyncio.Semaphore(RESOLVE_CONCURRENCY)

    async def _one(h: str):
        async with sem:
            return h, await _resolve_ips(h)

    resolved = await asyncio.gather(*[_one(h) for h in hosts])

    ip_hosts: dict[str, set[str]] = {}
    for h, ips in resolved:
        for ip in ips:
            if _is_public(ip):
                ip_hosts.setdefault(ip, set()).add(h)

    unique_ips = sorted(ip_hosts)[:MAX_IPS]

    async def _ipinfo(ip: str):
        return ip, await col.lookup_ip(ip, client), await _reverse_dns(ip)

    infos = await asyncio.gather(*[_ipinfo(ip) for ip in unique_ips])
    info_by_ip = {ip: info for ip, info, _ptr in infos}
    ptr_by_ip = {ip: ptr for ip, _info, ptr in infos}

    # Proveedor CDN/nube canónico por IP (rango -> PTR -> netname). Sirve para NOMBRAR al dueño
    # (mata "dueno desconocido") y para CONSOLIDAR las IPs de borde de un mismo proveedor.
    prov_by_ip: dict[str, tuple[str | None, bool]] = {
        ip: _canonical_provider(ip, info_by_ip.get(ip, {}), ptr_by_ip.get(ip)) for ip in unique_ips
    }
    # Agrupar IPs por proveedor canónico.
    groups: dict[str, dict] = {}
    for ip in unique_ips:
        pname, ppure = prov_by_ip[ip]
        if pname:
            g = groups.setdefault(pname, {"pure": ppure, "ips": []})
            g["ips"].append(ip)
    # Se CONSOLIDAN (un solo hallazgo, sin per-IP ni InternetDB/reverse-IP) las IPs de un proveedor
    # que sea CDN PURO (Cloudflare/Fastly/Akamai/CloudFront), o cualquier proveedor con >=2 IPs
    # (front/balanceador). Una sola IP de nube general (p.ej. un EC2 dedicado) NO se consolida:
    # sigue el camino per-IP normal con su atribución del bloque anterior.
    consolidated_ips: set[str] = set()
    for pname, g in groups.items():
        if g["pure"] or len(g["ips"]) >= 2:
            consolidated_ips.update(g["ips"])

    findings: list[FindingData] = []

    # --- Hallazgo CONSOLIDADO de propietario por proveedor (mata los duplicados "dueno desconocido") ---
    for pname, g in sorted(groups.items()):
        ips = sorted(g["ips"])
        if not (g["pure"] or len(ips) >= 2):
            continue
        hosts_for_prov = sorted({h for ip in ips for h in ip_hosts[ip]})
        n = len(ips)
        who = hosts_for_prov[0] if len(hosts_for_prov) == 1 else f"{len(hosts_for_prov)} hosts"
        hosts_shown = ", ".join(hosts_for_prov[:8]) + (
            f" (+{len(hosts_for_prov) - 8} mas)" if len(hosts_for_prov) > 8 else "")
        ips_shown = ", ".join(ips[:8]) + (f" (+{n - 8} mas)" if n > 8 else "")
        if g["pure"]:
            # CDN puro (Cloudflare/Fastly/Akamai/CloudFront): borde compartido, NUNCA un servidor
            # del objetivo. Se agrupa Y se omite InternetDB/reverse-IP (sus puertos/CVE son del CDN).
            count_label = f"{n} {'IP' if n == 1 else 'IPs'} de borde"
            description = (
                f"Uno o más hosts del objetivo resuelven a {n} IP(s) de {pname} (CDN). Estar detrás "
                "de un CDN es NORMAL; esas IPs de borde son infraestructura COMPARTIDA del proveedor "
                "(no del objetivo), por eso se agrupan en un único hallazgo y NO se les imputan "
                "puertos ni CVE al objetivo (serían del CDN, no suyos)."
            )
            recommendation = (
                "Sin acción: el CDN responde en esas IPs. Para hallazgos del ORIGEN real, buscar la "
                "IP de origen (si quedó expuesta), no las IPs de borde."
            )
            ev_ips_label = f"IPs de borde ({n})"
        else:
            # Nube GENERAL (AWS/Azure/GCP) con >=2 IPs: puede ser un balanceador/instancias del PROPIO
            # objetivo. Se agrupa el propietario (no duplicar por IP), pero los puertos/CVE SÍ se
            # consultan y se reportan aparte, ponderados con cautela (atribución no confirmada).
            count_label = f"{n} {'IP' if n == 1 else 'IPs'}"
            description = (
                f"Uno o más hosts del objetivo resuelven a {n} IP(s) de {pname} (nube). Se agrupan en "
                "un único hallazgo de propietario para no duplicar por IP. Al ser nube compartida, su "
                "atribución no es segura: los puertos/CVE de estas IPs se reportan aparte y se ponderan "
                "con CAUTELA (atribución no confirmada), no como exposición confirmada del objetivo."
            )
            recommendation = (
                "Confirmar si estas IPs son del objetivo (p.ej. un balanceador/instancias propias) o "
                "compartidas. Revisar con ese criterio los hallazgos de puertos/CVE asociados a ellas."
            )
            ev_ips_label = f"IPs ({n})"
        findings.append(FindingData(
            category="infra",
            source="ip_intel",
            severity="info",
            title=f"{who} detrás de {pname} ({count_label})",
            description=description,
            evidence=(
                f"Proveedor: {pname}\n"
                f"Hosts del objetivo: {hosts_shown}\n"
                f"{ev_ips_label}: {ips_shown}"
            ),
            recommendation=recommendation,
            fingerprint=f"infra|cdn|{_provider_slug(pname)}",
        ))

    # --- Hallazgo individual por IP DEDICADA / nube-general aislada (no consolidada) ---
    for ip, info, ptr in infos:
        if ip in consolidated_ips:
            continue
        hosts_for_ip = sorted(ip_hosts[ip])
        pname, _ppure = prov_by_ip[ip]
        org = info.get("org") or info.get("netname") or pname or "dueno desconocido"

        parts = [f"IP: {ip}", f"Dueno: {org}"]
        if info.get("netname") and info["netname"] != org:
            parts.append(f"Red: {info['netname']}")
        if info.get("cidr"):
            parts.append(f"Rango: {info['cidr']}")
        if info.get("country"):
            parts.append(f"Pais: {info['country']}")
        if ptr:
            parts.append(f"PTR: {ptr}")
        shown = ", ".join(hosts_for_ip[:8])
        if len(hosts_for_ip) > 8:
            shown += f" (+{len(hosts_for_ip) - 8} mas)"
        parts.append(f"Hosts en esta IP: {shown}")

        findings.append(FindingData(
            category="infra",
            source="ip_intel",
            severity="info",
            title=f"IP {ip} — {org}",
            description=(
                "Direccion IP que resuelve uno o mas hosts del objetivo, con su "
                "propietario segun RDAP (registro publico del RIR) y DNS inverso. "
                "Hosts que comparten IP suelen compartir servidor o proveedor."
            ),
            evidence="\n".join(parts),
            recommendation=(
                "Confirmar que la IP y el proveedor son los esperados. IPs en "
                "proveedores distintos pueden indicar servicios de terceros o shadow IT."
            ),
            fingerprint=f"infra|ip|{ip}",
        ))

    # Shodan InternetDB: puertos abiertos y CVEs conocidos por IP (pasivo, sin key).
    # Los CVE de InternetDB se infieren por VERSION/banner: en masa, la mayoria NO son
    # explotables (parches backporteados, funcion no activa, mitigada por config). Por
    # eso se AGRUPAN por IP y se tratan como POTENCIALES (severidad baja), salvo las que
    # estan en CISA KEV (explotadas de verdad), que se elevan aparte.
    kev = await refresh_kev(client)
    # Solo se OMITE InternetDB en IPs de CDN PURO (Cloudflare/Fastly/Akamai/CloudFront): son borde
    # del proveedor, nunca un servidor del objetivo. En nube GENERAL (AWS/Azure/GCP), aunque la IP
    # esté consolidada (p.ej. un balanceador de >=2 IPs que PODRÍA ser del propio objetivo), SÍ se
    # consulta y la KEV se DEMOTA vía _attribution — no se oculta una exposición real del target.
    skip_idb = {ip for ip in consolidated_ips if prov_by_ip[ip][1]}
    idb_ips = [ip for ip in unique_ips if ip not in skip_idb]
    idb_results = await asyncio.gather(*[_internetdb(ip, client, col) for ip in idb_ips])
    for ip, idb in zip(idb_ips, idb_results):
        if not idb:
            continue
        attributed, attr_note = _attribution(ip, info_by_ip.get(ip, {}), ptr_by_ip.get(ip))
        not_attr = "" if attributed else " — atribucion no confirmada"
        ports = sorted(set(idb.get("ports") or []))
        vulns = sorted({str(v).upper() for v in (idb.get("vulns") or []) if v})

        if ports:
            sev = "medium" if any(p in (21, 22, 23, 3389, 3306, 5432, 6379, 27017, 9200) for p in ports) else "low"
            findings.append(FindingData(
                category="infra",
                source="internetdb",
                severity=sev,
                title=f"{'Puerto abierto' if len(ports) == 1 else 'Puertos abiertos'} en {ip} ({len(ports)}){not_attr}",
                description=(
                    "Puertos/servicios que Shodan observó abiertos en esta IP (dato "
                    "pasivo de la base pública de Shodan; no se escaneó al objetivo). "
                    "Servicios de administración o bases de datos expuestos elevan el riesgo. "
                    + (attr_note if attr_note else "")
                ),
                evidence=f"IP: {ip}\nPuertos: {', '.join(str(p) for p in ports)}",
                recommendation=(
                    "Verificar que cada puerto/servicio expuesto sea necesario y esté "
                    "detrás de firewall/VPN. Cerrar o restringir los que no lo sean."
                ),
                fingerprint=f"infra|ports|{ip}",
            ))

        if not vulns:
            continue
        kev_hits = sorted(c for c in vulns if c in kev)
        potential = sorted((c for c in vulns if c not in kev), key=_cve_year, reverse=True)

        # CVE explotadas activamente (CISA KEV): las que SI importan. Un solo hallazgo.
        if kev_hits:
            shown = ", ".join(kev_hits[:MAX_CVE_SHOWN])
            extra = f" (y {len(kev_hits) - MAX_CVE_SHOWN} más)" if len(kev_hits) > MAX_CVE_SHOWN else ""
            findings.append(FindingData(
                category="infra",
                source="internetdb",
                severity="high" if attributed else "medium",
                title=f"{len(kev_hits)} CVE {'explotada' if len(kev_hits) == 1 else 'explotadas'} activamente (CISA KEV) en {ip}{not_attr}",
                description=(
                    "Shodan asocia esta IP con CVE del catálogo CISA KEV (Known Exploited "
                    "Vulnerabilities): vulnerabilidades que se explotan en la vida real. Son "
                    "las PRIORITARIAS. " + (attr_note + " " if attr_note else "")
                    + "Confirmar la versión del servicio y parchear cuanto antes."
                ),
                evidence=f"IP: {ip}\nCVE en CISA KEV: {shown}{extra}",
                recommendation=(
                    "Priorizar el parcheo de estas CVE (están siendo explotadas activamente). "
                    "Confirmar que el servicio expuesto corre la versión vulnerable."
                ),
                fingerprint=f"infra|kev|{ip}",
            ))

        # CVE potenciales por version: agrupadas, severidad baja, requieren verificacion.
        if potential:
            shown = ", ".join(potential[:MAX_CVE_SHOWN])
            extra = f" (y {len(potential) - MAX_CVE_SHOWN} más)" if len(potential) > MAX_CVE_SHOWN else ""
            _np = len(potential)
            findings.append(FindingData(
                category="infra",
                source="internetdb",
                severity="low",
                title=(f"{_np} CVE {'potencial' if _np == 1 else 'potenciales'} "
                       f"{'asociada' if _np == 1 else 'asociadas'} a la versión en {ip} "
                       f"(requieren verificación){not_attr}"),
                description=(
                    "CVE que Shodan asocia a la VERSIÓN del servicio detectado en esta IP. Son "
                    "POSIBLES, no confirmadas: la mayoría se mitiga con parches backporteados (la "
                    "versión no cambia pero ya está parcheada), función no activa o configuración. "
                    "Requieren verificación manual; no implican que el sistema esté comprometido. "
                    + (attr_note if attr_note else "")
                ),
                evidence=f"IP: {ip}\nCVE asociadas (más recientes primero): {shown}{extra}",
                recommendation=(
                    "No tratarlas como confirmadas. Verificar a mano solo las relevantes: ver la "
                    "versión real del componente y si está activo/expuesto. Priorizar por CVSS y recencia."
                ),
                fingerprint=f"infra|cve_potential|{ip}",
            ))

    # Reverse-IP: vecinos que comparten IP con el objetivo (pivote por IP).
    # Es lo que descubre dominios co-alojados que NO surgen del DNS ni de los
    # certificados del objetivo (p.ej. otro sitio en el mismo servidor/proveedor).
    known = {h for hs in ip_hosts.values() for h in hs} | {domain}
    seen_neighbors: set[str] = set()
    # Reverse-IP sobre una IP de CDN PURO devuelve miles de co-tenants (ruido): se omiten esas.
    # En nube general / IPs dedicadas SÍ se pivotea (sus vecinos son co-tenants reales; el umbral
    # de hosting compartido ya colapsa el ruido). Mismo gate que InternetDB (skip_idb = CDN puro).
    rip_ips = [ip for ip in unique_ips if ip not in skip_idb][:REVERSE_IP_MAX_IPS]
    for ip in rip_ips:
        neigh = await _reverse_ip(ip, client, col)
        if not neigh:
            continue
        new_hosts = sorted(h for h in neigh if h not in known and not is_under(h, domain))
        if not new_hosts:
            continue

        # IP de hosting compartido masivo: no inundar, un solo hallazgo resumen
        if len(new_hosts) > SHARED_HOSTING_THRESHOLD:
            sample = ", ".join(new_hosts[:5])
            findings.append(FindingData(
                category="infra",
                source="reverse_ip",
                severity="info",
                title=f"IP {ip}: hosting compartido ({len(new_hosts)}+ dominios)",
                description=(
                    "Esta IP aloja muchos dominios sin relacion aparente: es hosting "
                    "compartido masivo. Los vecinos son casi seguro co-tenants no "
                    "relacionados con el objetivo, asi que no se listan uno por uno."
                ),
                evidence=f"{ip}: {len(new_hosts)} dominios co-alojados (ej.: {sample} ...)",
                recommendation=(
                    "Normalmente es ruido. Migrar a una IP dedicada reduce el 'efecto "
                    "vecino' (un sitio comprometido en la misma IP puede salpicar)."
                ),
                fingerprint=f"infra|shared_hosting|{ip}",
            ))
            continue

        # IP con pocos vecinos: pivotes reales, se listan individualmente
        for h in new_hosts[:REVERSE_IP_MAX_HOSTS]:
            if h in seen_neighbors:
                continue
            seen_neighbors.add(h)
            findings.append(FindingData(
                category="infra",
                source="reverse_ip",
                severity="low",
                title=f"Comparte IP {ip}: {h}",
                description=(
                    "Este host resuelve a la misma IP que el objetivo, en una IP con "
                    "pocos dominios (no hosting masivo). Es un pivote por IP fuerte: "
                    "probable infraestructura compartida del mismo operador. No surge "
                    "del DNS ni de los certificados del objetivo."
                ),
                evidence=f"{h} -> {ip}",
                recommendation=(
                    "Confirmar la relacion: si pertenece al cliente, sumarlo al alcance; "
                    "si es de un tercero, evaluar el riesgo de la infraestructura compartida."
                ),
                fingerprint=f"infra|shared_ip|{h}|{ip}",
            ))

    return findings
