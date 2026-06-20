"""Inventario de activos descubiertos, con ATRIBUCIÓN.

Arma, a partir de los findings de un scan, una tabla con una fila por activo
(dominio, subdominio, IP, host compartido) e infiere a QUIÉN pertenece cada uno:
  - "Confirmado del objetivo"  : el dominio/subdominios de la organización.
  - "Proveedor de hosting"     : la IP es de un proveedor de nube/hosting/CDN
                                  conocido (DigitalOcean, Cloudflare, AWS, etc.);
                                  el rango es del proveedor, no de la organización.
  - "Host compartido (terceros)": IP con muchos vecinos / co-tenants sin relación.
  - "A verificar"              : no se pudo determinar con seguridad (NO se asume
                                  que es del objetivo).

Sirve para que el informe no atribuya mal los hallazgos de una IP compartida a la
organización. Cada activo trae cuántos hallazgos tiene y su peor severidad.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Proveedores de nube / hosting / CDN (incl. locales PY). Si el "dueño" RDAP de la
# IP matchea uno de estos, la IP es del PROVEEDOR (la organización solo alquila).
_PROVIDERS = (
    "digitalocean", "cloudflare", "amazon", "aws", "ec2", "google", "microsoft",
    "azure", "ovh", "hetzner", "linode", "akamai", "fastly", "godaddy", "hostinger",
    "namecheap", "contabo", "vultr", "oracle", "leaseweb", "scaleway", "hostgator",
    "bluehost", "dreamhost", "gandi", "ionos", "wix", "squarespace", "shopify",
    "siteground", "kinsta", "wpengine", "vercel", "netlify", "heroku", "alibaba",
    "tencent",
    # Locales / regionales (Paraguay y vecinos)
    "hosting paraguay", "hostingparaguay", "copaco", "tigo", "telecom", "claro",
    "personal", "nucleo", "vox", "rieder", "telecel", "latintel",
)
_PROVIDER_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(re.escape(p) for p in _PROVIDERS) + r")(?![a-z0-9])"
)

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


@dataclass
class Asset:
    asset: str          # la IP o el host
    kind: str           # Dominio | Subdominio | IP | Host compartido | Dominio relacionado
    source: str         # cómo se descubrió (collector / fuente, legible)
    attribution: str    # texto de atribución (ver arriba)
    attr_kind: str      # objetivo | proveedor | compartido | verificar (para color)
    owner: str = ""     # dueño RDAP de la IP, si se conoce
    n_findings: int = 0
    worst_sev: str = "info"


# Fuente -> etiqueta legible de "cómo se descubrió"
_SOURCE_LABEL = {
    "crtsh": "Transparencia de certificados (crt.sh)", "crt_sh": "Certificados (crt.sh)",
    "dns_records": "Registros DNS", "dns_enum": "Enumeración DNS", "subdomain_enum": "Subdominios (DNS/brute)",
    "ip_intel": "Resolución DNS + RDAP", "internetdb": "Shodan InternetDB (pasivo)",
    "reverse_ip": "Reverse-IP (vecinos)", "ssl_cert_analysis": "Certificado TLS",
    "typosquatting": "Permutación de dominio (DNS)", "urlscan": "Enlaces del sitio",
    "wayback": "Wayback Machine", "otx": "AlienVault OTX",
}


def _src_label(src: str) -> str:
    return _SOURCE_LABEL.get(src, src.replace("_", " ") if src else "—")


def _attr_of_ip(org: str, hosts: list[str], apex: str, shared: bool) -> tuple[str, str]:
    """(texto, kind) de atribución de una IP."""
    org_l = (org or "").lower()
    if shared:
        return "Host compartido (terceros)", "compartido"
    if org and _PROVIDER_RE.search(org_l):
        return "Proveedor de hosting", "proveedor"   # nombre del proveedor anonimizado
    # ¿aloja el dominio del objetivo y el dueño no es un proveedor masivo?
    if apex and any(h == apex or h.endswith("." + apex) for h in hosts):
        return "Confirmado del objetivo", "objetivo"
    return "A verificar", "verificar"


def _parse_ip_finding(ev: str) -> tuple[str | None, str, list[str]]:
    """De la evidencia de un finding ip_intel: (ip, org, hosts)."""
    ip = None
    org = ""
    hosts: list[str] = []
    for line in (ev or "").splitlines():
        if line.startswith("IP:"):
            ip = line.split(":", 1)[1].strip().lower()
        elif line.startswith("Dueno:") or line.startswith("Dueño:"):
            org = line.split(":", 1)[1].strip()
        elif line.startswith("Hosts en esta IP:"):
            raw = line.split(":", 1)[1].strip()
            hosts = [h.strip().lower().split(" ")[0] for h in raw.split(",") if h.strip()]
    return ip, org, hosts


def _worse(a: str, b: str) -> str:
    return a if _SEV_RANK.get(a, 9) <= _SEV_RANK.get(b, 9) else b


def build_inventory(findings: list, apex_domain: str, anon=None) -> list[Asset]:
    """Construye el inventario de activos con atribución, desde los findings.
    Si se pasa `anon` (Anonymizer), los activos de TERCEROS (no del objetivo) se muestran
    como 'Tercero N' en lugar de su nombre real."""
    apex = (apex_domain or "").strip().lower()
    assets: dict[str, Asset] = {}

    # IPs con hosting compartido (para marcar atribución "compartido")
    shared_ips: set[str] = set()
    for f in findings:
        fp = f.fingerprint or ""
        if fp.startswith("infra|shared_hosting|"):
            m = _IPV4_RE.search(fp)
            if m:
                shared_ips.add(m.group(1))

    # 1. Dominio principal
    if apex:
        assets[apex] = Asset(asset=apex, kind="Dominio", source="Objetivo del análisis",
                             attribution="Confirmado del objetivo", attr_kind="objetivo")

    # 2. IPs (ip_intel)
    for f in findings:
        if (f.fingerprint or "").startswith("infra|ip|"):
            ip, org, hosts = _parse_ip_finding(f.evidence or "")
            if not ip:
                continue
            shared = ip in shared_ips
            attr, akind = _attr_of_ip(org, hosts, apex, shared)
            assets[ip] = Asset(asset=ip, kind="IP", source=_src_label(f.source),
                               attribution=attr, attr_kind=akind, owner=org)

    # 3. Subdominios (solo "del objetivo" si REALMENTE cuelgan del dominio base)
    for f in findings:
        if f.category == "subdomain":
            host = (f.title or "").strip().lower()
            if host and host != apex and host not in assets:
                under = bool(apex) and host.endswith("." + apex)
                assets[host] = Asset(
                    asset=host, kind="Subdominio", source=_src_label(f.source),
                    attribution="Confirmado del objetivo" if under else "A verificar (fuera del dominio base)",
                    attr_kind="objetivo" if under else "verificar")

    # 4. Hosts que comparten IP (reverse_ip) y dominios relacionados (linked)
    for f in findings:
        fp = f.fingerprint or ""
        if fp.startswith("infra|shared_ip|"):
            host = fp.split("|")[2] if len(fp.split("|")) > 2 else ""
            if host and host not in assets:
                assets[host] = Asset(asset=host, kind="Host compartido", source=_src_label(f.source),
                                     attribution="Host compartido (terceros)", attr_kind="compartido")
        elif fp.startswith("infra|linked|"):
            host = fp.split("|")[-1]
            if host and host != apex and host not in assets:
                assets[host] = Asset(asset=host, kind="Dominio relacionado", source=_src_label(f.source),
                                     attribution="A verificar (tercero enlazado)", attr_kind="verificar")

    # 5. Asociar hallazgos a cada activo (conteo + peor severidad)
    ip_set = {k for k, v in assets.items() if v.kind == "IP"}
    for f in findings:
        target = None
        fp = f.fingerprint or ""
        # 1º: la IP que el fingerprint ESTRUCTURA (infra|ip|{ip}, infra|ports|{ip}, etc.).
        #     Es más fiable que escanear toda la evidencia (que puede citar varias IPs).
        m = _IPV4_RE.search(fp)
        if m and m.group(1) in ip_set:
            target = m.group(1)
        # 2º: alguna IP del inventario mencionada en la evidencia (word-boundary para no
        #     confundir 10.0.0.1 dentro de 10.0.0.10).
        if target is None:
            ev = f.evidence or ""
            for ip in ip_set:
                if re.search(r"(?<![\d.])" + re.escape(ip) + r"(?![\d.])", ev):
                    target = ip
                    break
        if target is None:
            host = (f.title or "").strip().lower()
            if f.category == "subdomain" and host in assets:
                target = host
            elif host in assets:
                target = host
            else:
                target = apex if apex in assets else None
        if target and target in assets:
            a = assets[target]
            a.n_findings += 1
            a.worst_sev = _worse(a.worst_sev, f.severity)

    # Orden: objetivo primero, luego por peor severidad, luego por tipo
    order_attr = {"objetivo": 0, "proveedor": 1, "compartido": 2, "verificar": 3}
    result = sorted(
        assets.values(),
        key=lambda a: (order_attr.get(a.attr_kind, 9), _SEV_RANK.get(a.worst_sev, 9), a.kind, a.asset),
    )
    # Anonimizar el NOMBRE de los activos de terceros (no del objetivo). Las IPs se muestran.
    if anon is not None:
        for a in result:
            if a.kind != "IP" and a.attr_kind != "objetivo":
                a.asset = anon.label(a.asset)
            if a.owner:
                a.owner = anon.label(a.owner)
    return result
