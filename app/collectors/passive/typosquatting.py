"""Typosquatting — dominios parecidos registrados por terceros.

Genera variaciones del dominio objetivo (errores de tipeo, homoglifos, TLD
alternativos, guiones, etc.) y verifica cuáles están REALMENTE registradas
consultando DNS (registros NS = zona registrada).

Un dominio parecido es amenaza real SOLO si está "armado" (weaponizado), no por
existir. Por eso, en vez de N hallazgos "high" (uno por variante), se emite UN
hallazgo por el nombre base, y la severidad se calibra por SEÑALES PASIVAS DE
ARMADO de cada variante:
  - ¿resuelve a un sitio web VIVO (no parkeado)?  (A + homepage real)
  - ¿tiene registros MX?  (puede recibir/enviar correo -> phishing)
  - ¿el sitio usa la marca del objetivo en el título?
  - ¿hay TLS?
Calibración:
  - Variante con ERROR DE TIPEO + armada (sitio vivo o MX) -> HIGH (suplantación).
  - Variante ACTIVA en otro TLD del MISMO nombre -> MEDIUM (puede ser dueño legítimo
    / marca global / registro defensivo: requiere confirmación).
  - Solo registrada (parkeada, sin web ni correo) -> LOW.
  - Nombre común (palabra/nombre frecuente) sin armado -> INFO ("probable no relacionado").

100% pasivo: resuelve DNS de candidatos y baja su homepage pública (nunca toca al
objetivo). Sin dependencias de pago. Inspirado en dnstwist, sin sus dependencias.
"""
from __future__ import annotations

import asyncio
import re

import dns.asyncresolver
import dns.resolver
import httpx

from app.collectors.base import BaseCollector, FindingData

MAX_CANDIDATES = 180        # tope de dominios candidatos a resolver (NS)
MAX_PROBE = 24              # tope de variantes REGISTRADAS a las que bajamos la home
RESOLVE_CONCURRENCY = 25
FETCH_CONCURRENCY = 10
FETCH_TIMEOUT = 8.0

_MULTI_SUFFIX = {
    "com.py", "org.py", "net.py", "gov.py", "edu.py", "coop.py", "una.py",
    "com.ar", "com.br", "com.mx", "com.uy", "com.bo", "com.co", "com.pe",
    "co.uk", "org.uk", "com.es", "com.ve",
}
_ALT_TLDS = ["com", "net", "org", "info", "co", "io", "app", "online", "site", "shop", "com.py"]

_KEYBOARD = {
    "a": "qsz", "b": "vghn", "c": "xdfv", "d": "serfcx", "e": "wsdr", "f": "drtgvc",
    "g": "ftyhbv", "h": "gyujnb", "i": "ujko", "j": "huikmn", "k": "jiolm", "l": "kop",
    "m": "njk", "n": "bhjm", "o": "iklp", "p": "ol", "q": "wa", "r": "edft", "s": "awedxz",
    "t": "rfgy", "u": "yhji", "v": "cfgb", "w": "qase", "x": "zsdc", "y": "tghu", "z": "asx",
}
_HOMOGLYPH = {
    "o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "s": ["5"],
    "a": ["4"], "b": ["8"], "g": ["9"], "z": ["2"], "t": ["7"],
}
_VOWELS = "aeiou"
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Marcadores de "dominio parkeado / a la venta / página por defecto" (no es un sitio vivo)
_PARK_MARKERS = (
    "domain is for sale", "this domain is for sale", "buy this domain", "domain for sale",
    "is for sale", "parked", "domain parking", "sedoparking", "afternic", "hugedomains",
    "está a la venta", "dominio en venta", "comprar este dominio", "este dominio está",
    "future home", "default web page", "apache2 ubuntu default", "welcome to nginx",
    "it works!", "index of /", "domain has been registered", "godaddy",
)

# Palabras/nombres comunes (guarda anti falso positivo). Si el nombre base es uno de
# estos (o muy corto), las variantes registradas casi nunca son suplantación: son
# dueños legítimos no relacionados. Lista corta y ampliable.
_COMMON_TERMS = {
    "casa", "salud", "vida", "sol", "agua", "global", "grupo", "center", "centro",
    "online", "shop", "store", "market", "mercado", "info", "data", "tech", "soft",
    "web", "net", "group", "corp", "world", "media", "digital", "express", "premium",
    "plus", "pro", "max", "smart", "easy", "best", "top", "new", "city", "home",
    "office", "cloud", "host", "click", "pay", "go", "my", "the", "and",
    "juan", "maria", "jose", "carlos", "luis", "ana", "pedro", "miguel", "david",
    "john", "james", "michael", "robert", "garcia", "gonzalez", "rodriguez", "lopez",
    "martinez", "perez", "sanchez", "smith", "brown", "jones", "williams",
}


def _split(domain: str) -> tuple[str, str]:
    domain = domain.strip().lower().rstrip(".")
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i:])
        if suffix in _MULTI_SUFFIX:
            return ".".join(parts[:i]) or parts[0], suffix
    if len(parts) >= 2:
        return ".".join(parts[:-1]), parts[-1]
    return domain, ""


def _valid_label(s: str) -> bool:
    return bool(s) and len(s) <= 63 and bool(_LABEL_RE.match(s))


def _permutations(label: str) -> set[str]:
    out: set[str] = set()
    n = len(label)
    for i in range(n):
        out.add(label[:i] + label[i + 1:])
        out.add(label[:i] + label[i] + label[i:])
        for hg in _HOMOGLYPH.get(label[i], []):
            out.add(label[:i] + hg + label[i + 1:])
        for nb in _KEYBOARD.get(label[i], ""):
            out.add(label[:i] + nb + label[i + 1:])
            out.add(label[:i] + nb + label[i:])
        if label[i] in _VOWELS:
            for v in _VOWELS:
                if v != label[i]:
                    out.add(label[:i] + v + label[i + 1:])
    for i in range(n - 1):
        out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])
    for i in range(1, n):
        out.add(label[:i] + "-" + label[i:])
    return {p for p in out if _valid_label(p) and p != label}


def _candidates_typed(domain: str) -> dict[str, str]:
    """Candidatos -> tipo: 'typo' (error de tipeo del nombre) | 'alt_tld' (mismo
    nombre, otro TLD). El tipo cambia la calibración: una MALA ESCRITURA armada es
    casi seguro phishing; el MISMO nombre en otro TLD suele ser un dueño legítimo."""
    name, suffix = _split(domain)
    if not suffix or not name:
        return {}
    cands: dict[str, str] = {}
    for p in _permutations(name):
        cands[f"{p}.{suffix}"] = "typo"
    for tld in _ALT_TLDS:
        c = f"{name}.{tld}"
        if c != domain:
            cands.setdefault(c, "alt_tld")
    cands.pop(domain, None)
    return dict(sorted(cands.items())[:MAX_CANDIDATES])


def _looks_common(name: str) -> bool:
    return len(name) <= 3 or name.lower() in _COMMON_TERMS


def _is_parked(html: str, title: str) -> bool:
    low = ((html or "")[:6000] + " " + (title or "")).lower()
    return any(m in low for m in _PARK_MARKERS)


async def _resolve(host: str, rtype: str) -> bool:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 5.0
    try:
        ans = await resolver.resolve(host, rtype)
        return len(ans) > 0
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return False
    except Exception:
        return False


async def _probe_site(host: str, client: httpx.AsyncClient) -> tuple[bool, bool, str]:
    """(live, tls_ok, title). live = responde con contenido REAL (no parkeado)."""
    title = ""
    live = tls_ok = False
    for scheme in ("https", "http"):
        try:
            r = await client.get(f"{scheme}://{host}", timeout=FETCH_TIMEOUT, follow_redirects=True)
        except Exception:
            continue
        if scheme == "https":
            tls_ok = True
        if r.status_code < 400 and r.text:
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
            title = (m.group(1).strip()[:140] if m else "")
            live = not _is_parked(r.text, title)
        break
    return live, tls_ok, title


class TyposquattingCollector(BaseCollector):
    name = "typosquatting"
    category = "brand"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        name, suffix = _split(domain)
        cands = _candidates_typed(domain)
        if not cands:
            return []

        rsem = asyncio.Semaphore(RESOLVE_CONCURRENCY)

        async def _registered(cand: str) -> str | None:
            async with rsem:
                return cand if await _resolve(cand, "NS") else None

        reg = [c for c in await asyncio.gather(*[_registered(c) for c in cands]) if c]
        if not reg:
            return []
        # Priorizar typo sobre alt_tld al capear (los typo son mas peligrosos)
        reg.sort(key=lambda c: (cands[c] != "typo", c))
        reg = reg[:MAX_PROBE]

        fsem = asyncio.Semaphore(FETCH_CONCURRENCY)

        async def _detail(cand: str) -> dict:
            vtype = cands[cand]
            has_a = await _resolve(cand, "A")
            has_mx = await _resolve(cand, "MX")
            live = tls = brand = False
            title = ""
            if has_a:
                async with fsem:
                    live, tls, title = await _probe_site(cand, client)
                brand = bool(name) and bool(
                    re.search(r"\b" + re.escape(name.lower()) + r"\b", (title or "").lower()))
            return {"cand": cand, "vtype": vtype, "has_a": has_a, "has_mx": has_mx,
                    "live": live, "tls": tls, "title": title, "brand": brand}

        variants = await asyncio.gather(*[_detail(c) for c in reg])

        # Un "error de tipeo" solo es señal fuerte si el nombre es largo y distintivo.
        # En nombres cortos (<=4) las permutaciones colisionan con dominios cortos ajenos
        # (cv, vm, cm...) que NO son suplantación: no se elevan a high por eso.
        reliable = len(name) >= 5 and name.lower() not in _COMMON_TERMS

        # Clasificar cada variante por NIVEL DE ARMADO
        _RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
        lines: list[str] = []
        worst = "low"
        n_armed = 0
        for v in sorted(variants, key=lambda x: (x["vtype"] != "typo", x["cand"])):
            armed = v["live"] or v["has_mx"]
            if armed:
                n_armed += 1
            sev, label = _variant_risk(v, armed, reliable)
            if _RANK[sev] > _RANK[worst]:
                worst = sev
            estado = "activo" if v["live"] else ("responde" if v["has_a"] else "registrado/parkeado")
            lines.append(
                f"{v['cand']:32} | {('typo' if v['vtype']=='typo' else 'alt-TLD'):7} | "
                f"{estado:18} | MX:{'si' if v['has_mx'] else 'no'} | {label}"
            )

        common = _looks_common(name)
        note = ""
        if common and worst != "high":
            worst = "info"
            note = ("Nombre corto o palabra/nombre comun: las variantes suelen pertenecer a dueños "
                    "legitimos NO relacionados. Probable falso positivo, requiere confirmacion manual. ")

        n = len(variants)
        if n_armed:
            title = (f"Nombre '{name}' parecido registrado por terceros: {n} variante(s), "
                     f"{n_armed} activa(s) o armada(s)")
        else:
            title = f"Nombre '{name}' registrado por terceros en {n} variante(s) (solo registradas, sin armar)"

        desc = (
            note +
            "Se distinguen variantes solo REGISTRADAS (existen, parkeadas) de las ACTIVAS/ARMADAS "
            "(sitio vivo, correo MX o uso de la marca), que son las que permiten phishing y "
            "suplantacion real. Las del mismo nombre en otro TLD pueden ser de dueños legitimos "
            "(marca global, registro defensivo): confirmar titularidad antes de actuar."
        )

        return [FindingData(
            category="brand",
            source=self.name,
            severity=worst,
            title=title,
            description=desc,
            evidence="\n".join(lines),
            recommendation=(
                "Confirmar titularidad de las variantes ACTIVAS/ARMADAS (whois/contacto). Si son de "
                "terceros y suplantan la marca, denunciar abuso. Para las solo registradas, evaluar "
                "registro defensivo de las variantes clave y monitoreo continuo."
            ),
            fingerprint=f"brand|typosquat_group|{name}|{suffix}",
        )]


def _variant_risk(v: dict, armed: bool, reliable: bool) -> tuple[str, str]:
    """Severidad + etiqueta por variante, según señales de ARMADO.

    `reliable` = el nombre base es largo/distintivo (un error de tipeo es intencional).
    Para nombres cortos/comunes los 'typos' son dominios ajenos: no se elevan a high.

    HIGH se reserva para un error de tipeo con SITIO VIVO (suplantación visual). Un typo
    con solo correo (MX) y sin sitio queda en MEDIUM (puede ser phishing por email, pero
    sin verificar titularidad podría ser un registro propio/defensivo)."""
    typo = v["vtype"] == "typo"
    if typo and reliable and v["live"]:
        bits = ["sitio activo"]
        if v["has_mx"]:
            bits.append("correo (MX)")
        if v["brand"]:
            bits.append("usa la marca")
        return "high", ("ARMADO (" + ", ".join(bits)
                        + ") - suplantación probable (confirmar que no sea registro propio)")
    if typo and reliable and v["has_mx"]:   # MX-only en un typo: sospechoso, sin sitio
        return "medium", ("error de tipeo con correo (MX) configurado - revisar "
                          "(posible phishing por email o registro propio)")
    if armed and not typo:  # alt-TLD activo: puede ser dueño legítimo o impersonación
        if v["brand"] and v["live"]:
            return "medium", "ACTIVO y usa la marca - confirmar si es legítimo o suplantación"
        return "medium", "ACTIVO (sitio o correo) - confirmar titularidad"
    if armed and typo:      # typo de nombre corto/común: probable NO relacionado
        return "low", "variante corta/común activa - probable NO relacionado (confirmar)"
    return "low", "solo registrado (parkeado, sin web ni correo)"
