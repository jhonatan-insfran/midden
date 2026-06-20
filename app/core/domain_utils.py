"""Normalizacion y validacion de dominios objetivo.

Evita scans invalidos o degradados: un dominio sin TLD (ej. 'sanatoriointernacional')
no resuelve y produce falsos positivos, y un host con 'www.'/path (ej.
'https://www.contapy.com.py/es/') hace que los collectors (DMARC, typosquatting,
crt.sh) trabajen sobre el host equivocado. Aca se limpia TODO antes de aceptarlo:

    normalize_domain("https://www.contapy.com.py/es/algo") -> "contapy.com.py"

Pasos: quitar esquema/credenciales/puerto/path (strip_decoration, la MISMA logica
que usa el candado de scope), quitar el 'www.' inicial, validar que sea un dominio
real (looks_like_domain) y reducir al DOMINIO REGISTRABLE (apex), manejando los
sufijos multinivel de Paraguay (com.py, org.py, edu.py, gov.py, net.py, ...).

Este modulo es la fuente unica de esa logica: scope.py la importa de aca
(no hay dos implementaciones que puedan divergir).
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# Etiqueta DNS valida: letras/digitos/guion, sin empezar/terminar en guion
_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
# Dominio: >=2 etiquetas, TLD alfabetico de >=2 chars (ej. com, py, com.py)
_DOMAIN_RE = re.compile(
    rf"^(?:{_LABEL}\.)+[A-Za-z]{{2,}}$"
)


class InvalidDomainError(ValueError):
    pass


# Extensiones de archivo que NO son TLD: evitan que una ruta/archivo se tome por
# dominio (ej. 'contacto.php' -> la regex aceptaria 'php' como TLD).
_NON_TLD_EXT = {
    "php", "html", "htm", "asp", "aspx", "jsp", "cgi", "js", "mjs", "css", "scss",
    "json", "xml", "rss", "txt", "md", "csv", "pdf", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "zip", "rar", "gz", "tar", "png", "jpg", "jpeg", "gif", "svg",
    "webp", "ico", "bmp", "tiff", "mp3", "mp4", "avi", "mov", "webm", "woff",
    "woff2", "ttf", "otf", "eot", "map", "wasm", "php5", "phtml",
}

# Sufijos publicos de DOS niveles: bajo estos, el dominio registrable lleva TRES
# etiquetas (empresa.com.py). Cubre Paraguay completo + los segundos niveles
# comunes de la region (por si entra un objetivo extranjero). Un PSL completo
# seria overkill para esta app; ampliar aca si aparece un caso nuevo.
_SECOND_LEVEL_SUFFIXES = {
    # Paraguay (NIC.py)
    "com.py", "org.py", "edu.py", "gov.py", "net.py", "mil.py", "una.py", "coop.py",
    # Region / comunes
    "com.ar", "org.ar", "net.ar", "gob.ar", "edu.ar",
    "com.br", "org.br", "net.br", "gov.br", "edu.br",
    "com.bo", "org.bo", "gob.bo", "edu.bo",
    "com.uy", "org.uy", "net.uy", "gub.uy", "edu.uy",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.co", "org.co", "net.co", "gov.co", "edu.co",
    "com.pe", "org.pe", "net.pe", "gob.pe", "edu.pe",
    "com.ec", "org.ec", "gob.ec", "edu.ec",
    "com.ve", "org.ve", "net.ve", "gob.ve",
    "com.cl", "gob.cl",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "org.au", "net.au", "gov.au", "edu.au",
    "com.es", "org.es", "gob.es",
}


def strip_port(host: str) -> str:
    """Quita el :puerto SIN romper IPv6. Casos:
    '[::1]:8080' -> '::1' (bracket + puerto), '[2001:db8::1]' -> '2001:db8::1',
    '1.2.3.4:80' -> '1.2.3.4', '::1' -> '::1' (IPv6 crudo intacto, no se le quita
    el ':1' final), 'host:443' -> 'host'."""
    if host.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::\d+)?$", host)
        return m.group(1) if m else host
    try:
        ipaddress.ip_address(host)
        return host          # IP cruda válida (IPv4 o IPv6): no tiene puerto que quitar
    except ValueError:
        pass
    return re.sub(r":\d+$", "", host)   # host:puerto o ipv4:puerto


def strip_decoration(s: str) -> str:
    """Saca esquema, credenciales, puerto y path/query. Devuelve el host/IP crudo.
    Es la MISMA normalizacion que usa el candado de scope (scope.normalize_target)."""
    v = s.strip().lower()
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0]      # quita path (incluido lo de despues del ".py", ej. /es/...)
    v = v.split("?", 1)[0].split("#", 1)[0]   # query/fragment sin path (ej. "host?x=1")
    v = v.split("@")[-1]        # quita credenciales user:pass@
    v = strip_port(v)
    return v.strip().strip(".")


def looks_like_domain(host: str) -> bool:
    """True si `host` parece un dominio real (no una ruta/archivo).

    Mas estricto que `_DOMAIN_RE` sola: rechaza etiquetas finales que son
    extensiones de archivo (ej. 'contacto.php', 'logo.png'), que la regex de
    dominio aceptaria como 'TLD' por ser alfabeticas."""
    if not host:
        return False
    h = host.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(h):
        return False
    return h.rsplit(".", 1)[-1] not in _NON_TLD_EXT


def registrable_domain(host: str) -> str:
    """Reduce un host a su DOMINIO REGISTRABLE (apex): www.contapy.com.py ->
    contapy.com.py; sub.empresa.com -> empresa.com. Maneja los sufijos publicos
    de dos niveles (com.py, org.py, ...): bajo ellos el apex lleva 3 etiquetas.
    Si el host ES un sufijo publico (ej. 'com.py'), no hay parte registrable:
    se devuelve tal cual (la validacion posterior lo rechaza)."""
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalize_domain(raw: str) -> str:
    """Limpia y valida un objetivo. Devuelve el dominio registrable normalizado
    (lowercase, sin esquema/credenciales/puerto/path, sin 'www.', reducido al
    apex con sufijos multinivel de PY). Lanza InvalidDomainError con un mensaje
    util si no es un dominio valido.
    """
    if not raw or not raw.strip():
        raise InvalidDomainError("El dominio no puede estar vacio.")

    value = raw.strip().lower()

    # Si viene como URL completa, extraer el host (urlparse cubre esquemas raros);
    # strip_decoration remata credenciales/puerto/path/query.
    if "://" in value:
        value = urlparse(value).netloc or value
    value = strip_decoration(value)

    # Quitar el "www." inicial (solo esa etiqueta)
    if value.startswith("www.") and len(value) > 4:
        value = value[4:]

    if "." not in value:
        raise InvalidDomainError(
            f"'{value}' no parece un dominio completo. Falta el TLD "
            f"(ej. {value}.com.py o {value}.com)."
        )

    if not looks_like_domain(value):
        raise InvalidDomainError(
            f"'{value}' no es un dominio valido. Usa el formato dominio.tld "
            "(ej. ejemplo.com.py)."
        )

    # Reducir al dominio registrable (quita subdominios residuales)
    value = registrable_domain(value)

    # Si lo que quedo es un sufijo publico pelado (ej. pegaron "www.com.py"),
    # no hay organizacion que escanear.
    if value in _SECOND_LEVEL_SUFFIXES or "." not in value:
        raise InvalidDomainError(
            f"'{value}' es un sufijo publico, no un dominio de una organizacion."
        )

    return value


def client_name_from_domain(domain: str) -> str:
    """Deriva un nombre de cliente legible desde un dominio.
    techenterprise.com.py -> 'Techenterprise'; www.x.com -> 'X'."""
    parts = [p for p in domain.split(".") if p]
    if parts and parts[0] == "www" and len(parts) > 1:
        parts = parts[1:]
    label = parts[0] if parts else domain
    return label[:1].upper() + label[1:]
