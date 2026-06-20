"""Ortografía y gramática del texto generado de los reportes (teaser e informe).

Dos correcciones, idempotentes, pensadas para aplicarse en la capa de render (así
quedan bien tanto los datos nuevos como los hallazgos YA guardados en la base):

  - fix_accents: repone tildes/diéresis en un vocabulario acotado de español
    (palabras inequívocas; se evitan ambiguas como "esta/este/mas/solo/escaneo").
  - fix_number_agreement: concuerda número + sustantivo + adjetivo según el conteo
    REAL (1 -> singular, >1 -> plural), p.ej. "1 CVE explotada" vs "5 CVE explotadas".

`fix_text` aplica ambas. El font de los PDF ya soporta tildes.
"""
from __future__ import annotations

import re

# Palabras SIN tilde -> CON tilde. Claves en minúscula; se aplica con límite de
# palabra y preservando mayúsculas ("Areas"->"Áreas", "VERSION"->"VERSIÓN").
# Solo palabras inequívocas (la forma sin tilde no es una palabra válida distinta).
_ACCENTS = {
    "version": "versión",
    "politica": "política", "politicas": "políticas",
    "publica": "pública", "publicas": "públicas", "publico": "público", "publicos": "públicos",
    "ubicacion": "ubicación", "ubicaciones": "ubicaciones",
    "verificacion": "verificación", "mitigacion": "mitigación",
    "exposicion": "exposición", "configuracion": "configuración",
    "deteccion": "detección", "conexion": "conexión",
    "informacion": "información", "organizacion": "organización",
    "administracion": "administración", "autenticacion": "autenticación",
    "aplicacion": "aplicación", "comunicacion": "comunicación",
    "remediacion": "remediación", "clasificacion": "clasificación",
    "evaluacion": "evaluación", "resolucion": "resolución", "validacion": "validación",
    "instalacion": "instalación", "migracion": "migración", "rotacion": "rotación",
    "gestion": "gestión", "sesion": "sesión", "intrusion": "intrusión",
    "descripcion": "descripción", "interaccion": "interacción",
    "interactuo": "interactuó", "estan": "están",
    "catalogo": "catálogo", "catalogos": "catálogos",
    "pagina": "página", "paginas": "páginas",
    "area": "área", "areas": "áreas",
    "analisis": "análisis", "diagnostico": "diagnóstico",
    "tecnologia": "tecnología", "tecnologias": "tecnologías",
    "metodologia": "metodología", "criptografia": "criptografía",
    "parametro": "parámetro", "parametros": "parámetros",
    "metodo": "método", "metodos": "métodos",
    "mayoria": "mayoría", "funcion": "función",
}

_ACCENT_RE = re.compile(r"\b(" + "|".join(re.escape(k) for k in _ACCENTS) + r")\b", re.IGNORECASE)


def _case_like(src: str, rep: str) -> str:
    if src.isupper():
        return rep.upper()
    if src[:1].isupper():
        return rep[:1].upper() + rep[1:]
    return rep


def fix_accents(text: str | None) -> str:
    if not text:
        return text or ""
    return _ACCENT_RE.sub(lambda m: _case_like(m.group(0), _ACCENTS[m.group(0).lower()]), text)


# --- Concordancia de número (según el conteo real) -----------------------------
def _agree(n: int, sing: str, plur: str) -> str:
    return sing if n == 1 else plur


def _cve_kev(m: re.Match) -> str:
    return f"{m.group(1)} CVE {_agree(int(m.group(1)), 'explotada', 'explotadas')}"


def _cve_pot(m: re.Match) -> str:
    n = int(m.group(1))
    return f"{m.group(1)} CVE {_agree(n, 'potencial', 'potenciales')} {_agree(n, 'asociada', 'asociadas')}"


def _ports(m: re.Match) -> str:
    n = int(m.group("n"))
    noun = _agree(n, "Puerto abierto", "Puertos abiertos")
    if m.group(1)[:1].islower():
        noun = noun[:1].lower() + noun[1:]
    return f"{noun}{m.group('mid')}({m.group('n')})"


def fix_number_agreement(text: str | None) -> str:
    if not text:
        return text or ""
    t = re.sub(r"\b(\d+)\s+CVE\s+explotadas?\b", _cve_kev, text, flags=re.IGNORECASE)
    t = re.sub(r"\b(\d+)\s+CVE\s+potencial(?:es)?\s+asociadas?\b", _cve_pot, t, flags=re.IGNORECASE)
    t = re.sub(r"\b(Puertos?)\s+abiertos?(?P<mid>[^()]*)\((?P<n>\d+)\)", _ports, t, flags=re.IGNORECASE)
    return t


def fix_text(text: str | None) -> str:
    """Acentos + concordancia de número. Idempotente."""
    return fix_number_agreement(fix_accents(text))
