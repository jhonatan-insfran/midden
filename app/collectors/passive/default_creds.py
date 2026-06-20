"""Secretos / credenciales expuestos — detecta SECRETOS (claves AWS/GCP/GitHub/Slack/Stripe,
claves de IA OpenAI/Anthropic/HuggingFace, tokens de infra/registries/SaaS, claves privadas,
JWT, API keys) y CREDENCIALES (pares usuario+contraseña y defaults conocidos) publicados en el
contenido público del objetivo (homepage, JS, scripts embebidos), con calibración ANTI-RUIDO.

CLASIFICACIÓN pasivo / activo (regla del pedido):
  - PASIVO-LIGHT (este colector): DETECCIÓN sobre contenido ya recuperado por una visita de
    navegador (homepage + JS/scripts que la propia página enlaza). No adivina rutas.
  - ACTIVO (NO acá, va gateado por autorización): adivinar rutas sensibles (.env, .git/config,
    backups) para encontrar más secretos. Eso vive en el modo activo.

100% SOLO LECTURA: NUNCA prueba el login, NUNCA autentica, NUNCA verifica la clave en vivo
contra el proveedor (usar la credencial = acceso no autorizado). Un panel/clave detectada ->
hallazgo "rotar/verificar", jamás un intento de acceso. Solo se LEE lo que el sitio ya publica.

SECRETOS (motor tipo gitleaks): por cada match, TIPO + UBICACIÓN + PREVIEW REDACTADO
(AKIA****WXYZ). El valor vivo NUNCA se persiste completo (ni en DB ni en reportes): solo el
preview redactado. Severidad alta cuando el patrón indica una clave activa-probable.

Calibración anti-ruido (lo central del pedido): NO marca menciones sueltas de
admin/user/usuario/cuenta/administrador. Marca SOLO con CONTEXTO de credencial:
  - usuario EMPAREJADO con contraseña (user:pass en URL, username=...&password=...,
    o campos juntos en un objeto JSON/JS de autenticación), o
  - coincide con el diccionario de credenciales DEFAULT conocidas (admin/admin, root/toor,
    sa/sa, tomcat/tomcat…),
  y el match proviene de un archivo de config/JS (no de markup genérico).
Los valores placeholder ("your_password", "{{pass}}", "****") y las referencias a entorno
(process.env.PASSWORD, ${DB_PASS}) se DESCARTAN: no son credenciales filtradas.

Severidad: alta si es par real o default; info si es solo indicio (usuario default en config).
Reporta TIPO + UBICACIÓN + valor REDACTADO. El valor completo (sin censurar) va en
`sensitive` (solo-operador, esta vista), NUNCA en teaser/informe.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError
from config import settings

# Contexto de Google MAPS (inferencia PASIVA por contexto del código, NUNCA llamando a
# Google): si una Google API key aparece junto a esto, es una key de Maps (client-side).
_MAPS_CTX_RE = re.compile(
    r"maps\.googleapis\.com|maps\.google\.|/maps/api/|google\.maps|places\.googleapis|"
    r"google[_\- ]?maps|maps[_\-]?api[_\-]?key|mapsapikey|gmaps", re.I)

MAX_JS = 8                 # scripts externos a descargar
MAX_BYTES = 1_500_000      # tope por archivo escaneado
MAX_FINDINGS = 25

# ── Diccionario de credenciales DEFAULT conocidas (conjunto CERRADO -> preciso) ──────
# (usuario, contraseña) en minúsculas. La pertenencia exacta evita falsos positivos.
DEFAULT_PAIRS: set[tuple[str, str]] = {
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"), ("admin", "1234"),
    ("admin", "12345"), ("admin", "123456"), ("admin", "changeme"), ("admin", "default"),
    ("admin", "pass"), ("admin", "root"), ("admin", "admin@123"), ("admin", "admin1234"),
    ("administrator", "administrator"), ("administrator", "password"),
    ("administrador", "administrador"),
    ("root", "root"), ("root", "toor"), ("root", "password"), ("root", "admin"),
    ("root", "123456"), ("root", "changeme"),
    ("sa", "sa"), ("sa", "password"), ("sa", ""),
    ("user", "user"), ("user", "password"), ("guest", "guest"), ("test", "test"),
    ("demo", "demo"), ("tomcat", "tomcat"), ("tomcat", "s3cret"), ("manager", "manager"),
    ("postgres", "postgres"), ("mysql", "mysql"), ("oracle", "oracle"), ("scott", "tiger"),
    ("cisco", "cisco"), ("ubnt", "ubnt"), ("pi", "raspberry"), ("operator", "operator"),
    ("support", "support"), ("superadmin", "superadmin"),
}
# Usuarios por defecto típicos (para el indicio info)
DEFAULT_USERS = {
    "admin", "administrator", "administrador", "root", "sa", "tomcat", "postgres",
    "mysql", "oracle", "cisco", "ubnt", "superadmin", "manager",
}

# ── Patrones (con contexto de credencial; NO menciones sueltas) ──────────────────────
# Basic-auth embebido en URL: esquema://usuario:contraseña@host  (señal inequívoca)
_URL_CRED_RE = re.compile(
    r"\b[a-z][a-z0-9+.\-]*://([^/\s:@\"'<>]{1,64}):([^/\s:@\"'<>]{1,64})@[\w.\-]", re.I)
# Clave de objeto JSON/JS:  "password": "..."  /  passwd = '...'
_KV_PASS_RE = re.compile(
    r"""["']?(?:password|passwd|pwd|pass|clave|contraseña|contrasena)["']?\s*[:=]\s*["']([^"']{0,64})["']""",
    re.I)
_KV_USER_RE = re.compile(
    r"""["']?(?:user(?:name)?|login|usuario|uid|account)["']?\s*[:=]\s*["']([^"']{1,64})["']""",
    re.I)
# Formulario / querystring:  username=...&password=...
_FORM_PASS_RE = re.compile(
    r"[?&;]?(?:password|passwd|pwd|pass|clave)=([^&\s\"'<>]{1,64})", re.I)
_FORM_USER_RE = re.compile(
    r"[?&;]?(?:user(?:name)?|login|usuario|uid)=([^&\s\"'<>]{1,64})", re.I)
# Token suelto a:b o a/b — SOLO se acepta si (a,b) está en el diccionario default
_TOKEN_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_.\-]{1,23})\s*[:/]\s*([A-Za-z0-9_.@#!$%\-]{1,32})\b")

# Valores que NO son una credencial real (placeholders / plantillas / máscaras)
_PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"x{3,}|\*{2,}|\.{2,}|-{2,}|_{2,}|•+|#{2,}|"
    r"your[_\- ]?\w*|my[_\- ]?\w*|the[_\- ]?\w*|enter[_\- ]?\w*|insert[_\- ]?\w*|"
    r"example\w*|sample\w*|placeholder|dummy|none|null|nil|undefined|nan|empty|"
    r"password|passwd|pwd|pass|secret|clave|contraseña|usuario|user|username|login|email|"
    r"todo|tbd|fixme|n/?a|string|value|field|text|input|"
    r"\{\{.*\}\}|\$\{.*\}|<[^>]*>|%[sd]|:\w+|@\w+"
    r")$", re.I)
# Referencia a variable de entorno / config (buena práctica, NO es un leak).
# OJO: SIN re.I — las env vars son MAYÚSCULAS; con re.I, un '$' dentro de una contraseña
# fuerte (p.ej. "Xy7$kQ2") matchearía '$k...' y la descartaría como falso env-ref.
_ENV_REF_RE = re.compile(
    r"(process\.env|import\.meta\.env|os\.environ|getenv|config\.(?:get|require)|"
    r"\benv\[|\$\{[A-Za-z_]\w*\}|\$[A-Z][A-Z0-9_]{2,})")

# ── Motor de SECRETOS (tipo gitleaks) ────────────────────────────────────────────────
# (slug, etiqueta, regex, severidad). 'high' = patrón de clave activa-probable (prefijo de
# proveedor real). El último grupo de captura (si existe) es el VALOR; si no, el match entero.
#
# Catálogo ampliado tomando SOLO los patrones de DETECCIÓN literal del skill offensive-osint
# de elementalsouls/Claude-OSINT (scripts/secret_scan.py). NO se adopta nada de validación de
# credenciales (no probamos claves) ni activo/ofensivo. Cada patrón nuevo está ANCLADO a un
# prefijo/infijo de proveedor de alta especificidad para no reintroducir falsos positivos.
# EXCLUIDOS a propósito por FP / no-secreto: Mailgun "key-…" (prefijo genérico), ngrok
# "[12]\w{26}_\w{32}" (sin ancla, matchea tokens de código/minificado), Telegram "\d{8,10}:…",
# Discord (token punteado laxo), Twilio Account SID "AC…" (no es secreto), Sentry DSN y Firebase
# URL (públicos por diseño, client-side), marcador "type":"service_account" (redundante con la
# clave privada y ruidoso en docs), Bearer suelto, Heroku (clave UUID + contexto débil) y AWS "loose".
_SECRET_PATTERNS: list[tuple[str, str, re.Pattern, str]] = [
    # AWS (AKIA = permanente, ASIA = temporal STS).
    ("aws_akia", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("aws_secret", "AWS Secret Access Key",
     re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"), "high"),
    ("gcp_apikey", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("github_pat", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"), "high"),
    ("github_fine", "GitHub PAT (fine-grained)", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{82}\b"), "high"),
    ("slack_token", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"), "high"),
    ("slack_webhook", "Slack Webhook",
     re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), "high"),
    ("stripe_live", "Stripe Live Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"), "high"),
    ("stripe_test", "Stripe Test Key", re.compile(r"\b(?:sk|rk)_test_[0-9a-zA-Z]{24,}\b"), "medium"),
    ("sendgrid", "SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "high"),
    ("twilio_sk", "Twilio API Key SID", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "high"),
    ("private_key", "Clave privada (PEM)",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "high"),
    ("jwt", "JSON Web Token (JWT)",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "medium"),

    # ── Claves modernas de IA (prefijo/infijo de proveedor: muy específicas) ──────────
    ("anthropic_key", "Anthropic API Key",
     re.compile(r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{93,}\b"), "high"),
    ("openai_key", "OpenAI API Key",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b"), "high"),
    ("openai_session", "OpenAI Session Key", re.compile(r"\bsess-[A-Za-z0-9]{40}\b"), "high"),
    ("huggingface", "Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "high"),

    # ── Infra / registries / SaaS / observabilidad (prefijos largos y específicos) ────
    ("digitalocean", "DigitalOcean Token", re.compile(r"\bdop_v1_[a-f0-9]{64}\b"), "high"),
    ("npm_token", "npm Token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "high"),
    ("pypi_token", "PyPI Token", re.compile(r"\bpypi-AgENdGV[A-Za-z0-9_\-]+\b"), "high"),
    ("docker_pat", "Docker Hub PAT", re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{27,}\b"), "high"),
    ("atlassian", "Atlassian API Token", re.compile(r"\bATATT3xFfGF0[A-Za-z0-9_\-]{180,}\b"), "high"),
    ("linear_api", "Linear API Key", re.compile(r"\blin_api_[A-Za-z0-9]{40}\b"), "medium"),
    ("newrelic", "New Relic License Key", re.compile(r"\b(?:NRAA|NRAK|NRBR)-[A-Fa-f0-9]{27}\b"), "medium"),

    # ── Con CONTEXTO de proveedor (nombre del proveedor pegado al valor: bajo FP) ─────
    ("cloudflare_api", "Cloudflare API Key",
     re.compile(r"(?i)cf[_\-]?api[_\-]?key[\s'\"=:]+([a-f0-9]{37})"), "high"),
    ("datadog_api", "Datadog API Key",
     re.compile(r"(?i)dd[_\-]?api[_\-]?key[\s'\"=:]+([a-f0-9]{32})"), "high"),
    ("twilio_auth", "Twilio Auth Token",
     re.compile(r"(?i)twilio(?:.{0,20})?(?:auth|token)[\s'\"=:]+([a-f0-9]{32})"), "high"),

    # Genérico al final (api_key="…"): lo más laxo, con descarte de placeholders/env-refs.
    ("generic_secret", "Secreto / API key embebido",
     re.compile(r"(?i)(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
                r"client[_-]?secret)\s*[=:]\s*[\"']([A-Za-z0-9_\-]{16,64})[\"']"), "medium"),
]


def _is_placeholder(v: str) -> bool:
    v = (v or "").strip()
    if not v:
        return True
    if _PLACEHOLDER_RE.match(v):
        return True
    if _ENV_REF_RE.search(v):
        return True
    if len(set(v)) == 1:        # "aaaa", "0000", "••••"
        return True
    return False


# Términos de UI / i18n (ES/EN) que un valor de credencial NO debería ser: son labels y
# mensajes de formulario, no secretos. Se comparan SIN separadores ni mayúsculas
# ("New password" -> "newpassword", "Mi contraseña" -> "micontrasena").
_UI_TERMS = {
    "password", "passwords", "passwd", "pwd", "pass", "clave", "claves", "contrasena",
    "newpassword", "nuevacontrasena", "micontrasena", "tucontrasena", "repeatpassword",
    "repetircontrasena", "confirmpassword", "confirmarcontrasena", "confirmcontrasena",
    "currentpassword", "contrasenaactual", "oldpassword", "restorepassword", "recuperarcontrasena",
    "resetpassword", "forgotpassword", "olvidastecontrasena", "changepassword", "cambiarcontrasena",
    "email", "correo", "correoelectronico", "usuario", "username", "user", "login", "name",
    "nombre", "new", "nueva", "nuevo", "mi", "tu", "repetir", "repeat", "confirmar", "confirm",
    "current", "actual", "old", "anterior", "restore", "reset", "forgot", "change", "required",
    "requerido", "obligatorio", "optional", "opcional", "field", "campo", "value", "valor",
}


def _norm_term(v: str) -> str:
    """Normaliza para comparar contra _UI_TERMS: quita separadores, tildes y mayúsculas."""
    s = re.sub(r"[\s_\-.]", "", (v or "")).lower()
    for a, b in (("á", "a"), ("é", "e"), ("í", "i"), ("ó", "o"), ("ú", "u"), ("ñ", "n")):
        s = s.replace(a, b)
    return s


def _is_ui_label(v: str) -> bool:
    """True si el valor parece TEXTO de interfaz / i18n (etiqueta, mensaje o placeholder), NO una
    credencial. Una credencial real hardcodeada es un token COMPACTO ("S3cr3tP@ss"); una etiqueta
    es una frase ("New password"), un mensaje con paréntesis ("(It must be an email address)"),
    un placeholder i18n/HTML (:name, {x}, <div>, ${x}, %s) o una palabra de UI (password, nueva…)."""
    v = (v or "").strip()
    if not v:
        return False
    if re.search(r"\s", v):                       # frase de varias palabras
        return True
    if "(" in v or ")" in v:                      # texto explicativo entre paréntesis
        return True
    if re.search(r"[:{}<>]|\$\{|%[sd]", v):        # placeholders i18n/HTML: :name, {x}, <div>, ${x}, %s
        return True
    if _norm_term(v) in _UI_TERMS:                 # palabra/label de UI (ES/EN), aun sin espacios
        return True
    return False


# Expresión de CÓDIGO, no un secreto literal: el valor capturado es un fragmento de JS
# (típico de bundles minificados / polyfills de URL) y no una credencial hardcodeada.
_CODE_PROP_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")   # ur.password, xr.host, a.b.c
_CODE_STRUCT_RE = re.compile(r"[,;(){}\[\]]|=[^=]")                       # comas/;/(){}/[] o '=' de asignación


def _looks_like_code(v: str) -> bool:
    """True si el valor parece una EXPRESIÓN DE CÓDIGO (acceso a propiedad `ur.password`, llamada,
    o estructura con comas/`=`/paréntesis) y no un secreto literal. Mata el falso positivo de los
    parsers/polyfills de URL minificados (`password=ur.password,xr.host=ur.host,…`) sin descartar
    contraseñas reales (`S3cr3t.2024!` no es property-access ni lleva esa estructura)."""
    v = (v or "").strip()
    if _CODE_STRUCT_RE.search(v):                  # estructura/operadores -> código (no '==' de base64 final)
        return True
    if _CODE_PROP_RE.fullmatch(v):                 # cadena de acceso a propiedad: ur.password
        return True
    return False


def _looks_like_secret(v: str) -> bool:
    """Filtro POSITIVO: True solo si el valor PARECE un secreto real — compacto, con MEZCLA de
    clases (mayús/minus/dígitos/símbolos) y algo de entropía, no una palabra de diccionario ni un
    label/placeholder de UI. Un par se marca SOLO si lo cumple (en vez de intentar enumerar todos
    los labels posibles). Mata los falsos positivos de i18n: 'Nueva contraseña', 'newpassword',
    'New password' no pasan; 'S3cr3t!2024' sí."""
    v = (v or "").strip()
    if not (6 <= len(v) <= 64):
        return False
    if _is_ui_label(v):                            # espacios/paréntesis/placeholders/labels
        return False
    if _looks_like_code(v):                        # property access / JS minificado / polyfill de URL
        return False
    has_lower = bool(re.search(r"[a-z]", v))
    has_upper = bool(re.search(r"[A-Z]", v))
    has_digit = bool(re.search(r"\d", v))
    has_sym = bool(re.search(r"[^A-Za-z0-9]", v))
    classes = has_lower + has_upper + has_digit + has_sym
    if classes < 2 or not (has_digit or has_sym):  # palabras puras ("NewPassword","Contrasena") fuera
        return False
    if len(set(v)) < 4:                            # poca entropía ("aaa111","1111aa")
        return False
    return True


# Detección de CONTEXTO i18n / archivo de traducción: si el valor sale de un bloque así, los
# "pares" son labels traducidos, no credenciales. (key1=valor1, key2=valor2 de un form de clave.)
_I18N_KEYS_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:new|nueva|nuevo|mi|my|old|current|actual|anterior|confirm(?:ar)?|repeat|"
    r"repetir|reset|restore|restaurar|recuperar|forgot|olvid\w*|change|cambiar)[ _\-]?"
    r"(?:password|contrase(?:n|ñ)a)\b|password_confirmation|contrasena_actual", re.I)
_I18N_CTX_RE = re.compile(
    r"\bes\.models\.|\bmodels\.user\b|\b(?:i18n|locale|lang|translations?|traducc\w*|messages|"
    r"validation|validac\w*)\b|:attribute\b|:name\b|:email\b|:value\b", re.I)
# Archivo dedicado de traducciones (por nombre): es.js, /lang/, /i18n/, messages.js…
_I18N_FILE_RE = re.compile(
    r"(?:^|[/_.\-])(?:i18n|locale|lang|messages|translations?|traducc\w*)(?:[/_.\-]|$)", re.I)


def _looks_i18n(window: str) -> bool:
    """True si la ventana de contexto parece un bloque/archivo de traducción i18n (varias claves
    de formulario de contraseña juntas, o estructuras/keywords de traducción)."""
    if not window:
        return False
    if len(_I18N_KEYS_RE.findall(window)) >= 2:    # new_password + confirm_password + …
        return True
    if _I18N_CTX_RE.search(window) and _I18N_KEYS_RE.search(window):
        return True
    return False


def _classify(user: str | None, pwd: str | None,
              require_secret_like: bool = True) -> tuple[str | None, str | None]:
    """Devuelve (tipo, severidad) o (None, None) si NO es una credencial reportable.
    tipo: 'default' (diccionario conocido) | 'pair' (par real).

    Para 'pair' (no-default) se exige que la contraseña PAREZCA un secreto real (mezcla de
    clases/entropía), salvo `require_secret_like=False` (p.ej. basic-auth en URL, cuya
    estructura usuario:clave@host ya es señal suficiente)."""
    u = (user or "").strip().lower()
    p = (pwd or "").strip()
    if (u, p.lower()) in DEFAULT_PAIRS:
        return "default", "high"                 # default: pertenencia exacta (preciso)
    if user and pwd and 4 <= len(p) <= 64 and not _is_placeholder(p):
        # Rechazar etiquetas/mensajes de interfaz (i18n) en la contraseña O en el usuario:
        # "New password" / "(It must be an email address)" NO son una credencial.
        if _is_ui_label(p) or _is_ui_label(user):
            return None, None
        # Filtro POSITIVO: solo marcar si la contraseña tiene pinta de secreto real (no una
        # palabra/label de diccionario). Mata los falsos positivos de catálogos i18n.
        if require_secret_like and not _looks_like_secret(p):
            return None, None
        return "pair", "high"                    # par real: contraseña con pinta de secreto
    return None, None                            # placeholder / env-ref / label / sin par -> ruido


def _snippet(text: str, pos: int, span: int = 90) -> str:
    s, e = max(0, pos - span), min(len(text), pos + span)
    return re.sub(r"\s+", " ", text[s:e]).strip()[:180]


def _loc_short(loc: str) -> str:
    """Ubicación legible para el reporte (sin querystring sensible)."""
    if loc.startswith("http"):
        p = urlparse(loc)
        return f"{p.scheme}://{p.netloc}{p.path}" or loc
    return loc


def _redact(v: str | None) -> str:
    v = (v or "").strip()
    if not v:
        return "∅"                          # ∅ (vacío)
    if len(v) <= 2:
        return "•" * len(v)
    return v[0] + "•" * min(len(v) - 1, 6)


def _scan_url_creds(text: str, label: str) -> list[dict]:
    out = []
    for m in _URL_CRED_RE.finditer(text):
        user, pwd = m.group(1), m.group(2)
        # Basic-auth en URL (esquema://usuario:clave@host): la estructura ya es señal; no se
        # exige que la clave parezca "alta entropía" (igual se rechazan labels/placeholders).
        tipo, sev = _classify(user, pwd, require_secret_like=False)
        if tipo:
            out.append({"type": tipo, "sev": sev, "user": user, "pwd": pwd,
                        "loc": label, "snippet": _snippet(text, m.start())})
    return out


def _scan_kv_form(text: str, label: str) -> list[dict]:
    out = []
    i18n_file = bool(_I18N_FILE_RE.search(label or ""))   # es.js, /lang/, /i18n/, messages.js…
    for pass_re, user_re in ((_KV_PASS_RE, _KV_USER_RE), (_FORM_PASS_RE, _FORM_USER_RE)):
        for m in pass_re.finditer(text):
            pwd = m.group(1)
            # Si el contexto es un bloque/archivo de traducción i18n, el "par" es un label
            # traducido (new_password/confirm_password juntos, es.models.user…): se descarta.
            if i18n_file or _looks_i18n(text[max(0, m.start() - 400): m.end() + 400]):
                continue
            um = user_re.search(text[max(0, m.start() - 220): m.end() + 220])
            user = um.group(1) if um else None
            tipo, sev = _classify(user, pwd)
            if tipo:
                out.append({"type": tipo, "sev": sev, "user": user, "pwd": pwd,
                            "loc": label, "snippet": _snippet(text, m.start())})
    return out


def _scan_default_tokens(text: str, label: str) -> list[dict]:
    """Tokens sueltos tipo admin:admin — SOLO si (u,p) está en el diccionario default."""
    out = []
    for m in _TOKEN_RE.finditer(text):
        u, p = m.group(1), m.group(2)
        if (u.lower(), p.lower()) in DEFAULT_PAIRS:
            out.append({"type": "default", "sev": "high", "user": u, "pwd": p,
                        "loc": label, "snippet": _snippet(text, m.start())})
    return out


def _scan_default_user(text: str, label: str) -> list[dict]:
    """Indicio (info): un usuario por defecto aparece como VALOR de un campo user/username
    en config/JS (sin par de contraseña confirmado)."""
    out = []
    for m in _KV_USER_RE.finditer(text):
        u = (m.group(1) or "").strip()
        if u.lower() in DEFAULT_USERS:
            out.append({"type": "indicio", "sev": "info", "user": u, "pwd": None,
                        "loc": label, "snippet": _snippet(text, m.start())})
    return out


def _redact_secret(value: str) -> str:
    """Preview REDACTADO de un secreto (AKIA****WXYZ). Nunca el valor completo."""
    v = (value or "").strip()
    if "PRIVATE KEY" in v:
        return "-----BEGIN PRIVATE KEY----- (clave privada, redactada)"
    if len(v) <= 8:
        return (v[:2] if len(v) > 2 else "") + "****"
    return f"{v[:4]}****{v[-4:]}"


def _scrub_secrets(text: str) -> str:
    """Enmascara CUALQUIER secreto (patrones gitleaks) dentro de un texto. Se aplica a los
    snippets de contexto que SÍ persistimos (p.ej. el de una credencial), para que un secreto
    vivo cercano no quede guardado sin redactar."""
    if not text:
        return text

    def _mask(m: re.Match) -> str:
        val = m.group(m.lastindex) if m.lastindex else m.group(0)
        return m.group(0).replace(val, _redact_secret(val)) if val and val in m.group(0) else _redact_secret(val)

    for _slug, _lbl, rx, _sev in _SECRET_PATTERNS:
        text = rx.sub(_mask, text)
    return text


def _scan_secrets(text: str, label: str) -> list[dict]:
    """Motor de secretos (tipo gitleaks): claves de proveedor, claves privadas, JWT, API keys.
    Corre en CUALQUIER fuente (un token es inequívoco, no necesita contexto de config).

    Calibra la severidad POR TIPO (config.secret_severity_by_type) e infiere por CONTEXTO el
    propósito de una Google key (Maps) — todo PASIVO: nunca prueba ni llama a la API."""
    out = []
    for slug, lbl, rx, sev in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(m.lastindex) if m.lastindex else m.group(0)
            # Genérico (api_key=...): descartar placeholders / refs a entorno (anti-ruido).
            if slug == "generic_secret" and _is_placeholder(val):
                continue
            s_slug, s_lbl = slug, lbl
            # INFERENCIA POR CONTEXTO (pasivo, sin testear): una Google API key junto a
            # maps.googleapis.com / un script de Maps es una key de Maps. Solo cambia la
            # ETIQUETA (display); el SLUG queda 'gcp_apikey' para que el FINGERPRINT y la
            # severidad sean ESTABLES. Si cambiara el slug, el fingerprint cambiaría y un
            # re-escaneo crearía un DUPLICADO (el hallazgo viejo nunca se actualizaría con el
            # valor). Una Maps key es una Google API key: mismo tipo, distinta etiqueta.
            # NUNCA se llama a Google.
            if slug == "gcp_apikey":
                ctx = text[max(0, m.start() - 200): m.end() + 200] + " " + (label or "")
                if _MAPS_CTX_RE.search(ctx):
                    s_lbl = "Google Maps API Key"
            # Severidad POR TIPO desde config (no "todo high"): calibra el puntaje real.
            sev_cal = settings.secret_severity_by_type.get(s_slug, sev)
            out.append({"kind": "secret", "slug": s_slug, "label": s_lbl, "sev": sev_cal,
                        "value": val, "loc": label, "snippet": _snippet(text, m.start())})
    # Dedup del genérico: si un patrón TIPADO ya capturó ese valor (p.ej. dd_api_key="…" matchea
    # también el genérico api_key="…"), no emitir además el hallazgo genérico para el mismo valor.
    typed_vals = {h["value"] for h in out if h["slug"] != "generic_secret"}
    return [h for h in out if not (h["slug"] == "generic_secret" and h["value"] in typed_vals)]


_TIPO_LABEL = {
    "default": "credenciales por defecto",
    "pair": "par de credenciales",
    "indicio": "usuario por defecto",
}
_TITLE = {
    "default": "Credenciales por defecto expuestas en el código del sitio",
    "pair": "Par de credenciales expuesto en el código del sitio",
    "indicio": "Indicio: usuario por defecto en la configuración del sitio",
}
_DESC = {
    "default": ("El código público del sitio contiene un par usuario/contraseña que coincide "
                "con credenciales POR DEFECTO ampliamente conocidas. Un atacante las prueba de "
                "primero: acceso casi inmediato si siguen activas."),
    "pair": ("El código público del sitio contiene un usuario emparejado con una contraseña "
             "(credencial embebida/hardcodeada). Cualquiera que lea el código la obtiene."),
    "indicio": ("Aparece un nombre de usuario por defecto (admin/root/…) en la configuración "
                "pública del sitio. No se confirmó la contraseña, pero sugiere una cuenta "
                "predecible: conviene revisarla."),
}
_RECO = ("Quitar la credencial del código/config público, ROTARLA de inmediato y moverla a "
         "variables de entorno o un gestor de secretos. El valor completo está en la app "
         "(esta vista), no en el informe.")


_SEV_ORDER = {"high": 0, "medium": 1, "info": 2, "low": 2}


def _build_findings(hits: list[dict], source: str) -> list[FindingData]:
    secret_hits = [h for h in hits if h.get("kind") == "secret"]
    cred_hits = [h for h in hits if h.get("kind") != "secret"]
    findings = _build_cred_findings(cred_hits, source) + _build_secret_findings(secret_hits, source)
    findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))   # high primero
    return findings[:MAX_FINDINGS]


def _build_cred_findings(hits: list[dict], source: str) -> list[FindingData]:
    # Claves de hallazgos "fuertes" (high) por (usuario, ubicación): para no emitir un
    # indicio redundante del mismo usuario que ya salió como par/default.
    strong_keys = {
        ((h["user"] or "").strip().lower(), _loc_short(h["loc"]))
        for h in hits if h["type"] in ("default", "pair")
    }
    by_fp: dict[str, dict] = {}
    for h in hits:
        u = (h["user"] or "").strip()
        loc_s = _loc_short(h["loc"])
        if h["type"] == "indicio" and (u.lower(), loc_s) in strong_keys:
            continue                              # ya cubierto por un hallazgo fuerte
        # Fingerprint estable SIN la contraseña (es interno; igual no exponerla).
        fp = f"exposure|cred|{h['type']}|{u.lower()}|{urlparse(loc_s).path or loc_s}"
        by_fp.setdefault(fp, {**h, "fp": fp, "loc_s": loc_s})

    findings: list[FindingData] = []
    for h in by_fp.values():
        tipo = h["type"]
        u, p = (h["user"] or "").strip(), (h["pwd"] or "").strip()
        # Evidencia REPORT-SAFE: tipo + ubicación + valor REDACTADO.
        if tipo == "indicio":
            evidence = (f"Tipo: {_TIPO_LABEL[tipo]} · Ubicación: {h['loc_s']} "
                        f"· Usuario: {_redact(u)}")
        else:
            evidence = (f"Tipo: {_TIPO_LABEL[tipo]} · Ubicación: {h['loc_s']} "
                        f"· Usuario: {_redact(u)} · Contraseña: {_redact(p)}")
        findings.append(FindingData(
            category="exposure",
            source=source,
            severity=h["sev"],
            title=_TITLE[tipo],
            description=_DESC[tipo],
            evidence=evidence,
            recommendation=_RECO,
            fingerprint=h["fp"],
            sensitive={
                "kind": "credentials",
                "credentials": [{
                    "type": _TIPO_LABEL[tipo],
                    "location": h["loc"],
                    "username": u or None,
                    "password": p or None,
                    # snippet con cualquier SECRETO cercano enmascarado (no persistir claves vivas).
                    "snippet": _scrub_secrets(h.get("snippet", "")),
                }],
                "note": ("Coincide con el diccionario de credenciales por defecto."
                         if tipo == "default" else
                         "Credencial embebida en el código público del sitio."
                         if tipo == "pair" else
                         "Usuario por defecto en configuración; contraseña no confirmada."),
            },
        ))
    return findings


_SECRET_RECO = ("Rotar/revocar la clave de inmediato en el proveedor y quitarla del código "
                "público; moverla a variables de entorno o un gestor de secretos. NO la probamos "
                "(eso sería acceso no autorizado): verificá del lado del proveedor.")


def _secret_description(slug: str, label: str) -> str:
    """Descripción realista por tipo. Para las keys de Google el riesgo es ABUSO DE BILLING
    si no están restringidas (NO necesariamente una brecha de datos)."""
    if slug in ("gcp_apikey", "gcp_maps_apikey"):
        return (f"El código público del sitio expone una «{label}». Las API keys de Google viven "
                "del lado del cliente: el riesgo realista es ABUSO DE CUOTA/BILLING por terceros si "
                "la key no está restringida (referrer HTTP / IP / API), no necesariamente una brecha "
                "de datos. (No se verifica la clave en vivo.)")
    return (f"El código público del sitio expone un secreto de tipo «{label}». Cualquiera que lea el "
            "código lo obtiene; si la clave está activa, permite acceso/abuso del servicio asociado. "
            "(No se verifica la clave en vivo.)")


def _build_secret_findings(hits: list[dict], source: str) -> list[FindingData]:
    """Hallazgos de SECRETOS: la EVIDENCIA (lo que ven los reportes) lleva TIPO + UBICACIÓN +
    preview REDACTADO; el VALOR COMPLETO va SOLO en `sensitive` (operador, esta vista) para
    poder verificarlo. `sensitive` NUNCA se incluye en teaser/informe (esos usan `evidence`)."""
    by_fp: dict[str, dict] = {}
    for h in hits:
        loc_s = _loc_short(h["loc"])
        # Fingerprint con HASH del valor (no el valor): dedup estable sin persistir el secreto.
        digest = hashlib.sha256((h["value"] or "").encode("utf-8")).hexdigest()[:10]
        fp = f"exposure|secret|{h['slug']}|{urlparse(loc_s).path or loc_s}|{digest}"
        by_fp.setdefault(fp, {**h, "fp": fp, "loc_s": loc_s})

    findings: list[FindingData] = []
    for h in by_fp.values():
        preview = _redact_secret(h["value"])
        # NO persistir el snippet crudo: el contexto puede contener OTROS secretos cercanos sin
        # redactar (config con varias claves juntas). El tipo+ubicación+preview alcanza para rotar.
        findings.append(FindingData(
            category="exposure",
            source=source,
            severity=h["sev"],
            title=f"Secreto expuesto en el código del sitio: {h['label']}",
            description=_secret_description(h["slug"], h["label"]),
            # REPORT-SAFE: tipo + ubicación + valor REDACTADO (nunca el secreto completo).
            evidence=f"Tipo: {h['label']} · Ubicación: {h['loc_s']} · Valor: {preview}",
            # Remediación específica por tipo (Google/Maps: caveat de restricciones); si no, genérica.
            recommendation=settings.secret_remediation_by_type.get(h["slug"], _SECRET_RECO),
            fingerprint=h["fp"],
            sensitive={
                "kind": "secret",
                "secrets": [{
                    "type": h["label"],
                    "location": h["loc"],
                    # VALOR COMPLETO: SOLO para este panel (operador), para poder verificarlo.
                    # NUNCA sale en teaser/informe (esos usan `evidence`, que va redactado).
                    "value": h["value"],
                    "preview": preview,          # redactado: lo que se muestra en evidencia/reportes
                    "snippet": "",               # omitido: el contexto podría traer OTROS secretos
                }],
                "note": ("Valor COMPLETO visible solo en este panel (no se incluye en teaser ni "
                         "informe). Para confirmar restricciones/validez, revisalo del lado del "
                         "proveedor: no probamos la clave por vos."),
            },
        ))
    return findings


class DefaultCredsCollector(BaseCollector):
    name = "default_creds"
    category = "exposure"
    classification = "passive"
    requires_key = None
    request_timeout = 15.0
    descripcion = ("Detecta SECRETOS (claves AWS/GCP/GitHub/Slack/Stripe, claves de IA "
                   "OpenAI/Anthropic/HuggingFace, tokens de infra/registries/SaaS, claves "
                   "privadas, JWT, API keys) y CREDENCIALES (pares user:pass y defaults) expuestos "
                   "en el código público del sitio. Reporta tipo + ubicación + valor REDACTADO.")
    como_funciona = ("Descarga la homepage y los scripts que enlaza (visita de navegador) y los "
                     "analiza con patrones tipo gitleaks + diccionario de defaults. Solo DETECTA: "
                     "no prueba el login ni verifica claves en vivo.")

    async def _fetch(self, client: httpx.AsyncClient, url: str) -> str | None:
        try:
            text = await self.get(client, url, expect="text")
        except Exception:
            return None
        return text if isinstance(text, str) and text.strip() else None

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        homepage = None
        base_url = None
        for url in (f"https://{domain}", f"http://{domain}"):
            homepage = await self._fetch(client, url)
            if homepage:
                base_url = url
                break
        if not homepage:
            # No se pudo traer el cuerpo: no podemos verificar credenciales. NO devolver []
            # como "ok" (borraría hallazgos previos); marcar no_data (carry-over conserva).
            raise SourceUnavailableError(
                f"sitio sin respuesta (cuerpo vacío) — no se pudo analizar credenciales de {domain}"
            )

        soup = BeautifulSoup(homepage[:MAX_BYTES], "lxml")
        # Fuentes a escanear: (etiqueta, texto, es_codigo). El markup de la homepage solo se
        # escanea para URLs con basic-auth (es "markup genérico"); los pares/defaults se
        # buscan SOLO en código (scripts embebidos + JS externos same-origin).
        sources: list[tuple[str, str, bool]] = [(base_url, homepage, False)]
        js_count = 0
        for s in soup.find_all("script"):
            src = s.get("src")
            if src:
                full = urljoin(base_url + "/", src)
                host = urlparse(full).netloc.split(":")[0].lower()
                if (host == domain or host.endswith("." + domain)) and js_count < MAX_JS:
                    js = await self._fetch(client, full)
                    if js:
                        sources.append((full, js[:MAX_BYTES], True))
                        js_count += 1
            else:
                txt = s.string or s.get_text()
                if txt and txt.strip():
                    sources.append((f"{base_url} (script embebido)", txt[:MAX_BYTES], True))

        hits: list[dict] = []
        for label, text, is_code in sources:
            hits += _scan_secrets(text, label)        # secretos (gitleaks): en cualquier fuente
            hits += _scan_url_creds(text, label)      # basic-auth en URL: en cualquier fuente
            if is_code:                                # pares/defaults: solo en código
                hits += _scan_kv_form(text, label)
                hits += _scan_default_tokens(text, label)
                hits += _scan_default_user(text, label)

        findings = _build_findings(hits, self.name)
        self._log.info("default_creds: %d hallazgos (%d fuentes) en %s",
                       len(findings), len(sources), domain)
        return findings
