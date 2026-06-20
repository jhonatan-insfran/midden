"""Biblioteca de remediación — el valor del informe pagado.

Mapea cada TIPO de hallazgo (derivado de category/source/fingerprint) a una
remediación concreta y accionable, con su nivel de ESFUERZO (bajo/medio/alto) y
una referencia opcional. Pensado para contexto Paraguay (registrador .py / NIC.py,
Let's Encrypt, proveedores locales) cuando aplica.

Usos:
  - recommendation_text(f): el `recommendation` del finding si existe; si no, el de
    la biblioteca (relleno automático de los que vengan vacíos).
  - effort_for(f): esfuerzo de arreglo (para priorizar quick wins).
  - where_of(f): el DÓNDE exacto (URL / IP / host / puerto) extraído de la evidencia.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Remediation:
    text: str
    effort: str            # "bajo" | "medio" | "alto"
    reference: str | None = None


# Esfuerzo por nivel (orden para priorizar): bajo=quick win
EFFORT_RANK = {"bajo": 0, "medio": 1, "alto": 2}


def _kind(f) -> str:
    """Clasifica el hallazgo en un 'tipo' para buscar su remediación."""
    cat = f.category or ""
    src = f.source or ""
    fp = (f.fingerprint or "").lower()
    title = (f.title or "").lower()

    if src == "subdomain_takeover":
        return "takeover"
    if src in ("breach_check", "leak_check"):
        return "breach"
    if src == "github_secrets":
        return "secrets"
    if src == "typosquatting" or cat == "brand":
        return "typosquat"
    if cat == "email":
        return "email"
    if cat == "dns":
        return "dns"
    if cat == "tech":
        if "|cve|" in fp or title.startswith("cve-"):
            return "tech_cve"
        return "tech_eol"
    if cat == "infra":
        if "ssl" in fp or "tls" in fp:
            return "tls"
        if src == "internetdb" or "|ports|" in fp:
            return "ports"
        return "infra"
    if cat == "exposure":
        if "header_missing" in fp:
            return "headers"
        if src == "dork_validator" or "dork" in fp:
            return "dork"
        if any(w in (title + " " + fp) for w in ("panel", "login", "admin", "phpmyadmin", "webmail", "intranet")):
            return "panel"
        if src == "well_known":
            return "wellknown"
        return "exposure"
    return "generic"


# Biblioteca: tipo -> Remediación (texto accionable + esfuerzo)
LIBRARY: dict[str, Remediation] = {
    "email": Remediation(
        "Publicar (o endurecer) los registros de correo en el DNS del dominio: "
        "1) SPF con la lista de servidores autorizados y terminada en '-all' (rechazo). "
        "2) DKIM firmando el correo saliente (pedir la clave al proveedor: Google Workspace, "
        "Microsoft 365 o el hosting local). 3) DMARC en modo enforce: empezar en "
        "'p=quarantine' con 'rua=' para recibir reportes, y subir a 'p=reject' una vez verificado. "
        "Con esto, nadie puede mandar mails haciéndose pasar por la institución.",
        "medio",
        "https://dmarc.org/overview/",
    ),
    "tech_cve": Remediation(
        "Actualizar el software a una versión con el parche del CVE (CMS, framework o "
        "servidor). Si no se puede actualizar de inmediato: aplicar la mitigación temporal del "
        "fabricante, restringir el acceso al componente afectado y monitorear. Confirmar la "
        "versión en producción y planificar la actualización con el proveedor.",
        "alto",
    ),
    "tech_eol": Remediation(
        "El componente está sin soporte (EOL): no recibe parches de seguridad. Migrar a una "
        "versión vigente del CMS/servidor/lenguaje. Mientras tanto, ocultar la versión en las "
        "cabeceras y poner el servicio detrás de un WAF/proxy actualizado.",
        "alto",
    ),
    "panel": Remediation(
        "Restringir el acceso al panel/login: limitarlo por IP o detrás de VPN, exigir MFA, "
        "cambiar la ruta por defecto, y bloquear el indexado (robots + cabeceras). Nunca dejar "
        "un panel de administración o gestor de base de datos accesible desde Internet abierto.",
        "medio",
    ),
    "headers": Remediation(
        "Agregar las cabeceras de seguridad en el servidor/proxy (Nginx, Apache o el CDN): "
        "'Strict-Transport-Security' (HSTS), 'X-Frame-Options: SAMEORIGIN', "
        "'X-Content-Type-Options: nosniff', 'Referrer-Policy' y una 'Content-Security-Policy'. "
        "Son cambios de configuración rápidos y de alto impacto (quick win).",
        "bajo",
        "https://owasp.org/www-project-secure-headers/",
    ),
    "tls": Remediation(
        "Corregir el TLS del sitio: instalar/renovar el certificado (Let's Encrypt es gratuito y "
        "automatizable con certbot), habilitar solo TLS 1.2/1.3, deshabilitar protocolos y cifrados "
        "viejos, y activar HSTS. Configurar la renovación automática para que no vuelva a vencer.",
        "bajo",
        "https://letsencrypt.org/es/",
    ),
    "typosquat": Remediation(
        "Frente a dominios parecidos registrados por terceros: 1) monitorear esos dominios "
        "(¿sirven una web?, ¿copian la marca?). 2) Registrar de forma defensiva las variantes más "
        "obvias del propio dominio. 3) Si se usan para phishing/suplantación, reportarlos al "
        "registrador y a NIC.py (para .py) por abuse. 4) Reforzar DMARC para que no puedan mailear "
        "en tu nombre.",
        "medio",
    ),
    "takeover": Remediation(
        "Eliminar el registro DNS colgante (CNAME que apunta a un servicio de terceros ya no "
        "reclamado) O reclamar el recurso en ese proveedor de inmediato. Mientras exista el CNAME "
        "sin el recurso, un atacante puede registrarlo y servir contenido bajo tu subdominio. Es "
        "un arreglo rápido y de alto impacto (quick win).",
        "bajo",
    ),
    "breach": Remediation(
        "Forzar el reseteo de contraseñas de las cuentas afectadas, habilitar MFA/2FA, y verificar "
        "que nadie reutilice esa contraseña en otros sistemas. Concientizar al personal sobre "
        "credential stuffing y phishing dirigido. Si hay credenciales válidas filtradas, tratarlo "
        "como incidente.",
        "medio",
    ),
    "secrets": Remediation(
        "Si hay una credencial/clave real filtrada en un repositorio público: rotarla de inmediato, "
        "revocar la anterior, y purgar el secreto del historial de Git (git filter-repo / BFG). "
        "Revisar accesos recientes con esa credencial. Configurar escaneo de secretos en el repo.",
        "alto",
    ),
    "dns": Remediation(
        "Endurecer la configuración DNS: habilitar DNSSEC en el registrador, publicar un registro "
        "CAA que limite qué CA puede emitir certificados, y revisar registros obsoletos. Son "
        "cambios de bajo esfuerzo en el panel del registrador (.py vía NIC.py o el proveedor).",
        "bajo",
    ),
    "dork": Remediation(
        "Hay recursos del dominio indexados públicamente (documentos, backups, archivos de "
        "configuración). Retirar del servidor lo que no deba ser público, sacarlo del índice "
        "(Google Search Console > Remociones), y bloquear esas rutas. Revisar permisos del "
        "directorio para que no haya listado abierto.",
        "medio",
    ),
    "ports": Remediation(
        "Revisar los puertos/servicios expuestos a Internet: cerrar o restringir por firewall los "
        "que no sean necesarios, poner los servicios de administración/base de datos detrás de VPN, "
        "y mantenerlos actualizados. Exponer solo 80/443 cuando sea posible.",
        "medio",
    ),
    "wellknown": Remediation(
        "Revisar las rutas declaradas en robots.txt/sitemap: no deben revelar paneles o secciones "
        "sensibles (robots.txt NO protege, solo orienta). Publicar un security.txt con un contacto "
        "de seguridad vigente.",
        "bajo",
    ),
    "exposure": Remediation(
        "Revisar la exposición detectada y retirar del acceso público lo que no corresponda; "
        "aplicar el principio de mínima exposición (solo lo necesario accesible desde afuera).",
        "medio",
    ),
    "infra": Remediation(
        "Confirmar que la infraestructura expuesta (IPs, servidores, dominios relacionados) es la "
        "esperada y está bajo control de la organización. Revisar lo que dependa de terceros.",
        "medio",
    ),
    "generic": Remediation(
        "Revisar el hallazgo, confirmar su validez en el entorno y aplicar la corrección "
        "correspondiente siguiendo las buenas prácticas del proveedor.",
        "medio",
    ),
}


def remediation_for(f) -> Remediation:
    return LIBRARY.get(_kind(f), LIBRARY["generic"])


def recommendation_text(f) -> str:
    """El recommendation del finding si existe; si no, el de la biblioteca (relleno)."""
    existing = (getattr(f, "recommendation", None) or "").strip()
    return existing or remediation_for(f).text


def effort_for(f) -> str:
    return remediation_for(f).effort


def reference_for(f) -> str | None:
    """Referencia: CVE del finding (si su título/fingerprint lo trae) o la de la biblioteca."""
    blob = f"{getattr(f, 'title', '')} {getattr(f, 'fingerprint', '')} {getattr(f, 'evidence', '')}"
    m = re.search(r"CVE-\d{4}-\d+", blob, re.I)
    if m:
        return f"https://nvd.nist.gov/vuln/detail/{m.group(0).upper()}"
    return remediation_for(f).reference


_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_URL_RE = re.compile(r"https?://[^\s)]+")


def where_of(f) -> str:
    """Ubicación exacta (URL / IP / host) extraída de la evidencia/título/fingerprint."""
    blob = f"{getattr(f, 'evidence', '') or ''}\n{getattr(f, 'title', '') or ''}"
    m = _URL_RE.search(blob)
    if m:
        return m.group(0).rstrip(".,);")
    m = _IP_RE.search(blob)
    if m:
        return m.group(0)
    fp = getattr(f, "fingerprint", "") or ""
    parts = fp.split("|")
    if parts and "." in parts[-1]:
        return parts[-1]
    return ""
