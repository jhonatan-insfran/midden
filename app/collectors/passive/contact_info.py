"""Datos de contacto — extrae emails, telefonos y WhatsApp de las paginas
publicas del objetivo.

Objetivo operativo: saber A QUIEN enviar el reporte y POR QUE MEDIO. Parsea la
homepage y las paginas de contacto que el propio sitio enlaza (contacto/nosotros),
sin fuzzing de rutas: solo se siguen enlaces que la web publica.

100% pasivo: descarga las paginas publicas del propio objetivo (igual que
http_headers / well_known) y extrae los datos de contacto que ya estan publicados.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError

# Palabras que indican una pagina de contacto en un enlace
_CONTACT_HINTS = ("contact", "contacto", "contactos", "contactenos", "contáctenos",
                  "nosotros", "quienes-somos", "about", "soporte", "atencion")
MAX_PAGES = 5
MAX_PER_TYPE = 15

# Email: descarta los que parecen assets (sentry, wixpress, ejemplos)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_EMAIL_NOISE = ("example.com", "sentry", "wixpress", "domain.com", "email.com",
                "yourdomain", "tu-dominio", "@2x", ".png", ".jpg", ".gif", ".webp")

# Telefono Paraguay: internacional +595 o nacional 0xxx. Capturamos candidatos
# laxos y luego validamos por cantidad de digitos.
_PHONE_RE = re.compile(r"(?:\+?595|0)[\s.\-()]*\d[\d\s.\-()]{6,13}\d")
# WhatsApp: wa.me/<num>, api.whatsapp.com/send?phone=<num>
_WA_RE = re.compile(r"(?:wa\.me/|api\.whatsapp\.com/send\?phone=|whatsapp\.com/send\?phone=)(\+?\d{6,15})", re.I)


def _clean_email(raw: str) -> str | None:
    e = raw.strip().strip(".").lower()
    if any(n in e for n in _EMAIL_NOISE):
        return None
    return e


def _normalize_phone(raw: str) -> str | None:
    """Normaliza un telefono Paraguay a forma canonica '+595 <rest>' (para deduplicar
    el mismo numero escrito en formato internacional y nacional). None si no valida."""
    digits = re.sub(r"\D", "", raw)
    rest: str | None = None
    if digits.startswith("595"):
        rest = digits[3:]
    elif digits.startswith("0"):
        rest = digits[1:]
    # Prefijos validos en Paraguay: moviles empiezan con 9; fijos con 2-8.
    # (descarta ruido tipo '015749414', fechas, IDs)
    if rest and 7 <= len(rest) <= 9 and rest[0] in "23456789":
        return "+595 " + rest
    return None


def _is_role_email(email: str) -> bool:
    local = email.split("@")[0]
    return local in ("info", "contacto", "ventas", "ventas1", "administracion",
                     "admin", "soporte", "rrhh", "comercial", "atencion",
                     "secretaria", "gerencia", "compras")


class ContactInfoCollector(BaseCollector):
    name = "contact_info"
    category = "contact"
    requires_key = None
    request_timeout = 15.0

    async def _fetch(self, client: httpx.AsyncClient, url: str) -> str | None:
        try:
            r = await client.get(url, timeout=self.request_timeout, follow_redirects=True)
            if r.status_code < 400 and r.text and len(r.text) < 800_000:
                return r.text
        except httpx.HTTPError:
            return None
        return None

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # 1. Homepage
        homepage = None
        base_url = None
        for url in (f"https://{domain}", f"http://{domain}"):
            homepage = await self._fetch(client, url)
            if homepage:
                base_url = url
                break
        if not homepage:
            # No pudimos traer el cuerpo del sitio (caído, vacío, anti-bot, 200 sin body…).
            # NO devolver [] como "ok": eso haría parecer que el sitio no tiene contactos y
            # borraría hallazgos previos como si se hubieran "resuelto". Tampoco es un error
            # nuestro: marcar 'no_data' (SourceUnavailableError) para que el diff lo trate como
            # NO verificado y el carry-over conserve los contactos anteriores.
            raise SourceUnavailableError(
                f"sitio sin respuesta (cuerpo vacío) — se conservan los contactos previos de {domain}"
            )

        pages: list[str] = [homepage]

        # 2. Seguir enlaces de contacto que la propia web publica
        soup = BeautifulSoup(homepage[:600_000], "lxml")
        contact_urls: list[str] = []
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if any(h in href.lower() for h in _CONTACT_HINTS):
                full = urljoin(base_url + "/", href)
                host = urlparse(full).netloc.split(":")[0].lower()
                if host.endswith(domain) and full not in contact_urls:
                    contact_urls.append(full)
        for url in contact_urls[:MAX_PAGES - 1]:
            page = await self._fetch(client, url)
            if page:
                pages.append(page)

        # 3. Extraer de todas las paginas
        emails: set[str] = set()
        phones: set[str] = set()
        whatsapps: set[str] = set()

        for html in pages:
            s = BeautifulSoup(html[:600_000], "lxml")
            # mailto: / tel: explicitos (los mas fiables)
            for a in s.find_all("a", href=True):
                href = a["href"].strip()
                low = href.lower()
                if low.startswith("mailto:"):
                    e = _clean_email(unquote(href[7:].split("?")[0]))
                    if e:
                        emails.add(e)
                elif low.startswith("tel:"):
                    p = _normalize_phone(unquote(href[4:]))
                    if p:
                        phones.add(p)
            # WhatsApp
            for m in _WA_RE.finditer(html):
                num = m.group(1)
                p = _normalize_phone(num) or ("+" + re.sub(r"\D", "", num))
                whatsapps.add(p)
            # Texto plano (regex)
            text = s.get_text(" ", strip=True)
            for m in _EMAIL_RE.findall(text):
                e = _clean_email(m)
                if e:
                    emails.add(e)
            for m in _PHONE_RE.findall(text):
                p = _normalize_phone(m)
                if p:
                    phones.add(p)

        findings: list[FindingData] = []

        for email in sorted(emails)[:MAX_PER_TYPE]:
            role = _is_role_email(email)
            on_domain = email.endswith("@" + domain) or email.endswith("." + domain)
            findings.append(FindingData(
                category="contact", source=self.name, severity="info",
                title=f"Email de contacto: {email}",
                description=(
                    "Direccion de correo publicada en el sitio del objetivo. "
                    + ("Cuenta de rol/area (info, ventas, etc.)." if role
                       else "Posible contacto directo de una persona.")
                    + ("" if on_domain else " Usa un proveedor externo (gmail/hotmail/etc.).")
                ),
                evidence=email,
                recommendation="Canal util para enviar el reporte o el primer contacto comercial.",
                fingerprint=f"contact|email|{email}",
            ))

        for phone in sorted(phones)[:MAX_PER_TYPE]:
            findings.append(FindingData(
                category="contact", source=self.name, severity="info",
                title=f"Telefono de contacto: {phone}",
                description="Numero de telefono publicado en el sitio del objetivo.",
                evidence=phone,
                recommendation="Medio de contacto alternativo (llamada). Verificar a quien corresponde.",
                fingerprint=f"contact|phone|{re.sub(r'[^0-9+]', '', phone)}",
            ))

        for wa in sorted(whatsapps)[:MAX_PER_TYPE]:
            findings.append(FindingData(
                category="contact", source=self.name, severity="info",
                title=f"WhatsApp de contacto: {wa}",
                description="Enlace de WhatsApp publicado en el sitio (medio de contacto directo).",
                evidence=wa,
                recommendation="Suele ser el canal mas rapido para el primer contacto comercial.",
                fingerprint=f"contact|whatsapp|{re.sub(r'[^0-9+]', '', wa)}",
            ))

        self._log.info(
            "contact_info: %d emails, %d telefonos, %d whatsapp en %s",
            len(emails), len(phones), len(whatsapps), domain,
        )
        return findings
