"""Firma del autor en los reportes. Un solo lugar: sale de config.settings para no
hardcodear el nombre/contacto en los templates (se setea por .env: REPORT_AUTHOR,
REPORT_CONTACT)."""
from __future__ import annotations

import html as _html

from config import settings


def author() -> str:
    return (settings.report_author or "").strip()


def signature_line(sep: str = " · ") -> str:
    parts = [author(), (settings.report_contact or "").strip()]
    return sep.join(p for p in parts if p)


def signature_html() -> str:
    # Igual que signature_line pero con el autor en <strong> (cover del HTML).
    parts = []
    if author():
        parts.append(f"<strong>{_html.escape(author())}</strong>")
    contact = (settings.report_contact or "").strip()
    if contact:
        parts.append(_html.escape(contact))
    return " · ".join(parts)
