"""Generador del reporte XML fino (seccion 8 del spec).

Esquema estable y consistente para que el XML sea procesable despues. Usa la
stdlib (xml.etree) — sin dependencias extra. Escapa todo el contenido.
"""
from __future__ import annotations

from xml.etree.ElementTree import Element, SubElement, tostring
from xml.dom import minidom

from storage.models import Domain, Finding, Scan


def _text(parent: Element, tag: str, value) -> None:
    el = SubElement(parent, tag)
    el.text = "" if value is None else str(value)


def build_report(
    scan: Scan,
    domain: Domain,
    client_name: str,
    findings: list[Finding],
) -> str:
    """Devuelve el XML <recon_report> como string (pretty-printed)."""
    root = Element("recon_report")

    # --- meta ---
    meta = SubElement(root, "meta")
    _text(meta, "client", client_name)
    _text(meta, "domain", domain.domain)
    _text(meta, "scan_id", scan.id)
    _text(meta, "scan_date", scan.started_at.isoformat() + "Z" if scan.started_at else "")
    _text(meta, "mode", scan.mode)

    # --- findings ---
    findings_el = SubElement(root, "findings")
    by_sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        fe = SubElement(findings_el, "finding", {
            "id": str(f.id),
            "category": f.category,
            "severity": f.severity,
            "status": f.status,
        })
        _text(fe, "title", f.title)
        _text(fe, "description", f.description)
        _text(fe, "evidence", f.evidence)
        _text(fe, "source", f.source)
        _text(fe, "recommendation", f.recommendation)
        _text(fe, "first_seen", f.first_seen.isoformat() if f.first_seen else "")
        _text(fe, "last_seen", f.last_seen.isoformat() if f.last_seen else "")

    # --- summary ---
    summary = SubElement(root, "summary")
    _text(summary, "total_findings", len(findings))
    _text(summary, "new_since_last", sum(1 for f in findings if f.status == "new"))
    SubElement(summary, "by_severity", {
        "high": str(by_sev["high"]),
        "medium": str(by_sev["medium"]),
        "low": str(by_sev["low"]),
        "info": str(by_sev["info"]),
    })

    raw = tostring(root, encoding="utf-8")
    # Pretty-print para que sea legible y diffeable entre meses
    return minidom.parseString(raw).toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")
