"""Email security — evaluación HOLÍSTICA de SPF + DKIM + DMARC.

Una sola conclusión coherente, manejada por la POLÍTICA DMARC (es la que manda):
  - DMARC p=reject  -> spoofing BLOQUEADO. Postura POSITIVA. El matiz SPF ~all vs -all
    es nota menor. NO se afirma "permite suplantación".
  - DMARC p=quarantine -> mayormente mitigado (cae a spam). Riesgo bajo.
  - DMARC p=none o AUSENTE -> spoofing POSIBLE; recién acá aplica "terceros pueden hacerse
    pasar". SPF solo (sin DMARC que lo haga cumplir) NO protege el remitente visible.

Antes se emitían hallazgos SPF y DMARC por separado, que se contradecían ("SPF publicado"
sugería suplantación aunque hubiera DMARC p=reject que la bloquea). Ahora es UN solo hallazgo
`email|posture|{domain}` con toda la evidencia (SPF, DMARC, DKIM) y la conclusión combinada.
"""
from __future__ import annotations

import re

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.collectors.passive.dns_records import resolve_records

# Selectores DKIM comunes (DKIM no se puede enumerar pasivamente sin el selector; probamos
# los típicos como señal best-effort, no concluyente).
_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1"]


class EmailSecurityCollector(BaseCollector):
    name = "email_security"
    category = "email"

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        # SPF (TXT del dominio raíz)
        txt = await resolve_records(domain, ["TXT"])
        txt_values = [v.strip('"') for v in txt.get("TXT", [])]
        spf = next((v for v in txt_values if v.lower().startswith("v=spf1")), None)
        spf_hard = bool(spf) and "-all" in spf and "~all" not in spf and "?all" not in spf

        # DMARC (_dmarc.{domain})
        dmarc_txt = await resolve_records(f"_dmarc.{domain}", ["TXT"])
        dmarc_vals = [v.strip('"') for v in dmarc_txt.get("TXT", [])]
        dmarc = next((v for v in dmarc_vals if v.lower().startswith("v=dmarc1")), None)
        policy = None
        if dmarc:
            m = re.search(r"\bp\s*=\s*(\w+)", dmarc)
            policy = (m.group(1).lower() if m else "none")

        # DKIM (best-effort por selectores comunes; informativo)
        dkim_found: list[str] = []
        for sel in _DKIM_SELECTORS:
            rec = await resolve_records(f"{sel}._domainkey.{domain}", ["TXT"])
            vals = [v.strip('"').lower() for v in rec.get("TXT", [])]
            if any("v=dkim1" in v or "k=rsa" in v or v.startswith("p=") for v in vals):
                dkim_found.append(sel)

        return [self._posture(domain, spf, spf_hard, dmarc, policy, dkim_found)]

    def _posture(self, domain, spf, spf_hard, dmarc, policy, dkim_found) -> FindingData:
        spf_note = (
            "SPF con -all (hard fail)" if spf_hard else
            "SPF presente pero sin -all (~all/soft)" if spf else "sin SPF")
        dkim_note = (
            f"DKIM detectado (selector: {', '.join(dkim_found)})" if dkim_found else
            "DKIM no detectado por selectores comunes (no concluyente)")
        evidence = (
            f"SPF: {spf or 'ausente'}\n"
            f"DMARC: {dmarc or 'ausente'}\n"
            f"DKIM: {dkim_note}")
        fp = f"email|posture|{domain}"

        # DMARC manda. Reject/quarantine -> postura positiva, sin frase de suplantación.
        if dmarc and policy == "reject":
            return FindingData(
                category="email", source=self.name, severity="info",
                title="Correo protegido contra suplantación — DMARC p=reject",
                description=(
                    "El dominio fuerza DMARC en p=reject: los correos que falsifican el remitente "
                    f"se RECHAZAN. Postura de correo correcta. {spf_note} (con DMARC en reject, el "
                    "matiz ~all vs -all es menor). " + dkim_note + "."),
                evidence=evidence,
                recommendation="Mantener p=reject; revisar los reportes rua/ruf para detectar abusos.",
                fingerprint=fp,
            )
        if dmarc and policy == "quarantine":
            return FindingData(
                category="email", source=self.name, severity="low",
                title="Correo mayormente protegido — DMARC p=quarantine",
                description=(
                    "DMARC en p=quarantine: los correos que falsifican el remitente caen a "
                    f"spam/cuarentena (mitigado, no rechazado). {spf_note}. {dkim_note}. "
                    "Subir a p=reject para bloquearlos del todo."),
                evidence=evidence,
                recommendation="Subir la política DMARC a p=reject para rechazar (no solo cuarentenar).",
                fingerprint=fp,
            )

        # p=none o DMARC ausente -> suplantación POSIBLE (recién acá aplica la frase).
        if dmarc:   # p=none (u otra política sin efecto de bloqueo)
            sev, pol_lbl, why = "medium", "p=none", "DMARC en p=none: monitorea pero NO bloquea. "
        else:
            sev, pol_lbl, why = "high", "ausente", "DMARC ausente. "
        return FindingData(
            category="email", source=self.name, severity=sev,
            title=f"Correo suplantable — DMARC {pol_lbl}",
            description=(
                why + "Sin una política DMARC efectiva (reject/quarantine), terceros pueden enviar "
                f"correos que parezcan del dominio (spoofing). {spf_note}: SPF por sí solo NO "
                "protege el remitente visible sin un DMARC que lo haga cumplir. " + dkim_note + "."),
            evidence=evidence,
            recommendation=(
                "Publicar DMARC (empezar en p=none para monitorear) y subir a p=quarantine y luego "
                "p=reject. Acompañar con SPF -all y DKIM." if not dmarc else
                "Subir la política DMARC a p=quarantine y luego p=reject para bloquear la suplantación."),
            fingerprint=fp,
        )
