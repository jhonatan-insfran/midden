"""Anonimizador de TERCEROS para el informe.

Los activos del objetivo (el dominio principal y sus subdominios) se muestran con su
nombre completo. Los dominios/organizaciones que NO son del objetivo (vecinos de hosting
compartido, infraestructura de terceros, dominios no atribuidos) se reemplazan por una
etiqueta genérica "Tercero N" — consistente: el mismo tercero siempre la misma etiqueta.

Se conserva la RELACIÓN y el CONTEO (comparte certificado, mismo proveedor, N vecinos),
pero se oculta el nombre real. Las IPs y los dominios PARECIDOS (typosquatting) NO se
anonimizan (el cliente debe verlos para identificar la amenaza).

Una única instancia se comparte entre el grafo y el texto del informe, así la numeración
"Tercero N" coincide en todas las salidas.
"""
from __future__ import annotations

import re

# Token con pinta de dominio (FQDN que termina en TLD alfabético). No matchea IPs.
_DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", re.I)

# Findings de los que se cosechan terceros (infraestructura compartida / enlazada).
_SHARED_PREFIXES = ("infra|shared_cert|", "infra|shared_ip|",
                    "infra|shared_hosting|", "infra|linked|")


class Anonymizer:
    def __init__(self, apex: str):
        self.apex = (apex or "").strip().lower().rstrip(".")
        self._map: dict[str, str] = {}   # clave (lower) -> "Tercero N"
        self._n = 0

    def is_own(self, host: str) -> bool:
        h = (host or "").strip().lower().rstrip(".")
        return bool(self.apex) and (h == self.apex or h.endswith("." + self.apex))

    def _assign(self, key: str) -> str:
        if key not in self._map:
            self._n += 1
            self._map[key] = f"Tercero {self._n}"
        return self._map[key]

    def label(self, ident: str) -> str:
        """Etiqueta de un identificador (dominio u org). Propio -> tal cual; tercero -> 'Tercero N'."""
        s = (ident or "").strip()
        key = s.lower().rstrip(".")
        if not key or self.is_own(key):
            return s
        return self._assign(key)

    def scrub(self, text: str) -> str:
        """Reemplaza en `text` SOLO los terceros ya conocidos (primados). Deja intactos los
        dominios propios, las IPs y los proveedores propios del objetivo (DKIM/SPF, etc.)."""
        if not text or not self._map:
            return text
        def repl(m: re.Match) -> str:
            key = m.group(0).lower().rstrip(".")
            return self._map.get(key, m.group(0))
        return _DOMAIN_RE.sub(repl, text)

    def prime(self, findings) -> "Anonymizer":
        """Pre-asigna 'Tercero N' (orden determinista) a los terceros de la infraestructura
        compartida/enlazada y a los proveedores (RDAP), para numeración consistente. Excluye
        typosquatting (se muestra). Devuelve self."""
        domains: set[str] = set()
        orgs: set[str] = set()
        for f in findings:
            fp = f.fingerprint or ""
            cat = getattr(f, "category", "")
            src = getattr(f, "source", "")
            if fp.startswith("brand|typosquat") or cat == "brand":
                continue
            if any(fp.startswith(p) for p in _SHARED_PREFIXES) or src == "reverse_ip":
                blob = (f.title or "") + " " + (f.evidence or "")
                for tok in _DOMAIN_RE.findall(blob):
                    t = tok.lower().rstrip(".")
                    if not self.is_own(t):
                        domains.add(t)
            if src == "ip_intel":
                for line in (f.evidence or "").splitlines():
                    if line.startswith(("Dueno:", "Dueño:")):
                        org = line.split(":", 1)[1].strip()
                        if org and not self.is_own(org):
                            orgs.add(org.lower())
        for k in sorted(domains) + sorted(orgs):
            self._assign(k)
        return self
