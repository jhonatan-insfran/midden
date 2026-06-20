"""GrayhatWarfare — buckets públicos S3/Azure/GCS expuestos a nombre de la org/dominio.

PASIVO y de ÍNDICE: consulta la base de GrayhatWarfare (que YA indexó buckets públicos de
internet). NUNCA accede, lista ni descarga el contenido del bucket: reporta SOLO la EXPOSICIÓN
(nombre, tipo, cantidad de archivos) tomada del índice. Requiere API key (free tier) del gestor
de tokens; sin key se auto-desactiva. Cachea y, si la API falla, hace carry-forward (no rompe el
scan ni borra hallazgos previos).
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData, SourceUnavailableError
from app.core.domain_utils import registrable_domain

BUCKETS_URL = "https://buckets.grayhatwarfare.com/api/v2/buckets"
MAX_BUCKETS = 30


def _org_keyword(domain: str) -> str:
    """Etiqueta registrable de la org (techenterprise.com.py -> 'techenterprise')."""
    apex = registrable_domain(domain) or domain
    return (apex.split(".")[0] if "." in apex else apex).strip().lower()


def _parse(data: dict | None, keyword: str) -> list[dict]:
    """Buckets cuyo NOMBRE contiene la etiqueta de la org (filtra ruido del keyword search)."""
    if not isinstance(data, dict):
        return []
    items = data.get("buckets") or data.get("results") or []
    kw = keyword.lower()
    out: list[dict] = []
    seen: set[str] = set()
    for it in items:
        if not isinstance(it, dict):
            continue
        name = (it.get("bucket") or it.get("name") or "").strip()
        if not name or name in seen or kw not in name.lower():
            continue
        seen.add(name)
        out.append({
            "bucket": name,
            "type": str(it.get("type") or it.get("container") or "bucket").lower(),
            "files": int(it.get("fileCount") or it.get("files") or it.get("num_files") or 0),
        })
    return out


class GrayhatBucketsCollector(BaseCollector):
    name = "grayhat_buckets"
    category = "exposure"
    classification = "passive"
    requires_key = "grayhatwarfare_api_key"
    rate_limit_seconds = 2.0
    request_timeout = 25.0
    descripcion = ("Busca buckets públicos S3/Azure/GCS con nombre relacionado al objetivo en el "
                   "índice de GrayhatWarfare (free tier). Reporta SOLO la exposición (nombre/tipo/"
                   "cantidad de archivos); NUNCA accede, lista ni descarga el contenido.")
    como_funciona = ("Consulta la API de GrayhatWarfare por la etiqueta de la org y filtra los buckets "
                     "cuyo nombre la contiene. 100% índice: no se toca el bucket ni el objetivo.")

    @classmethod
    def is_available(cls) -> bool:
        from app.core.secrets_store import resolve
        return bool(resolve("grayhatwarfare_api_key"))

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        from app.core.secrets_store import resolve
        key = resolve("grayhatwarfare_api_key")
        if not key:
            self._log.info("grayhat_buckets: sin API key — colector omitido.")
            return []
        keyword = _org_keyword(domain)
        try:
            data = await self.get(client, BUCKETS_URL,
                                   params={"keywords": keyword, "limit": MAX_BUCKETS},
                                   headers={"Authorization": f"Bearer {key}"}, expect="json")
        except Exception as exc:
            raise SourceUnavailableError(f"grayhat_buckets: API falló ({exc}) — carry-forward")

        findings: list[FindingData] = []
        for b in _parse(data, keyword)[:MAX_BUCKETS]:
            files = b["files"]
            sev = "high" if files >= 1000 else "medium" if files >= 1 else "info"
            findings.append(FindingData(
                category="exposure",
                source=self.name,
                severity=sev,
                title=f"Bucket público {b['type'].upper()} expuesto: {b['bucket']} ({files} archivo(s))",
                description=(
                    "Un bucket de almacenamiento en la nube con nombre relacionado al objetivo figura "
                    "como PÚBLICO en el índice de GrayhatWarfare, con archivos accesibles. NO se accedió, "
                    "listó ni descargó su contenido: solo se reporta la EXPOSICIÓN del índice. Confirmar "
                    "la titularidad y, si es del objetivo, restringir el acceso público."
                ),
                evidence=f"{b['type']} bucket: {b['bucket']} · {files} archivo(s) (índice GrayhatWarfare)",
                recommendation=(
                    "Confirmar si el bucket es del objetivo; de serlo, quitar el acceso público / revisar "
                    "las ACLs y rotar lo que hubiera quedado expuesto. NO se accede al contenido (sería "
                    "tocar el sistema)."
                ),
                fingerprint=f"exposure|bucket|{b['bucket']}",
            ))
        self._log.info("grayhat_buckets: %d bucket(s) (kw=%s) en %s", len(findings), keyword, domain)
        return findings
