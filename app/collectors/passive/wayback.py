"""Wayback Machine (CDX API) — INVENTARIO de URLs/rutas históricas indexadas.

Este collector es solo INVENTARIO histórico (severidad info): lista qué rutas del
dominio quedaron archivadas en Wayback, con el link al SNAPSHOT (lo que de verdad se
archivó). No afirma exposición activa ni infla el conteo: la detección de archivos
SENSIBLES y su verificación de liveness vive en wayback_sensitive.py (preciso, con
chequeo de si sigue accesible hoy).

Filtra el RUIDO (ads.txt, /.well-known/* estándar, assets estáticos, links con UTM,
URLs malformadas del CDX) para que el inventario sean rutas reales, no basura.
"""
from __future__ import annotations

import httpx

from app.collectors.base import BaseCollector, FindingData
from app.collectors.passive._wayback_common import is_noise, snapshot_url

MAX_URLS = 300


class WaybackCollector(BaseCollector):
    name = "wayback"
    category = "archive"
    # archive.org tira 503/timeout transitorios seguido: reintentar con paciencia
    # (el helper get() ya reintenta 5xx). Lo cubren parcialmente otras fuentes.
    max_retries = 8
    retry_backoff_start = 3.0
    retry_backoff_cap = 20.0
    request_timeout = 30.0

    async def collect(self, domain: str, client: httpx.AsyncClient) -> list[FindingData]:
        url = "http://web.archive.org/cdx/search/cdx"
        params = {
            "url": f"*.{domain}/*",
            "output": "json",
            "collapse": "urlkey",
            "fl": "original,timestamp",   # timestamp -> link al snapshot
            "limit": str(MAX_URLS),
        }
        data = await self.get(client, url, params=params, expect="json")
        if not isinstance(data, list) or len(data) < 2:
            return []

        # data[0] es el header ['original','timestamp']; el resto son filas
        seen: set[str] = set()
        findings: list[FindingData] = []
        for row in data[1:]:
            original = row[0] if row else ""
            timestamp = row[1] if (row and len(row) > 1) else ""
            if not original or original in seen:
                continue
            seen.add(original)
            # Filtro de ruido: archivos estándar, assets, tracking, malformadas
            if is_noise(original):
                continue

            snap = snapshot_url(timestamp, original)
            findings.append(FindingData(
                category="archive", source=self.name, severity="info",
                title=original[:120],
                description=(
                    "Ruta histórica del dominio indexada en Wayback Machine. Inventario: "
                    "no implica que siga accesible hoy ni que sea sensible."
                ),
                evidence=f"URL histórica: {original}\nSnapshot (lo archivado): {snap}",
                recommendation=None,
                fingerprint=f"archive|{original.lower()}",
            ))
        return findings
