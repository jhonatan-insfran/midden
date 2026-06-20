"""FastAPI app — Web App de Reconocimiento Pasivo OSINT.

Monta los routers de la API, inicializa la BD al arrancar, y (en produccion)
sirve el build estatico del frontend React.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from app.api import clients, export, scans, secrets
from config import settings
from storage.database import checkpoint_wal, init_db

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

BASE_DIR = Path(__file__).parent.parent
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.ensure_dirs()
    await init_db()
    # Reconciliar scans que quedaron 'running' por un reinicio (tarea perdida).
    from app.core.scanner import (
        backfill_exposure_scores, backfill_reputation_findings, mark_interrupted_scans,
        reconcile_interrupted_batches, recompute_exposure_for_calibrated_findings,
    )
    # 1) Scans SUELTOS colgados -> 'interrumpido' (excluye los de lote).
    await mark_interrupted_scans()
    # 2) Lotes masivos a medias -> marcarlos 'interrumpido' y dejar su cola lista para
    #    REANUDAR (el usuario decide desde el banner; no se relanza solo).
    await reconcile_interrupted_batches()
    # Backfill del puntaje de exposición canónico para scans viejos sin él (idempotente):
    # así listas/tarjetas dejan de mostrar el puntaje viejo y reflejan el canónico.
    await backfill_exposure_scores(only_missing=True)
    # 3a) Re-renderizar reputación desde caché (conteo VT consistente con los nombres) antes de
    #     recomputar el puntaje, por si el re-render cambia alguna severidad.
    await backfill_reputation_findings()
    # 3b) Tras recalibrar (secretos por tipo + correo colapsado a la postura única + reputación),
    #     recalcular el puntaje de los dominios afectados para que no quede inflado/viejo.
    await recompute_exposure_for_calibrated_findings()
    yield
    # Cierre LIMPIO: checkpoint del WAL para dejar la DB consistente en disco (evita arrastrar un
    # -wal y reduce el riesgo de "malformed" ante un próximo cierre brusco).
    await checkpoint_wal()


app = FastAPI(
    title="Recon Pasivo OSINT",
    description="Reconocimiento pasivo para auditorias autorizadas. Solo fuentes publicas.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS para el dev server de Vite (localhost:5173)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(clients.router)
app.include_router(scans.router)
app.include_router(export.router)
# Tokens / API keys gestionables desde la UI (store local, fallback a .env)
app.include_router(secrets.router)


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "mode": "passive"}


# --- Servir el frontend compilado (produccion) ---
# En dev se usa el server de Vite; en prod, FastAPI sirve frontend/dist.
if FRONTEND_DIST.is_dir():
    app.mount(
        "/assets",
        StaticFiles(directory=FRONTEND_DIST / "assets"),
        name="assets",
    )

    @app.get("/{full_path:path}")
    async def spa_fallback(full_path: str) -> FileResponse:
        """Devuelve index.html para cualquier ruta no-API (SPA routing).

        `no-cache` (revalidar siempre) en el HTML: tras un rebuild, el bundle JS/CSS
        cambia de hash; si el navegador sirviera un index.html viejo cacheado, pediria
        un hash que ya no existe (404). El HTML es chico y debe revalidarse; los assets
        con hash en el nombre son inmutables y se cachean aparte (mount /assets)."""
        index = FRONTEND_DIST / "index.html"
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
