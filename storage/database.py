import logging
import shutil  # noqa: F401  (reservado para utilidades de backup futuras)
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from config import settings
from storage.models import Base

logger = logging.getLogger(__name__)

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _db_file_path() -> Path:
    """Ruta al archivo .db (deriva de database_url 'sqlite+aiosqlite:///...')."""
    raw = settings.database_url.replace("sqlite+aiosqlite:///", "").lstrip("./")
    return Path(raw)


def _get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        db_path = settings.database_url.replace(
            "sqlite+aiosqlite:///", ""
        ).lstrip("./")
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        _engine = create_async_engine(
            settings.database_url,
            echo=settings.log_level == "DEBUG",
            connect_args={"check_same_thread": False},
        )
        # PRAGMAs por conexión:
        #  - foreign_keys=ON: SQLite no respeta ON DELETE CASCADE si no se activa por conexión
        #    (sin esto, borrar un cliente dejaría dominios/scans/findings huérfanos).
        #  - journal_mode=WAL: lecturas concurrentes y MUCHO menor riesgo de corrupción ante un
        #    cierre brusco que el modo rollback (el WAL se reaplica al reabrir). Persistente.
        #  - synchronous=NORMAL: durable con WAL (a prueba de crash de la app), y rápido.
        #  - busy_timeout: espera un lock momentáneo en vez de fallar (evita errores bajo carga).
        @event.listens_for(_engine.sync_engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _rec):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA busy_timeout=8000")
            cur.close()

    return _engine


def _prune_backups(backups_dir: Path, keep: int) -> None:
    files = sorted(backups_dir.glob("recon-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in files[max(keep, 1):]:
        try:
            old.unlink()
        except OSError:
            pass


def backup_database(reason: str = "batch") -> Path | None:
    """Backup ONLINE y CONSISTENTE de recon.db -> data/backups/recon-YYYYMMDD-HHMMSS.db usando la
    API de backup de SQLite (copia páginas de forma consistente aunque haya conexiones abiertas; NO
    es un copy de archivo a medio escribir). Conserva los últimos settings.db_backup_keep. Pensado
    para correr ANTES de un batch grande. Best-effort: nunca lanza (un fallo de backup no frena el batch)."""
    try:
        src = _db_file_path()
        if not src.exists():
            return None
        backups_dir = src.parent / "backups"
        backups_dir.mkdir(parents=True, exist_ok=True)
        dest = backups_dir / f"recon-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db"
        s = sqlite3.connect(str(src))
        d = sqlite3.connect(str(dest))
        try:
            with d:
                s.backup(d)            # online backup API (consistente)
        finally:
            s.close()
            d.close()
        _prune_backups(backups_dir, settings.db_backup_keep)
        logger.info("Backup de recon.db creado (%s): %s", reason, dest.name)
        return dest
    except Exception:
        logger.exception("backup_database falló (%s) — se continúa sin backup", reason)
        return None


async def checkpoint_wal() -> None:
    """Checkpoint TRUNCATE del WAL al cerrar la app: vuelca el -wal al archivo principal y lo
    trunca, dejando la DB consistente en disco (un cierre limpio evita arrastrar un -wal grande).
    Best-effort."""
    try:
        engine = _get_engine()
        async with engine.begin() as conn:
            await conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
        logger.info("WAL checkpoint(TRUNCATE) al cerrar.")
    except Exception:
        logger.exception("checkpoint_wal falló")


def _get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            _get_engine(), expire_on_commit=False, class_=AsyncSession
        )
    return _session_factory


async def init_db() -> None:
    """Crea las tablas si no existen. El esquema OSINT es nuevo, asi que
    create_all alcanza — no hay migraciones legacy que aplicar."""
    engine = _get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    factory = _get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
