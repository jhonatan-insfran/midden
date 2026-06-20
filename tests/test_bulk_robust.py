"""Tests de robustez del escaneo masivo (app/core/scanner.run_bulk).

Sin dependencia de pytest: corre directo con `python tests/test_bulk_robust.py`.
Usa una BD temporal (no toca data/recon.db). Verifica que cada target corre
AISLADO: uno que falla y uno que se cuelga NO arrastran al lote — terminan en
'error' (con motivo visible) y los demas en 'done'. Tambien cubre la
reconciliacion de scans 'queued' al reiniciar (mark_interrupted_scans).
"""
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# BD temporal ANTES de importar config/storage (pydantic-settings lee el env)
_TEST_DB = "data/test_bulk_tmp.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///./{_TEST_DB}"

from sqlalchemy import select  # noqa: E402

from app.core import scanner  # noqa: E402
from storage.database import get_session, init_db  # noqa: E402
from storage.models import Client, Domain, Scan  # noqa: E402


async def _setup() -> list[tuple[str, int, str]]:
    await init_db()
    async with get_session() as session:
        c = Client(name="Test Bulk")
        session.add(c)
        await session.flush()
        jobs = []
        for name in ("ok.com.py", "falla.com.py", "cuelga.com.py"):
            d = Domain(client_id=c.id, domain=name, target_type="domain")
            session.add(d)
            await session.flush()
            s = Scan(id=str(uuid.uuid4()), domain_id=d.id, mode="passive", status="queued")
            session.add(s)
            await session.flush()
            jobs.append((s.id, d.id, name))
    return jobs


async def _fake_run_scan(scan_id: str, domain_id: int, domain: str,
                         collectors, **kw) -> None:
    """Simula los 3 destinos: completa, explota ANTES de su try interno, o se cuelga."""
    if domain == "ok.com.py":
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            s.status = "done"
            s.total_findings = 7
        return
    if domain == "falla.com.py":
        raise RuntimeError("boom simulado fuera del try interno")
    await asyncio.sleep(999)   # cuelga.com.py: nunca termina solo


async def _statuses(scan_ids: list[str]) -> dict[str, tuple[str, str | None]]:
    async with get_session() as session:
        rows = (await session.execute(
            select(Scan).where(Scan.id.in_(scan_ids))
        )).scalars().all()
        return {s.id: (s.status, s.error_summary) for s in rows}


async def _test_isolation_and_timeout() -> None:
    jobs = await _setup()
    scanner.run_scan = _fake_run_scan          # type: ignore[assignment]
    scanner.BULK_JOB_TIMEOUT = 2               # el colgado se aborta en 2s

    # El lote completo debe terminar SOLO (sin quedar colgado): tope duro de 15s
    await asyncio.wait_for(scanner.run_bulk(jobs, []), timeout=15)

    st = await _statuses([j[0] for j in jobs])
    by_dom = {dom: st[sid] for sid, _, dom in jobs}

    assert by_dom["ok.com.py"][0] == "done", by_dom
    assert by_dom["falla.com.py"][0] == "error", by_dom
    assert "boom simulado" in (by_dom["falla.com.py"][1] or ""), by_dom
    assert by_dom["cuelga.com.py"][0] == "error", by_dom
    assert "Timeout del lote" in (by_dom["cuelga.com.py"][1] or ""), by_dom
    print("  ok  test_isolation_and_timeout (1 done, 1 error visible, 1 timeout — nada colgado)")


async def _test_mark_interrupted_covers_queued() -> None:
    async with get_session() as session:
        d = (await session.execute(select(Domain))).scalars().first()
        s = Scan(id=str(uuid.uuid4()), domain_id=d.id, mode="passive", status="queued")
        session.add(s)
        await session.flush()
        sid = s.id
    n = await scanner.mark_interrupted_scans()
    assert n >= 1, n
    async with get_session() as session:
        s = await session.get(Scan, sid)
        # Un scan SUELTO colgado ahora se marca 'interrumpido' (no 'error'): distingue
        # un corte/reinicio (reanudable) de un fallo real de collector.
        assert s.status == "interrumpido", s.status
        assert "interrumpido" in (s.error_summary or "")
    print("  ok  test_mark_interrupted_covers_queued")


async def main() -> None:
    try:
        await _test_isolation_and_timeout()
        await _test_mark_interrupted_covers_queued()
        print("\n2/2 tests OK")
    finally:
        # liberar el engine para poder borrar el archivo en Windows
        from storage import database
        if database._engine is not None:
            await database._engine.dispose()
        try:
            os.unlink(_TEST_DB)
        except OSError:
            pass


if __name__ == "__main__":
    asyncio.run(main())
