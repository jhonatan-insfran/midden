"""Tests del LOTE masivo persistente y reanudable (app/core/scanner).

Sin pytest: corre con `python tests/test_batch_resume.py`. Usa una BD temporal
(no toca data/recon.db) y un run_scan FAKE (sin red). Verifica:
  - run_batch commitea cada target a 'hecho' SOLO cuando su scan cerró 'done'
    (commit POR-TARGET: los rápidos quedan 'hecho' mientras uno lento sigue).
  - mark_interrupted_scans NO toca los scans de un lote (los maneja el resume).
  - reconcile_interrupted_batches deja el lote 'interrumpido' y su cola lista.
  - resume_batch re-corre SOLO lo no-hecho; los 'hecho' no se re-escanean.
"""
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEST_DB = "data/test_batch_tmp.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///./{_TEST_DB}"

from sqlalchemy import select  # noqa: E402

from app.core import scanner  # noqa: E402
from storage.database import get_session, init_db  # noqa: E402
from storage.models import Client, Domain, Scan, ScanBatch, ScanBatchItem  # noqa: E402


async def _make_batch(domains: list[str]) -> tuple[str, dict[str, int]]:
    """Crea un lote 'corriendo' con un item 'pendiente' (+ scan queued) por dominio.
    Devuelve (batch_id, {domain: item_id})."""
    async with get_session() as session:
        c = Client(name=f"Batch {uuid.uuid4().hex[:6]}")
        session.add(c)
        await session.flush()
        batch_id = str(uuid.uuid4())
        session.add(ScanBatch(id=batch_id, kind="bulk", status="corriendo", total=len(domains)))
        item_ids: dict[str, int] = {}
        for pos, name in enumerate(domains):
            d = Domain(client_id=c.id, domain=name, target_type="domain")
            session.add(d)
            await session.flush()
            sid = str(uuid.uuid4())
            session.add(Scan(id=sid, domain_id=d.id, mode="passive", status="queued", batch_id=batch_id))
            it = ScanBatchItem(batch_id=batch_id, domain_id=d.id, target=name,
                               scan_id=sid, state="pendiente", position=pos)
            session.add(it)
            await session.flush()
            item_ids[name] = it.id
    return batch_id, item_ids


async def _item(item_id: int) -> ScanBatchItem:
    async with get_session() as session:
        return await session.get(ScanBatchItem, item_id)


async def _scan_status(scan_id: str) -> str | None:
    async with get_session() as session:
        s = await session.get(Scan, scan_id)
        return s.status if s else None


def _fake_done(scan_id, domain_id, domain, collectors, **kw):
    async def _run():
        async with get_session() as session:
            s = await session.get(Scan, scan_id)
            s.status = "done"
            s.total_findings = 3
    return _run()


async def _wait_until(cond, timeout=8.0):
    import time
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if await cond():
            return True
        await asyncio.sleep(0.05)
    return False


async def _test_run_batch_all_done() -> None:
    batch_id, items = await _make_batch(["a.com.py", "b.com.py"])
    scanner.run_scan = _fake_done  # type: ignore[assignment]
    await scanner.run_batch(batch_id)
    for name, iid in items.items():
        it = await _item(iid)
        assert it.state == "hecho", (name, it.state)
        assert await _scan_status(it.scan_id) == "done", name
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        assert b.status == "hecho", b.status
        assert b.done == 2 and b.error == 0, (b.done, b.error)
    print("  ok  test_run_batch_all_done (2/2 hechos, lote hecho)")


async def _test_per_target_commit() -> None:
    batch_id, items = await _make_batch(["fast1.com.py", "fast2.com.py", "slow.com.py"])
    gate = asyncio.Event()

    def fake(scan_id, domain_id, domain, collectors, **kw):
        async def _run():
            if domain == "slow.com.py":
                await gate.wait()          # se queda 'corriendo' hasta que lo soltemos
            async with get_session() as session:
                s = await session.get(Scan, scan_id)
                s.status = "done"
        return _run()

    scanner.run_scan = fake  # type: ignore[assignment]
    task = asyncio.create_task(scanner.run_batch(batch_id))

    # Los rápidos deben quedar 'hecho' MIENTRAS el lento sigue 'corriendo' (commit por-target).
    ok = await _wait_until(lambda: _both_fast_done(items))
    assert ok, "los targets rápidos no se commitearon mientras el lento corría"
    slow = await _item(items["slow.com.py"])
    assert slow.state == "corriendo", slow.state
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        assert b.status != "hecho", "el lote no debe estar 'hecho' con un target aún corriendo"

    gate.set()
    await asyncio.wait_for(task, timeout=10)
    assert (await _item(items["slow.com.py"])).state == "hecho"
    print("  ok  test_per_target_commit (rápidos 'hecho' mientras el lento seguía)")


async def _both_fast_done(items) -> bool:
    a = await _item(items["fast1.com.py"])
    b = await _item(items["fast2.com.py"])
    return a.state == "hecho" and b.state == "hecho"


async def _test_mark_interrupted_excludes_batch() -> None:
    # Un scan SUELTO (sin lote) y uno DE LOTE, ambos 'queued'.
    async with get_session() as session:
        c = Client(name="Solo"); session.add(c); await session.flush()
        d = Domain(client_id=c.id, domain="solo.com.py", target_type="domain"); session.add(d); await session.flush()
        loose = str(uuid.uuid4())
        session.add(Scan(id=loose, domain_id=d.id, mode="passive", status="queued"))
    batch_id, items = await _make_batch(["lote.com.py"])
    batch_scan = (await _item(items["lote.com.py"])).scan_id

    await scanner.mark_interrupted_scans()
    assert await _scan_status(loose) == "interrumpido", "el scan suelto debe quedar interrumpido"
    assert await _scan_status(batch_scan) == "queued", "el scan de lote NO debe tocarse aquí"
    print("  ok  test_mark_interrupted_excludes_batch")


async def _test_crash_reconcile_resume() -> None:
    batch_id, items = await _make_batch(["d1.com.py", "d2.com.py", "d3.com.py", "d4.com.py"])
    # Simular CRASH a mitad: d1,d2 ya 'hecho' (scan done); d3,d4 en vuelo (corriendo, scan running).
    async with get_session() as session:
        for name in ("d1.com.py", "d2.com.py"):
            it = await session.get(ScanBatchItem, items[name])
            it.state = "hecho"
            s = await session.get(Scan, it.scan_id); s.status = "done"
        for name in ("d3.com.py", "d4.com.py"):
            it = await session.get(ScanBatchItem, items[name])
            it.state = "corriendo"
            s = await session.get(Scan, it.scan_id); s.status = "running"
    done_scan_ids = {n: (await _item(items[n])).scan_id for n in ("d1.com.py", "d2.com.py")}

    # 1) Al reiniciar: reconciliar. d3/d4 -> interrumpido; sus scans -> interrumpido; lote interrumpido.
    await scanner.reconcile_interrupted_batches()
    for name in ("d3.com.py", "d4.com.py"):
        it = await _item(items[name])
        assert it.state == "interrumpido", (name, it.state)
        assert await _scan_status(it.scan_id) == "interrumpido", name
    for name in ("d1.com.py", "d2.com.py"):
        assert (await _item(items[name])).state == "hecho", name
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        assert b.status == "interrumpido", b.status

    # 2) Reanudar: re-corre SOLO d3/d4; d1/d2 intactos (no se re-escanean).
    scanner.run_scan = _fake_done  # type: ignore[assignment]
    await scanner.resume_batch(batch_id)
    await asyncio.gather(*list(scanner._BG_TASKS), return_exceptions=True)

    for name in ("d3.com.py", "d4.com.py"):
        it = await _item(items[name])
        assert it.state == "hecho", (name, it.state)
        assert await _scan_status(it.scan_id) == "done", name
    # Los ya-hechos NO cambiaron de scan (no se re-escanearon).
    for name, sid in done_scan_ids.items():
        it = await _item(items[name])
        assert it.scan_id == sid, f"{name} fue re-escaneado (no debía)"
        assert it.state == "hecho"
    async with get_session() as session:
        b = await session.get(ScanBatch, batch_id)
        assert b.status == "hecho", b.status
        assert b.done == 4, b.done
    print("  ok  test_crash_reconcile_resume (resume solo lo no-hecho; hechos intactos)")


async def main() -> None:
    try:
        await init_db()
        await _test_run_batch_all_done()
        await _test_per_target_commit()
        await _test_mark_interrupted_excludes_batch()
        await _test_crash_reconcile_resume()
        print("\n4/4 tests OK")
    finally:
        from storage import database
        if database._engine is not None:
            await database._engine.dispose()
        try:
            os.remove(_TEST_DB)
        except OSError:
            pass


if __name__ == "__main__":
    asyncio.run(main())
