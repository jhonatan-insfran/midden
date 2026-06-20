"""Reconciliación de la POSTURA DE CORREO (app/core/diff.update_finding_states).

Sin pytest: `python tests/test_email_posture_reconcile.py`. BD temporal. Verifica que una
fuente HOLÍSTICA (email_security) que re-corre OK SUPERSEDE sus hallazgos viejos del mismo
dominio (los granulares DMARC/SPF quedan RESUELTOS) AUN en un escaneo PARCIAL — mientras que
un hallazgo de otra fuente (no holística) sigue respetando el gate de parcial (queda
'unverified', no se resuelve). Y que si email_security NO corre OK, los viejos se conservan.
"""
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEST_DB = "data/test_email_reconcile_tmp.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///./{_TEST_DB}"

from app.collectors.base import FindingData  # noqa: E402
from app.core.diff import apply_findings, scan_is_partial, update_finding_states  # noqa: E402
from storage.database import get_session, init_db  # noqa: E402
from storage.models import Client, CollectorRun, Domain, Finding, Scan  # noqa: E402


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None)


async def _make_domain(name: str) -> int:
    async with get_session() as session:
        c = Client(name=f"C-{uuid.uuid4().hex[:5]}")
        session.add(c); await session.flush()
        d = Domain(client_id=c.id, domain=name, target_type="domain")
        session.add(d); await session.flush()
        return d.id


async def _add_stale(domain_id: int, fp: str, source: str, sev: str, category: str):
    async with get_session() as session:
        session.add(Finding(domain_id=domain_id, fingerprint=fp, category=category,
                            severity=sev, title=f"stale {fp}", source=source,
                            state="active", first_seen=_now(), last_seen=_now(), status="existing"))


async def _new_scan(domain_id: int, collector_runs: dict[str, str]) -> str:
    sid = str(uuid.uuid4())
    async with get_session() as session:
        session.add(Scan(id=sid, domain_id=domain_id, mode="passive", status="running"))
        await session.flush()
        for col, st in collector_runs.items():
            session.add(CollectorRun(scan_id=sid, collector=col, status=st, started_at=_now()))
    return sid


async def _state(fp: str) -> str:
    async with get_session() as session:
        return (await session.execute(
            __import__("sqlalchemy").select(Finding.state).where(Finding.fingerprint == fp)
        )).scalar()


async def _test_supersede_in_partial_scan() -> None:
    d = await _make_domain("ejemplo.com.py")
    # Hallazgos viejos granulares de email (fuente email_security) + uno NO-email de otra fuente.
    await _add_stale(d, "email|dmarc|ejemplo.com.py", "email_security", "high", "email")
    await _add_stale(d, "email|spf|ejemplo.com.py", "email_security", "medium", "email")
    await _add_stale(d, "dns|caa|ejemplo.com.py", "dns_hardening", "low", "dns")

    # Escaneo NUEVO: email_security OK, dns_hardening OK, pero crt_sh ERROR -> PARCIAL.
    sid = await _new_scan(d, {"email_security": "ok", "dns_hardening": "ok", "crt_sh": "error"})
    # El colector nuevo emite SOLO la postura.
    await apply_findings(d, sid, [FindingData(
        category="email", source="email_security", severity="high",
        title="Correo suplantable — DMARC ausente", fingerprint="email|posture|ejemplo.com.py",
        description="x", evidence="x", recommendation="x")])

    partial = await scan_is_partial(sid)
    assert partial is True, "el scan debe ser PARCIAL (crt_sh error)"
    await update_finding_states(d, sid, partial)

    assert await _state("email|posture|ejemplo.com.py") == "active", "la postura nueva queda activa"
    assert await _state("email|dmarc|ejemplo.com.py") == "resolved", "DMARC viejo SUPERSEDED -> resolved"
    assert await _state("email|spf|ejemplo.com.py") == "resolved", "SPF viejo SUPERSEDED -> resolved"
    # SEGURIDAD: la fuente NO holística respeta el gate de parcial -> sigue 'unverified'.
    assert await _state("dns|caa|ejemplo.com.py") == "unverified", "dns (no holístico) NO se resuelve en parcial"
    print("  ok  supersede en scan PARCIAL (email resuelto; dns intacto)")


async def _test_no_supersede_when_source_failed() -> None:
    d = await _make_domain("otro.com.py")
    await _add_stale(d, "email|dmarc|otro.com.py", "email_security", "high", "email")
    # email_security FALLA este scan (no corre OK) -> no puede superseder.
    sid = await _new_scan(d, {"email_security": "error", "crt_sh": "ok"})
    partial = await scan_is_partial(sid)
    assert partial is False, "crt_sh ok -> no parcial"
    await update_finding_states(d, sid, partial)
    assert await _state("email|dmarc|otro.com.py") == "unverified", \
        "si email_security no corre OK, el viejo se CONSERVA (no se resuelve)"
    print("  ok  sin supersesión si la fuente falló (se conserva)")


async def main() -> None:
    try:
        await init_db()
        await _test_supersede_in_partial_scan()
        await _test_no_supersede_when_source_failed()
        print("\n2/2 tests OK")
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
