"""Tests de deduplicación de dominios (app/core/dedup.py).

Sin pytest: corre con `python tests/test_dedup.py`. Usa una BD temporal. Cubre:
  - find_existing_domain (prevención): encuentra el dominio normalizado.
  - find_duplicate_groups: agrupa por forma normalizada (incluye www. vs apex).
  - merge_domains: mueve scans/findings/entities sin perder datos; fusiona findings que
    chocan por fingerprint; une las notas del cliente vacío; borra el dup.
"""
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TEST_DB = "data/test_dedup_tmp.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///./{_TEST_DB}"

from datetime import datetime, timedelta  # noqa: E402

from sqlalchemy import func, select  # noqa: E402

from app.core.dedup import (  # noqa: E402
    find_duplicate_groups, find_existing_domain, merge_all_duplicates, merge_domains,
)
from storage.database import get_session  # noqa: E402
from storage.models import (  # noqa: E402
    Client, Domain, Entity, Finding, Scan, ScanFinding,
)

_T0 = datetime(2026, 1, 1, 12, 0, 0)


async def _client(s, name, created, notes=None):
    c = Client(name=name, notes=notes, created_at=created)
    s.add(c); await s.flush()
    return c


async def _domain(s, client_id, dom, created):
    d = Domain(client_id=client_id, domain=dom, target_type="domain", created_at=created)
    s.add(d); await s.flush()
    return d


async def _scan_with_finding(s, domain_id, fp, sev="medium"):
    sc = Scan(id=str(uuid.uuid4()), domain_id=domain_id, mode="passive", status="done")
    s.add(sc); await s.flush()
    f = Finding(domain_id=domain_id, last_scan_id=sc.id, fingerprint=fp, category="exposure",
                severity=sev, title=fp, source="t", status="new")
    s.add(f); await s.flush()
    s.add(ScanFinding(scan_id=sc.id, finding_id=f.id, status="new"))
    s.add(Entity(scan_id=sc.id, type="domain", value=fp))
    await s.flush()
    return sc, f


async def _setup():
    from storage.database import init_db
    await init_db()


async def _counts(domain_id):
    async with get_session() as s:
        scans = (await s.execute(select(func.count()).select_from(Scan).where(Scan.domain_id == domain_id))).scalar()
        finds = (await s.execute(select(func.count()).select_from(Finding).where(Finding.domain_id == domain_id))).scalar()
        return scans, finds


async def test_find_existing():
    await _setup()
    async with get_session() as s:
        c = await _client(s, "Acme", _T0)
        await _domain(s, c.id, "acme.com.py", _T0)
    async with get_session() as s:
        # mismo dominio normalizado -> lo encuentra
        e = await find_existing_domain(s, "acme.com.py")
        assert e is not None and e.domain == "acme.com.py"
        # otro dominio -> None
        assert await find_existing_domain(s, "otro.com.py") is None
    print("  ok  find_existing_domain (prevención)")


async def test_merge_same_client_www():
    """www.x y x bajo el MISMO cliente -> fusión a uno (el más viejo), sin perder datos."""
    await _setup()
    async with get_session() as s:
        c = await _client(s, "Acme", _T0)
        canon = await _domain(s, c.id, "acme.com.py", _T0)                       # más viejo
        dup = await _domain(s, c.id, "www.acme.com.py", _T0 + timedelta(days=1))  # duplicado
        await _scan_with_finding(s, canon.id, "fp-A")
        await _scan_with_finding(s, dup.id, "fp-B")            # finding único
        await _scan_with_finding(s, dup.id, "fp-A")            # CHOCA con el del canónico
        canon_id, dup_id = canon.id, dup.id

    async with get_session() as s:
        res = await merge_domains(s, canon_id, dup_id)
        assert res["client_removed"] is False   # mismo cliente, no se borra

    cs, cf = await _counts(canon_id)
    ds, df = await _counts(dup_id)
    # canónico: 3 scans (1 propio + 2 del dup); findings = fp-A (fusionado) + fp-B = 2
    assert cs == 3, f"scans canónico {cs}"
    assert cf == 2, f"findings canónico {cf} (esperado 2: fp-A fusionado + fp-B)"
    assert ds == 0 and df == 0, "el dup quedó vacío"
    async with get_session() as s:
        assert await s.get(Domain, dup_id) is None, "el dominio dup se borró"
        # las entities del dup siguen vivas (colgaban de sus scans, ahora del canónico)
        ents = (await s.execute(select(func.count()).select_from(Entity))).scalar()
        assert ents == 3, f"entities totales {ents}"
    print("  ok  merge_domains (mismo cliente: scans+entities movidos, finding fusionado)")


async def test_merge_across_clients_empties_client():
    """x bajo cliente A (viejo) y cliente B (nuevo, solo ese dominio) -> fusión a A;
    B queda vacío -> se unen sus notas al canónico y se borra."""
    await _setup()
    async with get_session() as s:
        a = await _client(s, "Acme Canónico", _T0)
        b = await _client(s, "Acme Dup", _T0 + timedelta(days=1), notes="contacto: juan@acme")
        da = await _domain(s, a.id, "acme.com.py", _T0)
        db = await _domain(s, b.id, "acme.com.py", _T0 + timedelta(days=1))
        await _scan_with_finding(s, da.id, "fp-A")
        await _scan_with_finding(s, db.id, "fp-Z")
        a_id, b_id, da_id, db_id = a.id, b.id, da.id, db.id

    async with get_session() as s:
        res = await merge_domains(s, da_id, db_id)
        assert res["client_removed"] is True

    async with get_session() as s:
        assert await s.get(Client, b_id) is None, "cliente dup borrado"
        a = await s.get(Client, a_id)
        assert a.notes and "juan@acme" in a.notes, "se unieron las notas del cliente vacío"
        assert await s.get(Domain, db_id) is None
    cs, cf = await _counts(da_id)
    assert cs == 2 and cf == 2, f"canónico scans={cs} finds={cf}"
    print("  ok  merge_domains (cross-cliente: notas unidas, cliente vacío borrado)")


async def test_duplicate_groups_and_merge_all():
    await _setup()
    async with get_session() as s:
        # grupo 1: duplicado (acme apex + www en distintos clientes) -> fusionable
        c1 = await _client(s, "Acme", _T0)
        c2 = await _client(s, "Acme2", _T0 + timedelta(days=2))
        await _domain(s, c1.id, "acme.com.py", _T0)
        await _domain(s, c2.id, "www.acme.com.py", _T0 + timedelta(days=2))
        # grupo 2: mismo dominio en dos clientes -> fusionable
        c3 = await _client(s, "Beta", _T0)
        c4 = await _client(s, "Beta 2", _T0 + timedelta(days=1))
        await _domain(s, c3.id, "beta.com.py", _T0)
        await _domain(s, c4.id, "beta.com.py", _T0 + timedelta(days=1))
        # único (no duplicado)
        c5 = await _client(s, "Solo", _T0)
        await _domain(s, c5.id, "solo.com.py", _T0)

    async with get_session() as s:
        groups = await find_duplicate_groups(s)
    by_norm = {g["normalized"]: g for g in groups}
    assert "acme.com.py" in by_norm and "beta.com.py" in by_norm
    assert "solo.com.py" not in by_norm, "los únicos no aparecen"
    # un solo canónico por grupo (el más viejo)
    assert sum(1 for m in by_norm["acme.com.py"]["members"] if m["is_canonical"]) == 1

    async with get_session() as s:
        summary = await merge_all_duplicates(s)
    # acme y beta se fusionan (1 dominio cada uno)
    assert summary["domains_merged"] == 2, summary
    async with get_session() as s:
        beta = (await s.execute(select(func.count()).select_from(Domain).where(Domain.domain == "beta.com.py"))).scalar()
        assert beta == 1, "beta quedó unificado"
        acme = (await s.execute(select(func.count()).select_from(Domain).where(Domain.domain.like("%acme.com.py")))).scalar()
        assert acme == 1, "acme quedó unificado"
    print("  ok  find_duplicate_groups + merge_all (fusión flat)")


async def main():
    tests = [test_find_existing, test_merge_same_client_www,
             test_merge_across_clients_empties_client,
             test_duplicate_groups_and_merge_all]
    failed = 0
    for t in tests:
        try:
            await t()
        except AssertionError as e:
            failed += 1; print(f"FAIL  {t.__name__}: {e}")
        except Exception as e:
            failed += 1; print(f"ERROR {t.__name__}: {type(e).__name__}: {e}")
        finally:
            await _dispose()
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


async def _dispose():
    from storage import database
    if database._engine is not None:
        await database._engine.dispose()
        database._engine = None
        database._session_factory = None
    try:
        os.unlink(_TEST_DB)
    except OSError:
        pass


if __name__ == "__main__":
    asyncio.run(main())
