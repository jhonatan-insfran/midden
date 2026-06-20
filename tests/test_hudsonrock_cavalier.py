"""Tests del collector HudsonRock Cavalier (infostealer). Sin pytest ni red:
`python tests/test_hudsonrock_cavalier.py`. Cubre el parser PURO (conteos + redacción de
hosts), la severidad por cantidad/recencia, el "sin resultados -> sin hallazgo" y que la
evidencia NO lleve credenciales en claro."""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.collectors.passive.hudsonrock_cavalier import (  # noqa: E402
    classify, parse_cavalier, _host,
)

NOW = 1_750_000_000   # epoch fijo para tests deterministas


def _iso(days_ago: int) -> str:
    dt = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc) - datetime.timedelta(days=days_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _report(employees=0, users=0, third_parties=0, last_emp_days=None, last_usr_days=None,
            emp_urls=None, usr_urls=None):
    return {
        "employees": employees, "users": users, "third_parties": third_parties,
        "total": employees + users,
        "last_employee_compromised": _iso(last_emp_days) if last_emp_days is not None else None,
        "last_user_compromised": _iso(last_usr_days) if last_usr_days is not None else None,
        "stealerFamilies": {"total": 9, "RedLine": 5, "Vidar": 4},
        "employeePasswords": {"has_stats": True, "totalPass": 10,
                              "too_weak": {"perc": 30.0}, "weak": {"perc": 20.0}},
        "data": {
            "employees_urls": [{"url": u, "type": "Employee", "occurrence": 1} for u in (emp_urls or [])],
            "clients_urls": [{"url": u, "type": "Client", "occurrence": 1} for u in (usr_urls or [])],
        },
    }


def test_host_redaction_strips_userinfo_path_query():
    assert _host("https://user:p4ss@sso.acme.com/login?token=abc") == "sso.acme.com"
    assert _host("http://mail.acme.com:8443/owa") == "mail.acme.com"
    assert _host("sso.acme.com/x") == "sso.acme.com"


def test_parse_counts_and_redacts_hosts():
    p = parse_cavalier(_report(employees=4, users=100, third_parties=2, last_emp_days=10,
                               emp_urls=["https://user:secret@sso.acme.com/a?x=1",
                                         "https://auth.acme.com/login"],
                               usr_urls=["https://www.acme.com/account"]))
    assert p["employees"] == 4 and p["users"] == 100 and p["third_parties"] == 2
    # Apps redactadas a HOST (sin esquema/userinfo/ruta/query)
    assert p["employee_apps"] == ["sso.acme.com", "auth.acme.com"]
    assert p["user_apps"] == ["www.acme.com"]
    assert "secret" not in str(p)            # la credencial embebida en la URL NO sobrevive
    assert p["families"] == ["RedLine", "Vidar"]


def test_parse_bad_response_is_none():
    assert parse_cavalier(None) is None
    assert parse_cavalier({"error": "rate limit"}) is None
    assert parse_cavalier({"foo": "bar"}) is None            # sin claves de conteo


def test_no_results_no_finding():
    p = parse_cavalier(_report(employees=0, users=0))
    assert classify("acme.com", p, NOW) is None


def test_employees_recent_high():
    p = parse_cavalier(_report(employees=1, last_emp_days=10))
    assert classify("acme.com", p, NOW).severity == "high"


def test_many_employees_high_even_if_old():
    p = parse_cavalier(_report(employees=5, last_emp_days=900))   # viejo pero >= _HIGH_EMPLOYEES
    assert classify("acme.com", p, NOW).severity == "high"


def test_few_old_employees_medium():
    p = parse_cavalier(_report(employees=1, last_emp_days=900))   # 1 empleado, no reciente
    assert classify("acme.com", p, NOW).severity == "medium"


def test_recent_users_medium():
    p = parse_cavalier(_report(users=3, last_usr_days=10))
    assert classify("acme.com", p, NOW).severity == "medium"


def test_few_old_users_low():
    p = parse_cavalier(_report(users=3, last_usr_days=900))
    assert classify("acme.com", p, NOW).severity == "low"


def test_finding_is_redaction_safe():
    p = parse_cavalier(_report(employees=2, users=10, last_emp_days=10,
                               emp_urls=["https://admin:hunter2@sso.acme.com/x"]))
    f = classify("acme.com", p, NOW)
    blob = f.title + "\n" + f.description + "\n" + f.evidence
    assert "hunter2" not in blob and "hunter2" not in str(f.sensitive)   # nunca la credencial
    assert "sso.acme.com" in f.evidence                                  # host redactado sí
    assert f.fingerprint == "exposure|infostealer|acme.com"
    assert f.source == "hudsonrock_cavalier" and f.category == "exposure"


def main():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ok  {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {name}: {e}")
        except Exception as e:
            failed += 1
            print(f"ERR   {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
