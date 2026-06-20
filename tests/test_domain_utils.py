"""Tests de normalizacion de dominios (app/core/domain_utils.py).

Sin dependencia de pytest: corre directo con `python tests/test_domain_utils.py`.
Cubre: esquema/credenciales/puerto/path fuera, quitar www., reduccion al dominio
registrable con sufijos multinivel de PY, y los casos invalidos.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.domain_utils import (  # noqa: E402
    InvalidDomainError, looks_like_domain, normalize_domain, registrable_domain,
    strip_decoration,
)


def test_caso_del_spec():
    # El caso exacto reportado: URL con www. y path despues del .py
    assert normalize_domain("https://www.contapy.com.py/es/algo") == "contapy.com.py"
    assert normalize_domain("www.contapy.com.py/es") == "contapy.com.py"


def test_quita_esquema_credenciales_puerto_path_query():
    assert normalize_domain("http://user:pass@empresa.com.py:8080/path?q=1#frag") == "empresa.com.py"
    assert normalize_domain("https://EMPRESA.COM.PY/") == "empresa.com.py"
    assert normalize_domain("empresa.com.py:443") == "empresa.com.py"
    assert normalize_domain("empresa.com.py?utm=x") == "empresa.com.py"


def test_quita_www_solo_esa_etiqueta():
    assert normalize_domain("www.remax.com.py") == "remax.com.py"
    # "wwwempresa" no es la etiqueta www: no se toca
    assert normalize_domain("wwwempresa.com.py") == "wwwempresa.com.py"


def test_apex_con_sufijos_multinivel_py():
    # Bajo com.py/org.py/... el apex lleva 3 etiquetas
    assert normalize_domain("sub.empresa.com.py") == "empresa.com.py"
    assert normalize_domain("a.b.empresa.org.py") == "empresa.org.py"
    assert normalize_domain("presidencia.gov.py") == "presidencia.gov.py"
    assert normalize_domain("mail.presidencia.gov.py") == "presidencia.gov.py"
    assert normalize_domain("facultad.una.py") == "facultad.una.py"
    # TLD simple: apex de 2 etiquetas
    assert normalize_domain("sub.ejemplo.com") == "ejemplo.com"
    assert normalize_domain("ejemplo.com") == "ejemplo.com"
    # .py "plano" (sin segundo nivel publico): 2 etiquetas
    assert normalize_domain("www.empresa.py") == "empresa.py"


def test_registrable_domain_directo():
    assert registrable_domain("www.contapy.com.py") == "contapy.com.py"
    assert registrable_domain("x.y.z.ejemplo.com") == "ejemplo.com"
    assert registrable_domain("ejemplo.com") == "ejemplo.com"
    assert registrable_domain("com.py") == "com.py"   # sufijo pelado: queda (lo rechaza normalize)


def test_invalidos():
    for bad in ("", "   ", "sanatoriointernacional", "contacto.php", "https://", "www.com.py"):
        try:
            normalize_domain(bad)
            raise AssertionError(f"'{bad}' debio ser invalido")
        except InvalidDomainError:
            pass


def test_dedup_implicito():
    # Dos entradas distintas que normalizan igual (la dedup del bulk usa esto)
    a = normalize_domain("https://www.milfe.com.py/es/")
    b = normalize_domain("milfe.com.py")
    assert a == b == "milfe.com.py"


def test_strip_decoration():
    assert strip_decoration("https://user@host.com:443/x") == "host.com"


def test_looks_like_domain():
    assert looks_like_domain("empresa.com.py")
    assert not looks_like_domain("contacto.php")
    assert not looks_like_domain("empresa")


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
    print(f"\n{len(tests) - failed}/{len(tests)} tests OK")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
