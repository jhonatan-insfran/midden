"""Guardia ANTI-RUIDO del detector de credenciales (app/collectors/passive/default_creds.py).

Sin pytest: `python tests/test_default_creds.py`.

El detector NO debe marcar TEXTO de interfaz / i18n (etiquetas, mensajes) como credencial.
Caso real (terresinmobiliaria.com.py/js/app.js): un catálogo de mensajes
  "messages":{"username":"(It must be an email address)"},"my_password":"My password",
  "new_password":"New password"
producía un HIGH "Par de credenciales expuesto" (usuario="(It must be…)", contraseña="New
password"). Son labels, no secretos. A la vez DEBE seguir marcando credenciales reales
hardcodeadas (tokens compactos sin espacios, p.ej. "S3cr3tP@ss") y los defaults conocidos.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.collectors.passive.default_creds import (  # noqa: E402
    _classify, _is_ui_label, _scan_kv_form,
)

# Muestra real (reducida) del catálogo i18n que disparaba el falso positivo.
TERRES_SAMPLE = (
    'var t={"messages":{"username":"(It must be an email address)"},'
    '"my_password":"My password","new_password":"New password",'
    '"new_user_email":{"confirm":"Confirm new email"}};'
)
# JS con una credencial REAL hardcodeada (token compacto, sin espacios).
REAL_CRED_SAMPLE = 'const cfg={"username":"deploybot","password":"S3cr3tP@ss"};'


def test_i18n_labels_not_flagged_as_pair():
    # El catálogo de mensajes NO debe producir ningún hallazgo de credencial.
    hits = _scan_kv_form(TERRES_SAMPLE, "https://x/js/app.js")
    assert hits == [], f"i18n marcado como credencial: {hits}"


def test_real_hardcoded_pair_still_flagged():
    # Una credencial real (token compacto) SÍ debe seguir saliendo como par 'high'.
    hits = _scan_kv_form(REAL_CRED_SAMPLE, "https://x/js/app.js")
    assert len(hits) == 1, f"se perdió la credencial real: {hits}"
    h = hits[0]
    assert h["type"] == "pair" and h["sev"] == "high", h
    assert h["user"] == "deploybot" and h["pwd"] == "S3cr3tP@ss", h


def test_classify_rejects_ui_label_passwords():
    # Frases de UI Title/sentence-case con espacios -> NO credencial.
    for phrase in ("New password", "My password", "Current password",
                   "Confirm password", "Enter your password"):
        assert _classify("admin", phrase) == (None, None), phrase
    # username que en realidad es un mensaje con paréntesis -> NO credencial.
    assert _classify("(It must be an email address)", "New password") == (None, None)


def test_classify_keeps_real_and_default():
    # Token compacto real -> par 'high'.
    assert _classify("deploybot", "S3cr3tP@ss") == ("pair", "high")
    # Default conocido -> 'high' por pertenencia exacta al diccionario.
    assert _classify("admin", "admin") == ("default", "high")
    # Contraseña con símbolos (sin espacios) sigue contando como real.
    assert _classify("svc", "Xy7$kQ2!") == ("pair", "high")


def test_is_ui_label_boundaries():
    # Etiquetas / mensajes -> True.
    assert _is_ui_label("New password")
    assert _is_ui_label("(It must be an email address)")
    assert _is_ui_label("Por favor ingrese su clave")
    # Tokens reales / compactos -> False (no son labels).
    assert not _is_ui_label("S3cr3tP@ss")
    assert not _is_ui_label("admin")
    assert not _is_ui_label("Xy7$kQ2!")
    assert not _is_ui_label("")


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
