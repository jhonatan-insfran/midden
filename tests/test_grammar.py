"""Tests de la ortografía/gramática de los reportes (app/export/grammar.py): repone tildes
y concuerda el número (1 vs N) según el conteo real. Sin pytest: `python tests/test_grammar.py`.

(Reemplaza la parte de ACENTOS del viejo test_benchmark_and_accents, cuyo resto era del estudio
de sector comercial ya removido. grammar.py es núcleo: lo usa report_data para todos los reportes.)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.export.grammar import fix_accents, fix_number_agreement, fix_text  # noqa: E402


def test_fix_accents_basic_and_case():
    assert fix_accents("informacion publica") == "información pública"
    assert fix_accents("VERSION") == "VERSIÓN"           # mayúsculas preservadas
    assert fix_accents("Areas de exposicion") == "Áreas de exposición"
    assert fix_accents("la configuracion y la deteccion") == "la configuración y la detección"


def test_fix_accents_idempotent_and_empty():
    once = fix_accents("informacion publica")
    assert fix_accents(once) == once                     # idempotente (no re-acentúa)
    assert fix_accents("") == "" and fix_accents(None) == ""


def test_fix_accents_leaves_unknown_words():
    # Solo toca el vocabulario inequívoco; no inventa tildes en palabras fuera del set.
    assert fix_accents("el servidor responde rapido") == "el servidor responde rapido"


def test_number_agreement_cve_and_ports():
    assert fix_number_agreement("1 CVE explotada activamente") == "1 CVE explotada activamente"
    assert fix_number_agreement("5 CVE explotada activamente") == "5 CVE explotadas activamente"
    assert fix_number_agreement("3 CVE potencial asociada") == "3 CVE potenciales asociadas"
    assert fix_number_agreement("Puertos abiertos en 1.2.3.4 (1)") == "Puerto abierto en 1.2.3.4 (1)"
    assert fix_number_agreement("Puerto abierto en 1.2.3.4 (3)") == "Puertos abiertos en 1.2.3.4 (3)"


def test_fix_text_combines_both():
    assert fix_text("5 CVE explotada en la aplicacion publica") == \
        "5 CVE explotadas en la aplicación pública"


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
