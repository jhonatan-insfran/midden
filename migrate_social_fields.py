#!/usr/bin/env python3
"""Migración de base de datos: agrega columnas de Social OSINT a la tabla domains.

Ejecutar UNA SOLA VEZ en bases de datos existentes.
Las bases de datos nuevas creadas con init_db() ya tienen estas columnas.

Uso:
    python migrate_social_fields.py
    venv/bin/python migrate_social_fields.py     (Linux/Qubes)
    venv\\Scripts\\python migrate_social_fields.py (Windows)
"""
import sqlite3
import sys
from pathlib import Path

DB_PATH = Path(__file__).parent / "data" / "recon.db"


def migrate():
    if not DB_PATH.exists():
        print(f"[ERROR] Base de datos no encontrada en: {DB_PATH}")
        print("Ejecutar la app al menos una vez para crear la BD antes de migrar.")
        sys.exit(1)

    con = sqlite3.connect(str(DB_PATH))
    cur = con.cursor()

    # Verificar columnas actuales
    cur.execute("PRAGMA table_info(domains)")
    existing = {row[1] for row in cur.fetchall()}

    migrations = [
        ("target_type",   "TEXT NOT NULL DEFAULT 'domain'"),
        ("social_handle", "TEXT"),
        ("social_email",  "TEXT"),
        ("ruc",           "TEXT"),
    ]

    any_added = False
    for col_name, col_def in migrations:
        if col_name not in existing:
            sql = f"ALTER TABLE domains ADD COLUMN {col_name} {col_def}"
            cur.execute(sql)
            print(f"  [OK] Columna aniadida: {col_name}")
            any_added = True
        else:
            print(f"  [-] Columna ya existe: {col_name} (sin cambios)")

    if any_added:
        con.commit()
        print("\n[OK] Migracion completada exitosamente.")
    else:
        print("\n[OK] Base de datos ya estaba actualizada. Nada que migrar.")

    con.close()


if __name__ == "__main__":
    print(f"Migrando base de datos: {DB_PATH}\n")
    migrate()
