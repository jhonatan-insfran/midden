"""Definiciones de Google/Bing dorks para el dominio objetivo.

Este modulo ya NO se registra como collector: solo provee la lista estructurada
`DORKS` que consume `dork_validator.py`. El validador intenta confirmar cuales
dorks devuelven resultados reales (via DuckDuckGo) y descarta los vacios; los que
usan operadores que DuckDuckGo no soporta quedan como links de revision manual.

Clasificacion por dork:
  - `ddg_query` != None  -> validable por DuckDuckGo (operadores `site:`/`filetype:`).
  - `ddg_query` == None  -> solo-manual (usa inurl:/intitle:/intext:, que DDG no honra).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Dork:
    key: str               # identificador estable (para el fingerprint)
    desc: str              # descripcion legible
    manual_query: str      # query completa estilo Google (link de revision manual). {d}=dominio
    ddg_query: str | None  # query validable por DuckDuckGo, o None si no aplica. {d}=dominio
    severity: str          # severidad SI se confirman resultados


# Severidades: high = credenciales/backups/config; medium = paneles/dev/repos; low = documentos.
DORKS: list[Dork] = [
    # --- Validables por DuckDuckGo (site:/filetype:) ---
    Dork("docs_office", "Documentos ofimaticos expuestos",
         "site:{d} (ext:pdf OR ext:doc OR ext:xls OR ext:ppt)",
         "site:{d} filetype:pdf", "low"),
    Dork("docs_xls", "Hojas de calculo expuestas",
         "site:{d} (ext:xls OR ext:xlsx OR ext:csv)",
         "site:{d} filetype:xls", "low"),
    Dork("docs_doc", "Documentos de texto expuestos",
         "site:{d} (ext:doc OR ext:docx)",
         "site:{d} filetype:doc", "low"),
    Dork("backup_sql", "Volcados de base de datos (.sql)",
         "site:{d} (ext:sql OR ext:dump)",
         "site:{d} filetype:sql", "high"),
    Dork("backup_files", "Archivos de backup (.bak/.old/.backup)",
         "site:{d} (ext:bak OR ext:old OR ext:backup)",
         "site:{d} filetype:bak", "high"),
    Dork("config_env", "Archivos de entorno (.env)",
         "site:{d} (ext:env OR ext:ini OR ext:conf OR ext:yml)",
         "site:{d} filetype:env", "high"),
    Dork("config_conf", "Archivos de configuracion (.conf/.config)",
         "site:{d} (ext:conf OR ext:config OR ext:cfg)",
         "site:{d} filetype:conf", "high"),
    Dork("logs", "Archivos de log (.log)",
         "site:{d} ext:log",
         "site:{d} filetype:log", "medium"),
    Dork("data_xml_json", "Datos estructurados (.xml/.json)",
         "site:{d} (ext:xml OR ext:json)",
         "site:{d} filetype:xml", "low"),
    Dork("indexed_pages", "Paginas indexadas del dominio",
         "site:{d}",
         "site:{d}", "info"),

    # --- Solo manual (operadores que DuckDuckGo no honra de forma fiable) ---
    Dork("login_admin", "Paneles de login / admin",
         "site:{d} (inurl:admin OR inurl:login OR inurl:dashboard)",
         None, "medium"),
    Dork("index_of", "Directorios indexados (listado abierto)",
         'site:{d} intitle:"index of"',
         None, "medium"),
    Dork("stack_traces", "Paginas de error con stack traces",
         'site:{d} (intext:"sql syntax" OR intext:"stack trace" OR intext:"warning: ")',
         None, "medium"),
    Dork("secrets_text", "Credenciales o secretos en texto",
         'site:{d} (intext:password OR intext:apikey OR intext:"api_key")',
         None, "high"),
    Dork("dev_staging", "Subdominios de desarrollo / staging",
         "site:{d} (inurl:dev OR inurl:staging OR inurl:test OR inurl:uat)",
         None, "medium"),
    Dork("vcs_ci", "Repositorios y control de versiones",
         'site:{d} (inurl:.git OR inurl:.svn OR intitle:"gitlab" OR intitle:"jenkins")',
         None, "medium"),
]
