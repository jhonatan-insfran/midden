"""Configuracion global de la web app de recon pasivo OSINT.

Todo se lee de variables de entorno / .env (nunca hardcodear secretos).
Las API keys son opcionales: si faltan, los collectors que las necesitan
se auto-desactivan.
"""
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Base de datos ---
    database_url: str = "sqlite+aiosqlite:///./data/recon.db"

    # --- App ---
    log_level: str = "INFO"
    # Interfaz de red en la que escucha uvicorn
    # Windows/local: 127.0.0.1 (default seguro)
    # Qubes OS (acceso desde browser-qube): 0.0.0.0
    host: str = "127.0.0.1"
    port: int = 8000

    # --- Concurrencia / rate limiting ---
    # Maximo de collectors corriendo a la vez en un scan
    max_concurrent_collectors: int = 5
    # Maximo de SCANS corriendo a la vez en un escaneo masivo / re-escaneo
    # (el resto espera "en cola"; evita saturar red/DNS y trabar la base SQLite)
    bulk_concurrency: int = 3
    # Timeout por request HTTP a fuentes publicas (segundos)
    http_timeout: int = 20
    # User-Agent honesto para identificarnos ante las fuentes publicas
    user_agent: str = "recon-pasivo/1.0 (auditoria autorizada; OSINT pasivo)"

    # --- API keys de fuentes (opcionales; vacias = collector desactivado) ---
    otx_api_key: str = ""          # AlienVault OTX
    github_token: str = ""         # GitHub Code Search
    urlscan_api_key: str = ""      # URLScan.io
    shodan_api_key: str = ""       # Shodan (pivote por favicon; InternetDB no requiere key)
    leakcheck_api_key: str = ""    # LeakCheck PRO (passwords reales; el tier publico es sin key)
    hibp_api_key: str = ""         # Have I Been Pwned (breachedaccount: metadatos de brechas por email)
    dehashed_email: str = ""       # Dehashed (alternativa de pago para credenciales)
    dehashed_api_key: str = ""
    virustotal_api_key: str = ""   # VirusTotal API pública (domain report). LÍMITE 4/min, 500/día.
    urlhaus_auth_key: str = ""     # URLhaus (abuse.ch) Auth-Key gratuita (lookup por host)
    grayhatwarfare_api_key: str = ""   # GrayhatWarfare (buckets públicos S3/Azure/GCS; solo índice)
    securitytrails_api_key: str = ""   # SecurityTrails (subdominios históricos / DNS pasivo)
    gitlab_token: str = ""             # GitLab code search (secretos en repos públicos)

    # --- Reputación / threat-intel (collector pasivo: URLhaus + VirusTotal) ---
    # Cache por dominio: no reconsultar el mismo dominio antes de N días (respeta cuota VT).
    reputation_cache_days: int = 14
    # Un IOC más viejo que esto = RESIDUAL (no actual): no infla (medium/high baja a info).
    reputation_stale_days: int = 365

    # --- Infostealer / HudsonRock Cavalier (collector pasivo, gratis, sin key) ---
    # Cache por dominio: no reconsultar el mismo dominio antes de N días (la base cambia lento).
    cavalier_cache_days: int = 7
    # Una infección más reciente que esto = ACTUAL (eleva la severidad); más vieja = residual.
    cavalier_recent_days: int = 365

    # --- Cache de respuestas de fuentes (mitiga rate-limit en rescans) ---
    # Cachea las respuestas HTTP de los collectors en disco (data/cache/) con TTL.
    # Un rescan dentro del TTL reutiliza la respuesta en vez de re-pegarle a la fuente.
    http_cache_enabled: bool = True
    http_cache_ttl_hours: int = 24

    # --- Identidad del reporte (se muestra en el informe; setear por .env) ---
    # REPORT_BRAND / REPORT_AUTHOR / REPORT_CONTACT / REPORT_DOC_TITLE. Los defaults son
    # placeholders NEUTROS: poné los tuyos en .env, nada personal hardcodeado acá.
    report_brand: str = "Security Research"
    report_author: str = "Your Name"
    report_contact: str = "your@email"
    # Título NEUTRO del documento (no expone el nombre de la herramienta al lector).
    report_doc_title: str = "External Exposure Report"

    # --- Secretos: SEVERIDAD POR TIPO (impacto REAL, sin probar la clave) ---
    # Calibra el puntaje según el acceso que da CADA tipo de secreto, no "todo high".
    # NUNCA se testea/usa la clave (usarla = acceso no autorizado + facturarle a la víctima).
    #   ALTA   = acceso real / breach: clave privada, AWS secret, par usuario:contraseña,
    #            token de acceso amplio (GitHub PAT, Slack bot/user, Stripe live, etc.).
    #   MEDIA  = abuso de cuota/billing si NO está restringida, NO breach: Google/Maps API key,
    #            webhook o token de bajo alcance, JWT, secreto genérico de alcance desconocido.
    #   BAJA   = sin acceso real: claves de test/sandbox.
    # El slug = tipo del detector (default_creds/github_secrets). Editable por .env
    # (SECRET_SEVERITY_BY_TYPE como JSON).
    secret_severity_by_type: dict[str, str] = {
        # ALTA — acceso real / breach
        "aws_akia": "high", "aws_secret": "high", "private_key": "high",
        "github_pat": "high", "github_fine": "high", "slack_token": "high",
        "stripe_live": "high", "sendgrid": "high", "twilio_sk": "high",
        # MEDIA — abuso de billing / bajo alcance (NO breach). Las keys de Google Maps
        # comparten el slug 'gcp_apikey' (solo cambia la etiqueta) -> sin entrada propia.
        "gcp_apikey": "medium", "slack_webhook": "medium",
        "jwt": "medium", "generic_secret": "medium",
        # BAJA — sin acceso real (sandbox/test)
        "stripe_test": "low",
    }
    # Remediación ESPECÍFICA por tipo (sobrescribe la genérica). Para claves de Google/Maps el
    # riesgo real es ABUSO DE BILLING si NO está restringida; la verificación de restricciones
    # es del lado del CLIENTE — NUNCA probamos la key llamando a Google (sería usar la credencial).
    # Cubre Google API key y Google Maps (mismo slug 'gcp_apikey'; las de Maps son normales
    # del lado del cliente, lo que importa es que estén restringidas).
    secret_remediation_by_type: dict[str, str] = {
        "gcp_apikey": (
            "Confirmar que la key tenga restricciones (referrer HTTP / IP / API). Sin "
            "restringir, puede ser abusada por terceros y generar cargos en su cuenta de "
            "Google Cloud. No probamos la key (sería usar la credencial): la verificación de "
            "restricciones es del lado del cliente."
        ),
    }

    # --- Puntaje de exposición (0-10): UMBRALES de etiqueta (fuente única de verdad) ---
    # El puntaje canónico se calcula en app.core.exposure.compute_exposure y se GUARDA por
    # escaneo (scans.exposure_score). La etiqueta se deriva SIEMPRE de estos umbrales (>=).
    # Cambiar acá reetiqueta todas las vistas sin recalcular puntajes. Editable por .env
    # (EXPOSURE_THRESHOLDS como JSON). Calibrado para que los niveles se DISTRIBUYAN con la
    # fórmula severidad-driven: CRÍTICO solo con varios high confirmados; 1 high+higiene = MEDIO.
    exposure_thresholds: dict[str, float] = {
        "critical": 9.0,   # CRÍTICO (extremo: varios high confirmados)
        "high": 7.0,       # ALTO    (2+ high)
        "medium": 4.0,     # MEDIO   (1 high + higiene)
        "low": 2.0,        # BAJO    (higiene sin high; por debajo -> MÍNIMO)
    }

    # --- Lenguaje PLANO obligatorio en el mensaje de contacto (CAMBIO E) ---
    # El email/WhatsApp de acercamiento lo lee una persona NO tecnica (el dueno): la
    # jerga vive en el informe pagado, nunca en el primer contacto. Estos terminos NO
    # pueden aparecer en el borrador; el verificador los busca (con limite de palabra)
    # y, si alguno aparece, reemplaza ESE texto por el plano de respaldo de la categoria.
    # Editable aca, o por .env (CONTACT_JARGON_BLACKLIST como lista JSON). Ademas de
    # esta lista, el verificador bloquea por patron: IDs de CVE (CVE-AAAA-NNNN), numeros
    # de puerto ("puerto 8080", "tcp/443") y versiones de servicio ("Apache 2.4").
    contact_jargon_blacklist: list[str] = [
        "cve", "cisa", "kev", "dmarc", "spf", "dkim", "dnssec", "tls", "ssl",
        "endpoint", "payload", "exploit", "xss", "csrf", "sqli", "sql injection",
        "rce", "phpmyadmin", "apache", "nginx", "openssh", "smtp", "imap",
        "subdominio", "header", "cabecera http",
    ]

    # --- Backups de la base (prevención de corrupción) ---
    # Backup automático de recon.db ANTES de un batch grande (>= db_backup_min_batch targets),
    # a data/backups/recon-FECHA.db; se conservan los últimos db_backup_keep.
    db_backup_keep: int = 10
    db_backup_min_batch: int = 5

    # --- Paths ---
    data_dir: Path = BASE_DIR / "data"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
