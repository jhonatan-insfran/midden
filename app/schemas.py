"""Schemas Pydantic para I/O de la API."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator


class _ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Clients ---
class ClientCreate(BaseModel):
    name: str
    notes: str | None = None
    category: str | None = None


class ClientUpdate(BaseModel):
    name: str | None = None
    notes: str | None = None
    category: str | None = None


class ClientOut(_ORM):
    id: int
    name: str
    notes: str | None
    category: str | None = None
    created_at: datetime


# --- Domains ---
class DomainCreate(BaseModel):
    domain: str
    scope_notes: str | None = None
    authorization_on_file: bool = False
    authorization_date: datetime | None = None
    # Modo Social OSINT (Tipo B)
    target_type: Literal["domain", "social"] = "domain"
    social_handle: str | None = None   # handle sin @ (ej: "compumarket_py")
    social_email: str | None = None    # email del objetivo (para holehe)
    ruc: str | None = None             # RUC Paraguay (solo dígitos)


class DomainOut(_ORM):
    id: int
    client_id: int
    domain: str
    scope_notes: str | None
    authorization_on_file: bool
    authorization_date: datetime | None
    created_at: datetime
    # Social OSINT
    target_type: str
    social_handle: str | None
    social_email: str | None
    ruc: str | None
    # Clasificacion de sector/tipo de sitio
    sector: str | None = None
    site_type: str | None = None


class DomainAddOut(DomainOut):
    """DomainOut + info de deduplicación. Si el dominio normalizado YA existía, se
    devuelve el existente (no se duplica) con reused=True y el mensaje."""
    reused: bool = False
    message: str | None = None
    existing_client_id: int | None = None
    existing_client_name: str | None = None


class DuplicateMember(BaseModel):
    domain_id: int
    domain: str
    client_id: int
    client_name: str
    created_at: datetime
    scans: int
    is_canonical: bool      # el más viejo del grupo (destino de la fusión)
    mergeable: bool         # se fusionaría al canónico


class DuplicateGroup(BaseModel):
    normalized: str
    members: list[DuplicateMember]


class DuplicatesResponse(BaseModel):
    groups: list[DuplicateGroup]
    mergeable_domains: int          # duplicados auto-fusionables


class MergeDuplicatesResult(BaseModel):
    groups_merged: int
    domains_merged: int
    clients_removed: int


class DomainUpdate(BaseModel):
    """Override manual de la clasificacion (el clasificador automatico se equivoca)
    y EDICION del dominio (se normaliza al guardar: sin www., sin path, apex)."""
    domain: str | None = None
    sector: str | None = None
    site_type: str | None = None


# --- Scans ---
class ScanLaunch(BaseModel):
    # Si es None/vacio, corre todos los collectors pasivos disponibles
    collectors: list[str] | None = None
    # Para maigret_username: True = escanear 3000+ sitios; False (default) = top 500
    maigret_all_sites: bool = False


class ScanRerun(BaseModel):
    # Fuentes a reintentar sobre el MISMO scan (merge, no fila nueva). None = las que
    # fallaron (status error / rate_limited).
    collectors: list[str] | None = None
    # Re-escaneo GRANULAR por categoría: el backend resuelve qué collectors pasivos
    # producen esas categorías (ej. ["email"] -> email_security). Se combina con
    # `collectors`. Solo pasivos (scope gate fail-closed): un collector activo se rechaza.
    categories: list[str] | None = None


class BulkScan(BaseModel):
    # Lista de links/dominios a escanear en masa (uno por linea desde el frontend)
    targets: list[str]


class BulkScanResult(BaseModel):
    target: str
    domain: str | None = None          # dominio YA normalizado (sin www., apex)
    domain_id: int | None = None       # para reintentar/borrar desde la UI
    client_id: int | None = None
    client_name: str | None = None
    client_created: bool = False       # el cliente se creo en ESTE bulk (borrable entero)
    reused: bool = False               # el dominio YA existia: se reuso (no se duplico)
    scan_id: str | None = None
    status: str
    batch_id: str | None = None        # lote persistente al que pertenece (escaneo masivo)


# --- Lote masivo persistente y reanudable ---
class BatchItemOut(_ORM):
    id: int
    domain_id: int
    target: str
    scan_id: str | None
    state: str                         # pendiente | corriendo | hecho | error | interrumpido
    position: int
    attempts: int
    error_summary: str | None
    started_at: datetime | None
    finished_at: datetime | None


class BatchCounts(BaseModel):
    pendiente: int = 0
    corriendo: int = 0
    hecho: int = 0
    error: int = 0
    interrumpido: int = 0


class BatchOut(BaseModel):
    id: str
    kind: str
    status: str                        # pendiente | corriendo | hecho | interrumpido
    created_at: datetime
    finished_at: datetime | None
    total: int
    counts: BatchCounts
    items: list[BatchItemOut] = []


class ResumeBatchRequest(BaseModel):
    retry_errors: bool = False         # además de pendientes/interrumpidos, re-correr los 'error'


# --- Escaneos incompletos (vista de recuperación) ---
class IncompleteScan(BaseModel):
    scan_id: str | None = None
    domain_id: int
    domain: str
    client_id: int | None = None
    client_name: str | None = None
    mode: str
    status: str                        # error | interrumpido | sin_escaneo
    reason: str | None = None          # error_summary / motivo
    started_at: datetime | None = None
    finished_at: datetime | None = None
    partial: bool = False
    orphaned: bool = False
    batch_id: str | None = None


class IncompleteScansResponse(BaseModel):
    items: list[IncompleteScan] = []
    error: int = 0
    interrumpido: int = 0
    never_done: int = 0


class ReRunIncompleteRequest(BaseModel):
    # Selección: por domain_ids (preferido por la UI) o scan_ids; o `all` para todos.
    domain_ids: list[int] | None = None
    scan_ids: list[str] | None = None
    all: bool = False
    # Fuentes opcionales (solo pasivas; gate fail-closed). None = todas las del tipo.
    collectors: list[str] | None = None


class RescanRequest(BaseModel):
    # IDs de dominios a re-escanear. None o lista vacia = TODOS los dominios.
    domain_ids: list[int] | None = None
    # Alcance de FUENTES (NUEVO). None/vacío = todas (fila nueva completa, como siempre).
    # Con una lista, es un re-escaneo PARCIAL: re-corre solo esos collectors sobre el
    # ÚLTIMO scan completado de cada dominio y MERGEA (no duplica fila ni borra las otras
    # categorías). Solo collectors pasivos (scope gate fail-closed).
    collectors: list[str] | None = None
    # Con `collectors`: partial=True (default) re-corre solo esas fuentes sobre el último
    # scan y MERGEA; partial=False crea un escaneo NUEVO completo corriendo solo esas fuentes.
    partial: bool = True


class CollectorRunOut(_ORM):
    collector: str
    status: str
    items_found: int
    error: str | None
    started_at: datetime
    finished_at: datetime | None


class ScanOut(_ORM):
    id: str
    domain_id: int
    mode: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    collectors_run: list[str] | None
    total_findings: int
    new_since_last: int
    error_summary: str | None
    high_findings_count: int = 0
    # Puntaje de exposición CANÓNICO (0-10) y su etiqueta (derivada por umbrales en config).
    # Única fuente de verdad: el frontend muestra ESTO, no recalcula. None mientras corre.
    # Se calcula sobre los hallazgos ACTIVOS del target (verdad acumulada).
    exposure_score: float | None = None
    exposure_level: str | None = None
    # PARCIAL: una fuente de enumeración falló -> inventario/derivados posiblemente incompletos.
    partial: bool = False


class ScanDetail(ScanOut):
    collector_runs: list[CollectorRunOut] = []


# --- Dashboard panorámico (1 sola llamada para toda la cartera) ---
class DomainScanState(BaseModel):
    """Estado de escaneo de un dominio para la vista panorámica: el último scan
    (cualquier estado, para fecha/estado), el último COMPLETADO (para el riesgo) y
    si hay uno en curso encima."""
    latest: ScanOut | None = None
    latest_done: ScanOut | None = None
    running: bool = False


class ClientSummaryOut(BaseModel):
    """Resumen de un cliente para el dashboard: sus dominios y, por dominio, su
    estado de escaneo. Reemplaza la cascada listClients→listDomains→listScans→
    getFindings (cientos de requests) por UNA sola llamada."""
    client: ClientOut
    domains: list[DomainOut]
    scans: dict[str, DomainScanState] = {}


# --- Findings ---
class FindingOut(_ORM):
    id: int
    category: str
    severity: str
    status: str
    title: str
    description: str | None
    evidence: str | None
    source: str
    recommendation: str | None
    first_seen: datetime
    last_seen: datetime
    # Ciclo de vida a nivel target: active | unverified (sigue activo, no reverificado) | resolved
    state: str = "active"
    last_verified_at: datetime | None = None
    # Datos sensibles solo-operador (se ven en la app, NUNCA en reportes descargables).
    sensitive: dict | None = None
    # Identificador interno de dedup (permite derivar la confianza con precisión).
    fingerprint: str | None = None
    # Confianza unificada (confirmado | probable | posible): DERIVADA de los atributos del finding
    # (no es columna), la misma que pesa el score canónico. Se completa en validación.
    confidence: str | None = None

    @model_validator(mode="after")
    def _derive_confidence(self) -> "FindingOut":
        if self.confidence is None:
            from app.core.confidence import confidence_of
            self.confidence = confidence_of(self)
        return self


# --- Collectors catalog ---
class CollectorInfo(BaseModel):
    name: str
    category: str
    requires_key: str | None
    available: bool
    mode: str
    # CAMBIO 1: clasificación central. "passive" | "active". El frontend filtra por
    # esto para armar cada modo (pasivo vs activo/ataque). `mode` queda como alias.
    classification: str = "passive"
    # "domain" (Tipo A) | "social" (Tipo B). El frontend filtra el picker por esto;
    # si falta, el CollectorPicker queda vacio y no se puede lanzar ningun scan.
    target_type: str = "domain"
    # Modo activo (Fase 2): a qué activos aplica y si es escaneo automatizado.
    target_kind: str | None = None       # "host" | "ip" | "url" | "host_ip" | "n/a"
    automated: bool = False
    # CAMBIO 1/4/6: grupo de la UI del modo activo + config declarativa + instalación.
    group: str = ""                       # resolucion_dns | subdominios | ... (modo activo)
    install_cmd: str | None = None        # comando de instalación si es una tool CLI
    config_schema: list[dict] = []        # la UI dibuja el panel de config desde acá
    # Ficha de ayuda (modo activo + badge CLI del pasivo)
    descripcion: str = ""
    como_funciona: str = ""
    recomendado_con: str = ""
    ejemplo_input: str = ""
    modo: str = ""
    target_label: str = ""
    special: str = ""                     # tool con panel propio en la UI
