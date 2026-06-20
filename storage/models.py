r"""Modelo de datos de la web app de recon pasivo OSINT.

Jerarquia:
    Client 1---N Domain 1---N Scan (snapshot) 1---N CollectorRun
                        \---N Finding (con first_seen/last_seen para el diff)

El aislamiento entre clientes es a nivel app: todo query se scopea por
client_id / domain_id. Los Findings persisten entre scans del mismo dominio
para poder calcular el diff (que apareció nuevo desde el último escaneo).
"""
from datetime import datetime

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Categoría (carpeta) del objetivo, reutilizable. Una por objetivo; null = sin categoría.
    # La lista de categorías disponibles se deriva de las distintas en uso.
    category: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )

    domains: Mapped[list["Domain"]] = relationship(
        "Domain", back_populates="client", cascade="all, delete-orphan"
    )


class Domain(Base):
    """Objetivo de auditoria. El campo authorization_on_file es el gate que
    a futuro habilita los modulos activos (esta fase es 100% pasiva).

    target_type:
        "domain"  — objetivo tradicional con dominio web (collectors Tipo A)
        "social"  — empresa solo en redes sociales (collectors Tipo B / Social OSINT)
    """
    __tablename__ = "domains"
    __table_args__ = (
        UniqueConstraint("client_id", "domain", name="uq_client_domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    client_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    scope_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Gate legal para modulos activos futuros
    authorization_on_file: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    authorization_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )

    # --- Modo Social OSINT (Tipo B) ---
    # "domain" = objetivo con dominio web | "social" = solo redes sociales
    target_type: Mapped[str] = mapped_column(
        String(20), default="domain", nullable=False, server_default="domain"
    )
    # Handle de Instagram / Facebook (sin @), ej: "compumarket_py"
    social_handle: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Email del objetivo (para holehe_email)
    social_email: Mapped[str | None] = mapped_column(Text, nullable=True)
    # RUC de Paraguay (DNIT / ex-SET)
    ruc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # --- Clasificacion de sector/tipo de sitio (estudio por sector) ---
    # Rubro: "salud", "educacion", "financiero", "legal", "gobierno", "retail",
    # "gastronomia", "industria", "tecnologia", "inmobiliaria", "turismo",
    # "medios", "ong", "otro". Nullable: se completa al clasificar.
    sector: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    # Naturaleza: "institucional", "ecommerce", "blog", "portal", "landing", "desconocido"
    site_type: Mapped[str | None] = mapped_column(Text, nullable=True)

    client: Mapped["Client"] = relationship("Client", back_populates="domains")
    scans: Mapped[list["Scan"]] = relationship(
        "Scan", back_populates="domain", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="domain", cascade="all, delete-orphan"
    )


class Scan(Base):
    """Snapshot de un escaneo pasivo en un momento dado. El diff se calcula
    comparando contra el Scan anterior del mismo dominio."""
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(Text, primary_key=True)  # uuid
    domain_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(Text, default="passive", nullable=False)
    status: Mapped[str] = mapped_column(
        Text, default="queued", nullable=False
    )  # queued (en cola) | running (escaneando) | done | error | interrumpido (corte/reinicio)
    started_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    collectors_run: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    # Resumen del diff calculado al cerrar el scan
    total_findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_since_last: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Puntaje de exposición CANÓNICO (0-10) calculado al cerrar el scan (app.core.exposure).
    # ÚNICA fuente de verdad: todas las vistas lo leen; la etiqueta se deriva por umbrales.
    # Se calcula sobre los hallazgos ACTIVOS del TARGET (verdad acumulada), no sobre el
    # snapshot del scan: así una fuente caída no puede bajar el puntaje.
    exposure_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    # PARCIAL: una fuente de ENUMERACIÓN (crt.sh, certspotter, subfinder, hackertarget,
    # rapiddns) falló -> el inventario y los chequeos derivados pueden estar incompletos.
    # En un escaneo parcial NO se "resuelve" nada (no se puede confirmar ausencias).
    partial: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="0", nullable=False
    )
    # Lote masivo PERSISTENTE al que pertenece este scan (si vino de un "Escaneo
    # masivo"). NULL = scan suelto. Permite que el reinicio reanude solo el lote y
    # que mark_interrupted_scans NO toque los scans de lote (los maneja el resume).
    batch_id: Mapped[str | None] = mapped_column(
        Text, ForeignKey("scan_batches.id", ondelete="SET NULL"), nullable=True, index=True
    )

    domain: Mapped["Domain"] = relationship("Domain", back_populates="scans")
    collector_runs: Mapped[list["CollectorRun"]] = relationship(
        "CollectorRun", back_populates="scan", cascade="all, delete-orphan"
    )


class Finding(Base):
    """Hallazgo normalizado. Persiste entre scans del mismo dominio: el
    fingerprint identifica de forma estable el mismo hallazgo a lo largo del
    tiempo, permitiendo first_seen / last_seen y el estado new|existing.
    """
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("domain_id", "fingerprint", name="uq_domain_fingerprint"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Scan en el que se vio por ultima vez este hallazgo
    last_scan_id: Mapped[str | None] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Identidad estable del hallazgo (hash de category+source+evidencia normalizada)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False, index=True)

    category: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    # subdomain | dns | email | exposure | tech | archive
    severity: Mapped[str] = mapped_column(Text, default="info", nullable=False)
    # info | low | medium | high
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)  # collector name
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Datos SENSIBLES solo-operador (contraseña real, URL del leak, origen, correo). Se
    # exponen en la app (FindingOut) pero NUNCA en reportes descargables: los generadores
    # de teaser/informe no leen este campo.
    sensitive: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Diff temporal
    first_seen: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )
    # Estado relativo al ULTIMO scan: new (aparecio en el ultimo) | existing
    status: Mapped[str] = mapped_column(Text, default="new", nullable=False, index=True)

    # --- Ciclo de vida a nivel TARGET (verdad acumulada) ---
    # state: active     — verificado presente (una fuente lo re-vio).
    #        unverified — sigue ACTIVO pero NO se pudo reverificar (fuente caída / escaneo
    #                     parcial); NO se borra ni baja el score por esto.
    #        resolved   — confirmado que YA NO está (una fuente corrió OK y no lo encontró,
    #                     en un escaneo NO parcial) o marcado por el usuario.
    # El score del target se calcula sobre state != 'resolved' (activos acumulados).
    state: Mapped[str] = mapped_column(
        Text, default="active", server_default="active", nullable=False, index=True
    )
    # Última vez que una fuente CONFIRMÓ que el hallazgo seguía presente.
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    domain: Mapped["Domain"] = relationship("Domain", back_populates="findings")


class ScanFinding(Base):
    """Asociacion scan <-> finding: registra que hallazgos se vieron en cada
    scan y con que estado (new/existing) EN ESE MOMENTO. Permite ver cualquier
    scan historico con exactitud, sin que scans posteriores 'roben' los findings.
    """
    __tablename__ = "scan_findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "finding_id", name="uq_scan_finding"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Estado del hallazgo en este scan puntual
    status: Mapped[str] = mapped_column(Text, default="new", nullable=False)


class CollectorRun(Base):
    """Trazabilidad: que collector corrio, cuando, con que resultado. Requisito
    del marco legal — documentar cada fuente consultada."""
    __tablename__ = "collector_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    collector: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        Text, default="running", nullable=False
    )  # running | ok | error | rate_limited
    started_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    items_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="collector_runs")


class CveCache(Base):
    """Caché local de consultas a la API de CVEs (CIRCL). Evita rate limits y
    acelera escaneos repetitivos."""
    __tablename__ = "cve_cache"
    __table_args__ = (
        UniqueConstraint("vendor", "product", name="uq_cve_vendor_product"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vendor: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    product: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    cves_json: Mapped[str] = mapped_column(Text, nullable=False)  # JSON text
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), onupdate=func.now(), nullable=False
    )


class ReputationCache(Base):
    """Caché de reputación / threat-intel por (dominio, fuente). Evita reconsultar el mismo
    dominio antes de N días (respeta la cuota de VirusTotal) y permite carry-forward si la
    fuente no responde (cuota agotada -> se usa el último resultado, marcado 'no verificado')."""
    __tablename__ = "reputation_cache"
    __table_args__ = (
        UniqueConstraint("domain", "source", name="uq_reputation_domain_source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)   # virustotal | urlhaus
    status: Mapped[str] = mapped_column(Text, default="ok", server_default="ok", nullable=False)  # ok | no_data
    data: Mapped[dict | None] = mapped_column(JSON, nullable=True)   # respuesta normalizada (sin la key)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=func.now(), nullable=False)


class Entity(Base):
    """Nodo del grafo de conexiones del scan."""
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("scan_id", "type", "value", name="uq_entity_scan_type_value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    type: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False, index=True)


class Edge(Base):
    """Arista/relación que conecta dos nodos en el grafo."""
    __tablename__ = "edges"
    __table_args__ = (
        UniqueConstraint("scan_id", "source_id", "target_id", "relation", name="uq_edge_scan_source_target_relation"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    target_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    relation: Mapped[str] = mapped_column(Text, nullable=False)


class ScanBatch(Base):
    """Lote de escaneo masivo PERSISTENTE. Hace el 'Escaneo masivo' REANUDABLE: si
    el proceso muere a mitad, el lote y su cola por-target sobreviven en la BD, así
    al reabrir la app sabe exactamente qué quedó pendiente."""
    __tablename__ = "scan_batches"

    id: Mapped[str] = mapped_column(Text, primary_key=True)  # uuid
    kind: Mapped[str] = mapped_column(Text, default="bulk", server_default="bulk", nullable=False)  # bulk | rescan
    # pendiente | corriendo | hecho | interrumpido
    status: Mapped[str] = mapped_column(
        Text, default="pendiente", server_default="pendiente", nullable=False, index=True
    )
    collectors: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    total: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    done: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    error: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    items: Mapped[list["ScanBatchItem"]] = relationship(
        "ScanBatchItem", back_populates="batch", cascade="all, delete-orphan"
    )


class ScanBatchItem(Base):
    """Un objetivo dentro de un lote. Estado POR-TARGET con commit propio:
    pendiente -> corriendo -> hecho|error|interrumpido. Se marca 'hecho' SOLO cuando
    su scan cerró en 'done' (commit por target, no al final del lote): así un corte
    nunca pierde el progreso ya hecho."""
    __tablename__ = "scan_batch_items"
    __table_args__ = (
        UniqueConstraint("batch_id", "domain_id", name="uq_batch_domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[str] = mapped_column(
        Text, ForeignKey("scan_batches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target: Mapped[str] = mapped_column(Text, nullable=False)  # dominio (para mostrar)
    scan_id: Mapped[str | None] = mapped_column(
        Text, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # pendiente | corriendo | hecho | error | interrumpido
    state: Mapped[str] = mapped_column(
        Text, default="pendiente", server_default="pendiente", nullable=False, index=True
    )
    collectors: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    position: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    batch: Mapped["ScanBatch"] = relationship("ScanBatch", back_populates="items")


