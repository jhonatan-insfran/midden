// Workspace que aísla consultoría PY de bug bounty. Unidad de autorización + scope.
export interface Engagement {
  id: number;
  tipo: "consultoria_py" | "bug_bounty";
  nombre: string;
  programa: string | null;
  authorized: boolean;
  allow_automated: boolean;
  rate_limit_seconds: number;
  scope_in: string[];
  scope_out: string[];
  notes_md: string;
  active_config: Record<string, Record<string, unknown>>;
  created_at: string;
  client_count: number;
}

export interface Client {
  id: number;
  name: string;
  notes: string | null;
  category: string | null;        // categoría (carpeta) del objetivo, reutilizable
  created_at: string;
  pipeline_status: string;
  last_contacted_at: string | null;
  next_followup_at: string | null;
  engagement_id: number | null;
  // Candado del modo activo POR OBJETIVO (Modo Hunter)
  authorized: boolean;
  allow_automated: boolean;
  rate_limit_seconds: number;
  scope_in: string[];
  scope_out: string[];
  notes_md: string;
}

// Estado de escaneo de un dominio dentro del resumen panorámico.
export interface DomainScanState {
  latest: Scan | null;       // el más reciente (cualquier estado) — fecha/estado
  latest_done: Scan | null;  // el último COMPLETADO — para el riesgo
  running: boolean;          // hay un scan en curso encima
}

// Una fila del dashboard: un cliente con sus dominios y el estado de escaneo de
// cada uno, todo en UNA llamada (GET /api/clients/summary). Evita la cascada N+1.
export interface ClientSummaryRow {
  client: Client;
  domains: Domain[];
  scans: Record<string, DomainScanState>;  // por domain_id (string)
}

export interface Domain {
  id: number;
  client_id: number;
  domain: string;
  scope_notes: string | null;
  authorization_on_file: boolean;
  authorization_date: string | null;
  created_at: string;
  // Social OSINT
  target_type: "domain" | "social";
  social_handle: string | null;
  social_email: string | null;
  ruc: string | null;
  // Clasificación de sector/tipo de sitio
  sector: string | null;
  site_type: string | null;
}

// Resultado de agregar un dominio: el dominio + info de dedup. Si ya existía,
// reused=true y un mensaje (no se duplicó, se reusa el existente).
export interface DomainAddResult extends Domain {
  reused: boolean;
  message: string | null;
  existing_client_id: number | null;
  existing_client_name: string | null;
}

// Detección de dominios duplicados (mismo dominio normalizado).
export interface DuplicateMember {
  domain_id: number;
  domain: string;
  client_id: number;
  client_name: string;
  engagement_id: number | null;
  created_at: string;
  scans: number;
  is_canonical: boolean;   // el más viejo de su engagement (destino de la fusión)
  mergeable: boolean;      // se fusionaría al canónico
}
export interface DuplicateGroup {
  normalized: string;
  cross_engagement: boolean;   // abarca >1 engagement -> revisar a mano
  members: DuplicateMember[];
}
export interface DuplicatesResponse {
  groups: DuplicateGroup[];
  mergeable_domains: number;
  cross_engagement_groups: number;
}
export interface MergeDuplicatesResult {
  groups_merged: number;
  domains_merged: number;
  clients_removed: number;
  cross_engagement_skipped: string[];
}

export interface CollectorRun {
  collector: string;
  status: string;
  items_found: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface Scan {
  id: string;
  domain_id: number;
  mode: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  collectors_run: string[] | null;
  total_findings: number;
  new_since_last: number;
  error_summary: string | null;
  collector_runs?: CollectorRun[];
  high_findings_count?: number;
  // Puntaje de exposición CANÓNICO (0-10) + etiqueta, calculados y guardados por el
  // backend (app.core.exposure). ÚNICA fuente de verdad: las vistas muestran ESTO.
  exposure_score?: number | null;
  exposure_level?: "critical" | "high" | "medium" | "low" | "minimal" | null;
  // PARCIAL: una fuente de enumeración falló -> inventario/derivados posiblemente incompletos.
  partial?: boolean;
}

// Detalle SENSIBLE de un hallazgo (filtraciones): SOLO se ve en la app, nunca en reportes.
export interface BreachSource {
  name: string; date: string; url: string;
  data_classes: string[]; verified: boolean | null; site: string;
}
export interface LeakPassword { value: string; source: string; }
// Credencial expuesta en el código público (default_creds): valor SIN censurar, solo-operador.
export interface CredentialDetail {
  type: string;                  // "credenciales por defecto" | "par de credenciales" | "usuario por defecto"
  location: string;              // archivo/URL donde apareció
  username: string | null;
  password: string | null;
  snippet: string;
}
// Secreto detectado (default_creds, motor gitleaks): valor SIEMPRE redactado (no se persiste vivo).
export interface SecretDetail {
  type: string;                  // "AWS Access Key ID", "Clave privada (PEM)", ...
  location: string;
  value?: string;                // VALOR COMPLETO: solo panel del operador (nunca teaser/informe)
  preview: string;               // redactado: AKIA****WXYZ (lo que va en evidencia/reportes)
  snippet: string;               // contexto con el secreto enmascarado
}
export interface SensitiveDetail {
  kind?: string;                 // "credentials" -> bloque de credenciales; ausente -> filtraciones
  // --- Filtraciones (leak_check) ---
  scope?: string;                // "correo" | "dominio"
  email?: string | null;
  domain?: string | null;
  found?: number;
  has_passwords?: boolean;
  sources?: BreachSource[];      // origen + URL del leak + clases de datos
  passwords?: LeakPassword[];    // contraseña real (sin censurar); [] si no hay tier PRO
  // --- Credenciales / secretos en código (default_creds) ---
  credentials?: CredentialDetail[];
  secrets?: SecretDetail[];
  note?: string;
}

export interface Finding {
  id: number;
  category: string;
  severity: string;
  status: string;
  title: string;
  description: string | null;
  evidence: string | null;
  source: string;
  recommendation: string | null;
  first_seen: string;
  last_seen: string;
  // Ciclo de vida a nivel target: active | unverified (activo, no reverificado) | resolved
  state?: string;
  last_verified_at?: string | null;
  // Datos sensibles solo-operador (contraseña, URL, origen, correo). Solo en esta vista.
  sensitive?: SensitiveDetail | null;
  fingerprint?: string | null;
  // Confianza unificada del hallazgo (confirmado | probable | posible). El score la pesa.
  confidence?: "confirmado" | "probable" | "posible" | null;
}

// Búsqueda cross-cliente por TIPO de hallazgo (/api/findings/search)
export interface FindingTypeMatch {
  client_id: number;
  client_name: string;
  domain_id: number;
  domain: string;
  scan_id: string;
  count: number;
  top_severity: string;
  sources: string[];
  samples: string[];
  finished_at: string | null;
  exposure_score: number | null;
  exposure_level: string | null;
}
export interface FindingSearchResult {
  matches: FindingTypeMatch[];
  total_domains: number;
  total_clients: number;
}

// Un hallazgo dentro del diff de cambios (resuelto / sin verificar)
export interface ChangeFinding {
  title: string;
  category: string;
  severity: string;
  source: string;
  first_seen: string;
  last_seen: string;
}

// "Qué cambió" entre los dos últimos escaneos completados de un dominio
export interface DomainChanges {
  available: boolean;
  reason?: string;
  scans_done?: number;
  current_scan?: { id: string; started_at: string; finished_at: string | null };
  previous_scan?: { id: string; started_at: string; finished_at: string | null };
  resolved: ChangeFinding[];        // resueltos confirmados (la fuente re-chequeó)
  unverified: ChangeFinding[];      // desaparecieron pero la fuente no corrió OK
  new_count: number;
  resolved_count: number;
  unverified_count: number;
  persistent_count: number;
}

// Un campo del panel de config declarativo de una herramienta activa (config_schema).
export interface ConfigField {
  key: string;
  label: string;
  type: "text" | "number" | "select" | "bool" | "multiselect";
  default: unknown;
  options?: string[];
  min?: number;
  max?: number;
  help?: string;
  profile?: { ligero?: unknown; completo?: unknown };
}

export interface CollectorInfo {
  name: string;
  category: string;
  requires_key: string | null;
  available: boolean;
  mode: string;
  // CAMBIO 1: clasificación central. El frontend filtra por esto para armar cada modo.
  classification: "passive" | "active";
  target_type: "domain" | "social";
  // Modo activo (CAMBIO 4): grupo de la UI + config declarativa + instalación + ficha.
  group?: string;                  // resolucion_dns | subdominios | puertos_servicios | ...
  install_cmd?: string | null;     // tool CLI: comando de instalación si falta
  config_schema?: ConfigField[];
  target_kind?: string | null;     // host | ip | url | host_ip | n/a
  automated?: boolean;
  descripcion?: string;
  como_funciona?: string;
  recomendado_con?: string;
  ejemplo_input?: string;
  modo?: string;                   // activo | activo liviano | pasivo | local
  target_label?: string;
  special?: string;                // tool con panel propio en la UI (ej. graphql_audit)
}

export interface GraphNode {
  id: number;
  label: string;
  group: string;
  title: string;
  shared?: boolean;   // nodo compartido entre dominios (grafo de cliente)
}

export interface BulkScanResult {
  target: string;
  domain: string | null;          // dominio YA normalizado (sin www., apex)
  domain_id: number | null;       // para reintentar / borrar desde la UI
  client_id: number | null;
  client_name: string | null;
  client_created: boolean;        // el cliente se creó en este lote (borrable entero)
  reused: boolean;                // el dominio ya existía: se reusó (no se duplicó)
  scan_id: string | null;
  status: string;
  batch_id?: string | null;       // lote persistente al que pertenece (escaneo masivo)
}

// Escaneo incompleto: último scan de un target que quedó con error o interrumpido.
export interface IncompleteScan {
  scan_id: string | null;
  domain_id: number;
  domain: string;
  client_id: number | null;
  client_name: string | null;
  mode: string;
  status: string;                 // error | interrumpido
  reason: string | null;
  started_at: string | null;
  finished_at: string | null;
  partial: boolean;
  orphaned: boolean;
  batch_id: string | null;
}

export interface IncompleteScansResponse {
  items: IncompleteScan[];
  error: number;
  interrumpido: number;
  never_done: number;
}

// Lote masivo persistente y reanudable.
export interface BatchItem {
  id: number;
  domain_id: number;
  target: string;
  scan_id: string | null;
  state: string;                  // pendiente | corriendo | hecho | error | interrumpido
  position: number;
  attempts: number;
  error_summary: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface Batch {
  id: string;
  kind: string;
  status: string;                 // pendiente | corriendo | hecho | interrumpido
  created_at: string;
  finished_at: string | null;
  total: number;
  counts: { pendiente: number; corriendo: number; hecho: number; error: number; interrumpido: number };
  items: BatchItem[];
}

// Scan colgado (queued/running). orphaned = sin tarea viva: nunca va a avanzar.
export interface StuckScan {
  scan_id: string;
  status: string;
  domain_id: number;
  domain: string;
  client_id: number;
  client_name: string;
  started_at: string;
  orphaned: boolean;
}

export interface StuckScansResponse {
  stuck: StuckScan[];
  orphaned_count: number;
  active_count: number;
}

export interface GraphEdge {
  from: number;
  to: number;
  label: string;
}

export interface ScanGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

// ── Tokens / API keys (Configuración) ─────────────────────────────────────────
export interface SecretStatus {
  key: string;
  label: string;
  hint: string;
  configured: boolean;
  source: "local" | "env" | null;   // de dónde sale el valor efectivo
  masked: string | null;            // "••••••1234" — NUNCA el valor completo
  can_test: boolean;
}
export interface SecretTestResult { ok: boolean; detail: string; }
