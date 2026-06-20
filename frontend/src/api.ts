import type {
  BulkScanResult, Client, ClientSummaryRow, CollectorInfo,
  Domain, DomainAddResult, DomainChanges, DuplicatesResponse,
  Finding, FindingSearchResult, MergeDuplicatesResult, Scan, ScanGraph,
  StuckScansResponse, SecretStatus, SecretTestResult,
  IncompleteScansResponse, Batch,
} from "./types";

async function http<T>(url: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      detail = (await res.json()).detail ?? detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Clients
  listClients: () => http<Client[]>("/api/clients"),
  getClient: (id: number) => http<Client>(`/api/clients/${id}`),
  createClient: (name: string, notes?: string, category?: string | null) =>
    http<Client>("/api/clients", {
      method: "POST",
      body: JSON.stringify({ name, notes, category: category ?? null }),
    }),
  // Categorías (carpetas) en uso, para reutilizar al crear/editar objetivos.
  listClientCategories: () => http<string[]>("/api/clients/categories"),
  // Dashboard panorámico en UNA llamada (clientes + dominios + estado de escaneo).
  // Reemplaza la cascada listClients→listDomains→listScans→getFindings.
  clientsSummary: () => http<ClientSummaryRow[]>("/api/clients/summary"),
  // Tokens / API keys (Configuración) — valor en claro nunca vuelve, solo enmascarado.
  listSecrets: () => http<SecretStatus[]>("/api/secrets"),
  saveSecret: (key: string, value: string) =>
    http<SecretStatus>(`/api/secrets/${encodeURIComponent(key)}`, { method: "PUT", body: JSON.stringify({ value }) }),
  deleteSecret: (key: string) =>
    http<SecretStatus>(`/api/secrets/${encodeURIComponent(key)}`, { method: "DELETE" }),
  testSecret: (key: string) =>
    http<SecretTestResult>(`/api/secrets/${encodeURIComponent(key)}/test`, { method: "POST" }),
  // Búsqueda CROSS-CLIENTE por tipo de hallazgo: qué clientes/objetivos tienen findings de
  // ciertos `sources` y/o `categories` en su último scan completado (p.ej. breach).
  searchFindings: (opts: {
    sources?: string[]; categories?: string[]; severity?: string;
  }) => {
    const q = new URLSearchParams();
    (opts.sources ?? []).forEach((s) => q.append("source", s));
    (opts.categories ?? []).forEach((c) => q.append("category", c));
    if (opts.severity) q.set("severity", opts.severity);
    return http<FindingSearchResult>(`/api/findings/search?${q.toString()}`);
  },
  deleteClient: (id: number) =>
    fetch(`/api/clients/${id}`, { method: "DELETE" }).then((r) => {
      if (!r.ok) throw new Error("No se pudo eliminar el cliente");
    }),
  updateClient: (
    id: number,
    fields: { name?: string; notes?: string | null; category?: string | null }
  ) =>
    http<Client>(`/api/clients/${id}`, {
      method: "PATCH",
      body: JSON.stringify(fields),
    }),

  // Domains
  listDomains: (clientId: number) =>
    http<Domain[]>(`/api/clients/${clientId}/domains`),
  addDomain: (
    clientId: number,
    domain: string,
    scopeNotes?: string,
    authOnFile = false,
    targetType: "domain" | "social" = "domain",
    socialHandle?: string,
    socialEmail?: string,
    ruc?: string,
  ) =>
    // Devuelve el dominio + info de dedup: si ya existía, reused=true y un mensaje
    // (no se crea un duplicado, se reusa el existente).
    http<DomainAddResult>(`/api/clients/${clientId}/domains`, {
      method: "POST",
      body: JSON.stringify({
        domain,
        scope_notes: scopeNotes,
        authorization_on_file: authOnFile,
        target_type: targetType,
        social_handle: socialHandle || null,
        social_email: socialEmail || null,
        ruc: ruc || null,
      }),
    }),
  getDomain: (id: number) => http<Domain>(`/api/domains/${id}`),
  // Editar un dominio ya cargado. `domain` se normaliza en el backend
  // (sin esquema/path, sin www., reducido al apex) — sirve para corregir
  // objetivos que entraron como "www.x.com.py" y re-escanear el corregido.
  updateDomain: (id: number, fields: { domain?: string; sector?: string | null; site_type?: string | null }) =>
    http<Domain>(`/api/domains/${id}`, { method: "PATCH", body: JSON.stringify(fields) }),
  deleteDomain: (id: number) =>
    fetch(`/api/domains/${id}`, { method: "DELETE" }).then((r) => {
      if (!r.ok) throw new Error("No se pudo eliminar el dominio");
    }),
  listDomainScans: (id: number) => http<Scan[]>(`/api/domains/${id}/scans`),
  // Qué cambió en la seguridad del dominio entre sus 2 últimos escaneos (resueltos/sin verificar)
  domainChanges: (id: number) => http<DomainChanges>(`/api/domains/${id}/changes`),

  // Collectors
  listCollectors: () => http<CollectorInfo[]>("/api/collectors"),

  // Scans
  launchScan: (domainId: number, collectors?: string[], maigretAllSites = false) =>
    http<Scan>(`/api/domains/${domainId}/scans`, {
      method: "POST",
      body: JSON.stringify({
        collectors: collectors ?? null,
        maigret_all_sites: maigretAllSites,
      }),
    }),
  getScan: (id: string) => http<Scan>(`/api/scans/${id}`),
  // Omitir un colector que está corriendo (p.ej. crt_sh con crt.sh caído): lo cancela para
  // que el scan termine sin esperar sus reintentos. Queda 'skipped'.
  skipCollector: (scanId: string, collector: string) =>
    http<{ collector: string; skipped: boolean; was_running: boolean }>(
      `/api/scans/${scanId}/skip-collector?collector=${encodeURIComponent(collector)}`,
      { method: "POST" }),
  // Re-corre fuentes puntuales sobre el MISMO scan (merge). `collectors` explícitos
  // y/o `categories` (el backend resuelve sus collectors pasivos). Sin nada = reintenta
  // las que fallaron.
  rerunScan: (id: string, opts?: { collectors?: string[]; categories?: string[] }) =>
    http<Scan>(`/api/scans/${id}/rerun`, {
      method: "POST",
      body: JSON.stringify({
        collectors: opts?.collectors ?? null,
        categories: opts?.categories ?? null,
      }),
    }),
  deleteScan: (id: string) =>
    fetch(`/api/scans/${id}`, { method: "DELETE" }).then((r) => {
      if (!r.ok) throw new Error("No se pudo eliminar el escaneo");
    }),
  reportUrl: (id: string) => `/api/scans/${id}/report.html`,
  teaserUrl: (id: string) => `/api/scans/${id}/teaser.html`,
  teaserPdfUrl: (id: string) => `/api/scans/${id}/teaser.pdf`,
  reportPdfUrl: (id: string) => `/api/scans/${id}/report.pdf`,
  getFindings: (id: string, filters?: {
    category?: string; severity?: string; status?: string;
  }) => {
    const q = new URLSearchParams();
    if (filters?.category) q.set("category", filters.category);
    if (filters?.severity) q.set("severity", filters.severity);
    if (filters?.status) q.set("status", filters.status);
    const qs = q.toString();
    return http<Finding[]>(`/api/scans/${id}/findings${qs ? "?" + qs : ""}`);
  },
  exportUrl: (id: string) => `/api/scans/${id}/export.xml`,
  getScanGraph: (id: string) => http<ScanGraph>(`/api/scans/${id}/graph`),
  getClientGraph: (clientId: number) => http<ScanGraph>(`/api/clients/${clientId}/graph`),

  // Escaneo masivo: crea clientes/dominios y lanza escaneos
  bulkScan: (targets: string[]) =>
    http<BulkScanResult[]>("/api/bulk-scan", {
      method: "POST",
      body: JSON.stringify({ targets }),
    }),

  // Re-escaneo de dominios existentes. Sin domainIds (o vacio) = TODOS.
  // Re-escaneo masivo. Sin `collectors` = fila nueva completa por dominio (como siempre).
  // Con `collectors` + partial=false = escaneo NUEVO completo corriendo solo esas fuentes.
  // Con `collectors` + partial=true  = re-escaneo PARCIAL: re-corre solo esas fuentes sobre
  // el último scan completado de cada dominio y MERGEA (no duplica, no borra otras categorías).
  rescan: (domainIds?: number[], collectors?: string[], partial: boolean = true) =>
    http<BulkScanResult[]>("/api/rescan", {
      method: "POST",
      body: JSON.stringify({
        domain_ids: domainIds && domainIds.length ? domainIds : null,
        collectors: collectors && collectors.length ? collectors : null,
        partial,
      }),
    }),

  // Duplicados de dominio: detectarlos (mismo dominio normalizado en distintos
  // registros) y fusionarlos hacia el más viejo (solo dentro del mismo engagement).
  duplicates: () => http<DuplicatesResponse>("/api/duplicates"),
  mergeDuplicates: () =>
    http<MergeDuplicatesResult>("/api/duplicates/merge", { method: "POST" }),

  // Escaneos colgados: listarlos (huérfanos = sin tarea viva, nunca avanzan)
  // y limpiarlos (marcar error); cancelActive además cancela los que sí corren.
  stuckScans: () => http<StuckScansResponse>("/api/scans/stuck"),
  cleanupStuck: (cancelActive = false) =>
    http<{ cleaned: number; cancelled: number }>(
      `/api/scans/cleanup-stuck${cancelActive ? "?cancel_active=true" : ""}`,
      { method: "POST" },
    ),

  // Recuperación: escaneos incompletos (último = error/interrumpido) y re-ejecutarlos.
  incompleteScans: () => http<IncompleteScansResponse>("/api/scans/incomplete"),
  rerunIncomplete: (body: { domain_ids?: number[]; scan_ids?: string[]; all?: boolean; collectors?: string[] }) =>
    http<BulkScanResult[]>("/api/scans/rerun-incomplete", { method: "POST", body: JSON.stringify(body) }),

  // Lote masivo persistente: estado/progreso, el último interrumpido (banner) y reanudar.
  getBatch: (id: string) => http<Batch>(`/api/batches/${id}`),
  latestIncompleteBatch: () => http<{ batch: Batch | null }>("/api/batches/latest-incomplete"),
  resumeBatch: (id: string, retryErrors = false) =>
    http<Batch>(`/api/batches/${id}/resume`, {
      method: "POST",
      body: JSON.stringify({ retry_errors: retryErrors }),
    }),
};
