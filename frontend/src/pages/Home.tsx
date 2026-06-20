/**
 * Panel de Objetivos / Clientes — vista panorámica a ANCHO COMPLETO.
 * Una sola llamada (clientsSummary) trae clientes + dominios + estado de escaneo.
 * Skin Midden: tabla DENSA ordenable/filtrable (no cards grandes uniformes),
 * badge de exposición por severidad, filtro por categoría y orden por exposición.
 */
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Search } from "lucide-react";
import { api } from "../api";
import type { Client, Domain, Scan } from "../types";
import type { BulkScanResult } from "../types";
import { BulkResultsTable } from "../components/BulkResultsTable";
import { CollectorPicker } from "../components/CollectorPicker";
import { DuplicatesPanel } from "../components/DuplicatesPanel";
import { StuckScansPanel } from "../components/StuckScansPanel";
import { EscaneosIncompletosPanel } from "../components/EscaneosIncompletosPanel";
import { ResumeBatchBanner } from "../components/ResumeBatchBanner";
import { Panel, Chip, SevPill, CountUp, type RiskLevel } from "../ui/primitives";
import { Select } from "../ui/Select";

// ── Tipos internos ──────────────────────────────────────────────────────────

interface DomainSummary {
  domain: Domain;
  latestScan: Scan | null;
  latestDone: Scan | null;
  running: boolean;
  level: RiskLevel | null;
  score: number | null;
}

interface ClientSummary {
  client: Client;
  domains: DomainSummary[];
  topRisk: RiskLevel;
  topScore: number;
  totalFindings: number;
  totalNew: number;
  scanned: boolean;
  sector: string;
}

// Caché del resumen por workspace (engagement) — render instantáneo al volver.
const summaryCache = new Map<number, ClientSummary[]>();

const riskOrder: RiskLevel[] = ["critical", "high", "medium", "low", "minimal"];

function topRiskOf(domains: DomainSummary[]): RiskLevel {
  let best: RiskLevel = "minimal";
  for (const d of domains) {
    if (!d.level) continue;
    if (riskOrder.indexOf(d.level) < riskOrder.indexOf(best)) best = d.level;
  }
  return best;
}

// Etiquetas legibles de sector (encabezados de categoría)
const SECTOR_LABEL: Record<string, string> = {
  salud: "Salud", farmaceutica: "Farmacéutica", educacion: "Educación", financiero: "Financiero", legal: "Legal",
  gobierno: "Gobierno", retail: "Retail / Comercio", gastronomia: "Gastronomía",
  industria: "Industria", tecnologia: "Tecnología", inmobiliaria: "Inmobiliaria",
  turismo: "Turismo", medios: "Medios", ong: "ONG", otro: "Otro",
  sin_clasificar: "Sin clasificar",
};
function sectorLabel(sec: string): string {
  return SECTOR_LABEL[sec] ?? (sec.charAt(0).toUpperCase() + sec.slice(1));
}

// Color de acento por sector (punto en el chip de filtro)
const SECTOR_COLOR: Record<string, string> = {
  salud: "#10b981", farmaceutica: "#0891b2", educacion: "#3b82f6", financiero: "#22c55e", legal: "#a855f7",
  gobierno: "#64748b", retail: "#f59e0b", gastronomia: "#ef4444", industria: "#0ea5e9",
  tecnologia: "#8b5cf6", inmobiliaria: "#14b8a6", turismo: "#06b6d4", medios: "#ec4899",
  ong: "#f43f5e", otro: "#94a3b8", sin_clasificar: "#6b7280",
};
// Sector predominante de un cliente: el más frecuente entre sus dominios clasificados.
function clientSectorOf(domains: DomainSummary[]): string {
  const counts: Record<string, number> = {};
  for (const d of domains) {
    const sec = d.domain.sector;
    if (sec) counts[sec] = (counts[sec] ?? 0) + 1;
  }
  let best = "sin_clasificar";
  let bestN = 0;
  for (const [sec, n] of Object.entries(counts)) {
    if (n > bestN) { best = sec; bestN = n; }
  }
  return best;
}

function fmtScanDate(s: ClientSummary): string {
  let t = 0;
  for (const d of s.domains) {
    const x = d.latestScan?.started_at;
    if (x) { const v = Date.parse(x + "Z"); if (v > t) t = v; }
  }
  return t > 0 ? new Date(t).toLocaleDateString() : "—";
}

// ── Componente principal ────────────────────────────────────────────────────

export function Home() {
  const [summaries, setSummaries] = useState<ClientSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [newName, setNewName] = useState("");
  const [newCategory, setNewCategory] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [adding, setAdding] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkResults, setBulkResults] = useState<BulkScanResult[] | null>(null);
  const [rescanOpen, setRescanOpen] = useState(false);
  const [rescanSel, setRescanSel] = useState<Set<number>>(new Set());
  const [rescanBusy, setRescanBusy] = useState(false);
  const [rescanResults, setRescanResults] = useState<BulkScanResult[] | null>(null);
  const [rescanSourceMode, setRescanSourceMode] = useState<"all" | "selected">("all");
  // Con fuentes elegidas: false = escaneo NUEVO completo (solo esas fuentes); true = parcial (mergea).
  const [rescanPartial, setRescanPartial] = useState(false);
  const [sectorFilter, setSectorFilter] = useState<string | null>(null);
  const [clientQuery, setClientQuery] = useState("");
  const [sortBy, setSortBy] = useState<"score" | "name" | "date">("score");
  const navigate = useNavigate();
  const noun = "Cliente";
  const nounPlural = "Clientes";
  const groupKey = (s: ClientSummary) => s.sector;
  const groupLabel = (key: string) => sectorLabel(key);
  const groupColor = (key: string) => SECTOR_COLOR[key] ?? SECTOR_COLOR.otro;

  const allDomains = summaries.flatMap((s) =>
    s.domains.map((d) => ({ id: d.domain.id, domain: d.domain.domain, client: s.client.name }))
  );

  function openRescan() {
    setRescanResults(null);
    setRescanSel(new Set(allDomains.map((d) => d.id)));
    setRescanOpen(true);
  }
  function toggleRescan(id: number) {
    setRescanSel((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }
  async function runRescan(collectors?: string[], partial: boolean = true) {
    if (rescanSel.size === 0) return;
    setRescanBusy(true); setRescanResults(null);
    try {
      const all = rescanSel.size === allDomains.length;
      const res = await api.rescan(all ? undefined : [...rescanSel], collectors, partial);
      setRescanResults(res);
      await loadAll();
    } catch (e) { console.error(e); }
    setRescanBusy(false);
  }
  async function runBulk() {
    const targets = bulkText.split(/[\n,;]+/).map((t) => t.trim()).filter(Boolean);
    if (!targets.length) return;
    setBulkBusy(true); setBulkResults(null);
    try {
      const res = await api.bulkScan(targets);
      setBulkResults(res);
      setBulkText("");
      await loadAll();
    } catch (e) { console.error(e); }
    setBulkBusy(false);
  }

  async function loadAll() {
    const cached = summaryCache.get(0);
    if (cached) { setSummaries(cached); setLoading(false); } else setLoading(true);
    try {
      const rows = await api.clientsSummary();
      const results: ClientSummary[] = rows.map((row) => {
        const domainSummaries: DomainSummary[] = row.domains.map((domain) => {
          const st = row.scans[String(domain.id)] ?? { latest: null, latest_done: null, running: false };
          let level: RiskLevel | null = null;
          let score: number | null = null;
          if (st.latest_done) {
            score = st.latest_done.exposure_score ?? null;
            level = (st.latest_done.exposure_level as RiskLevel | null) ?? null;
          }
          return { domain, latestScan: st.latest, latestDone: st.latest_done, running: st.running, level, score };
        });
        const scanned = domainSummaries.some((d) => d.latestDone);
        const topRisk = topRiskOf(domainSummaries);
        const topScore = domainSummaries.reduce((m, d) => Math.max(m, d.score ?? 0), 0);
        const totalFindings = domainSummaries.reduce((s, d) => s + (d.latestDone?.total_findings ?? 0), 0);
        const totalNew = domainSummaries.reduce((s, d) => s + (d.latestDone?.new_since_last ?? 0), 0);
        const sector = clientSectorOf(domainSummaries);
        return { client: row.client, domains: domainSummaries, topRisk, topScore, totalFindings, totalNew, scanned, sector };
      });
      results.sort((a, b) => {
        if (!a.scanned && b.scanned) return 1;
        if (a.scanned && !b.scanned) return -1;
        return b.topScore - a.topScore;
      });
      summaryCache.set(0, results);
      setSummaries(results);
    } catch (e) { console.error(e); }
    setLoading(false);
  }

  useEffect(() => { loadAll(); }, []);
  useEffect(() => {
    setSectorFilter(null);
    api.listClientCategories().then(setCategories).catch(() => { /* ignore */ });
  }, []);

  async function createClient() {
    if (!newName.trim()) return;
    const c = await api.createClient(newName.trim(), undefined, newCategory.trim() || null);
    setNewName(""); setNewCategory(""); setAdding(false);
    navigate(`/clients/${c.id}`);
  }

  if (loading) return <p style={{ color: "var(--text-dim)", padding: 8 }}>Cargando {nounPlural.toLowerCase()}…</p>;

  // Grupos (para los chips de filtro y sus conteos).
  const bySector = new Map<string, ClientSummary[]>();
  for (const s of summaries) {
    const k = groupKey(s);
    const arr = bySector.get(k) ?? [];
    arr.push(s);
    bySector.set(k, arr);
  }
  const sectorGroups = [...bySector.entries()]
    .map(([sector, items]) => ({ sector, items, maxScore: items.reduce((m, x) => Math.max(m, x.topScore), 0) }))
    .sort((a, b) => {
      const rank = (s: string) => (s === "sin_clasificar" ? 2 : s === "otro" ? 1 : 0);
      const ra = rank(a.sector), rb = rank(b.sector);
      if (ra !== rb) return ra - rb;
      return b.maxScore - a.maxScore;
    });

  // Filtro por categoría + búsqueda → lista PLANA ordenable.
  const cq = clientQuery.trim().toLowerCase();
  const tsOf = (s: ClientSummary): number => {
    let t = 0;
    for (const d of s.domains) { const x = d.latestScan?.started_at; if (x) { const v = Date.parse(x + "Z"); if (v > t) t = v; } }
    return t;
  };
  const filtered = summaries
    .filter((s) => (sectorFilter ? groupKey(s) === sectorFilter : true))
    .filter((s) => (cq ? s.client.name.toLowerCase().includes(cq) : true));
  const rowsSorted = [...filtered].sort((a, b) => {
    if (sortBy === "name") return a.client.name.localeCompare(b.client.name);
    if (sortBy === "date") return tsOf(b) - tsOf(a);
    if (a.scanned !== b.scanned) return a.scanned ? -1 : 1;
    return b.topScore - a.topScore;
  });

  // Stats de cartera
  const scannedCount = summaries.filter((s) => s.scanned).length;
  const totalFindings = summaries.reduce((n, s) => n + s.totalFindings, 0);
  let portfolioScore = 0; let portfolioLevel: RiskLevel = "minimal";
  for (const s of summaries) {
    if (s.topScore > portfolioScore) portfolioScore = s.topScore;
    if (s.scanned && riskOrder.indexOf(s.topRisk) < riskOrder.indexOf(portfolioLevel)) portfolioLevel = s.topRisk;
  }

  const renderRow = (s: ClientSummary) => {
    const { client, domains, topRisk, topScore, totalFindings: tf, totalNew, scanned } = s;
    // Categoría = el SECTOR auto-clasificado (salud, financiero, farmacéutica…).
    const catLabel = sectorLabel(s.sector);
    const catMuted = !s.sector || s.sector === "sin_clasificar";
    const catColorVal = catMuted ? "var(--glass-border-strong)" : (SECTOR_COLOR[s.sector] ?? SECTOR_COLOR.otro);
    return (
      <tr key={client.id} onClick={() => navigate(`/clients/${client.id}`)}>
        <td>
          <span style={{ color: "var(--text)", fontWeight: 500 }}>{client.name}</span>
        </td>
        <td>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: 12.5, color: catMuted ? "var(--text-faint)" : "var(--text-dim)" }}>
            <span style={{ width: 8, height: 8, borderRadius: "50%", background: catColorVal, flexShrink: 0 }} />
            {catLabel}
          </span>
        </td>
        <td>{scanned ? <SevPill level={topRisk} score={topScore} /> : <span style={{ color: "var(--text-faint)", fontSize: 12.5 }}>Sin escaneo</span>}</td>
        <td className="num">
          {scanned ? tf : "—"}
          {totalNew > 0 && <span style={{ color: "var(--accent)", fontWeight: 700, marginLeft: 6 }}>+{totalNew}</span>}
        </td>
        <td className="num">{domains.length}</td>
        <td className="num">{fmtScanDate(s)}</td>
      </tr>
    );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Cabecera + acciones */}
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", gap: 16, flexWrap: "wrap" }}>
        <div>
          <h1 className="ac-display" style={{ fontSize: 30, display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            Panel de {nounPlural.toLowerCase()}
          </h1>
          <p style={{ margin: "6px 0 0", fontSize: 14, color: "var(--text-dim)" }}>
            {summaries.length} {(summaries.length === 1 ? noun : nounPlural).toLowerCase()} · estado del último escaneo
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="ac-btn" onClick={() => { if (rescanOpen) setRescanOpen(false); else openRescan(); }}>Re-escanear</button>
          <button className="ac-btn" onClick={() => { setBulkOpen(!bulkOpen); setBulkResults(null); }}>Escaneo masivo</button>
          <button className="ac-btn ac-btn--accent" onClick={() => setAdding(!adding)}>+ Nuevo {noun.toLowerCase()}</button>
        </div>
      </header>

      {/* Stats de cartera */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 14 }}>
        <StatTile label={nounPlural} value={<CountUp to={summaries.length} />} sub={`${scannedCount} escaneados`} />
        <StatTile label="Hallazgos" value={<CountUp to={totalFindings} />} sub="acumulados" />
        <StatTile label="Exposición máx." value={<span style={{ color: `var(${RISK_VAR(portfolioLevel)})` }}><CountUp to={portfolioScore} decimals={1} /></span>} extra={portfolioScore > 0 ? <SevPill level={portfolioLevel} /> : undefined} />
        <StatTile label="Sin escanear" value={<CountUp to={summaries.length - scannedCount} />} sub="pendientes" />
      </div>

      {/* Paneles operativos (mantienen su lógica) */}
      <ResumeBatchBanner onChanged={loadAll} />
      <EscaneosIncompletosPanel onChanged={loadAll} />
      <StuckScansPanel onChanged={loadAll} />
      <DuplicatesPanel onChanged={loadAll} />

      {adding && (
        <div className="panel" style={{ marginBottom: 0, display: "flex", gap: 10, alignItems: "flex-end", flexWrap: "wrap" }}>
          <div style={{ flex: "2 1 200px" }}>
            <label>Nombre del {noun.toLowerCase()}</label>
            <input autoFocus value={newName} placeholder="Empresa SA" onChange={(e) => setNewName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && createClient()} />
          </div>
          <div style={{ flex: "1 1 160px" }}>
            <label>Categoría (carpeta)</label>
            <input list="client-categories" value={newCategory} placeholder="elegí o creá una…" onChange={(e) => setNewCategory(e.target.value)} onKeyDown={(e) => e.key === "Enter" && createClient()} />
            <datalist id="client-categories">{categories.map((c) => <option key={c} value={c} />)}</datalist>
          </div>
          <button onClick={createClient}>Crear</button>
          <button className="secondary" onClick={() => { setAdding(false); setNewName(""); setNewCategory(""); }}>Cancelar</button>
        </div>
      )}

      {rescanOpen && (
        <div className="panel" style={{ marginBottom: 0 }}>
          <h3 style={{ marginTop: 0 }}>Re-escanear resultados</h3>
          <p className="muted" style={{ fontSize: "0.82rem", marginTop: 0 }}>
            Elegí <b>qué dominios</b> (abajo) y <b>qué fuentes</b>: todas (escaneo nuevo completo) o solo algunas
            categorías/fuentes (parcial, que mergea sobre el último escaneo). Por defecto, todos y todas.
          </p>
          {allDomains.length === 0 ? (
            <p className="muted">No hay dominios para re-escanear todavía.</p>
          ) : (
            <>
              <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
                <button className="secondary" style={{ padding: "2px 8px", fontSize: "0.78rem" }} onClick={() => setRescanSel(new Set(allDomains.map((d) => d.id)))}>Seleccionar todos</button>
                <button className="secondary" style={{ padding: "2px 8px", fontSize: "0.78rem" }} onClick={() => setRescanSel(new Set())}>Ninguno</button>
                <span className="muted" style={{ marginLeft: "auto", fontSize: "0.8rem" }}>{rescanSel.size} de {allDomains.length} seleccionados</span>
              </div>
              <div style={{ maxHeight: 260, overflowY: "auto", border: "1px solid var(--border)", borderRadius: 6, padding: 8 }}>
                {allDomains.map((d) => (
                  <label key={d.id} style={{ display: "flex", alignItems: "center", gap: 8, padding: "3px 4px", margin: 0, cursor: "pointer", fontSize: "0.85rem" }}>
                    <input type="checkbox" checked={rescanSel.has(d.id)} onChange={() => toggleRescan(d.id)} style={{ width: "auto" }} />
                    <span style={{ fontWeight: 600 }}>{d.domain}</span>
                    <span className="muted" style={{ fontSize: "0.78rem" }}>· {d.client}</span>
                  </label>
                ))}
              </div>
              <div style={{ marginTop: 14 }}>
                <div className="muted" style={{ fontSize: "0.78rem", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.5px" }}>Alcance de fuentes</div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button onClick={() => setRescanSourceMode("all")} className={rescanSourceMode === "all" ? "" : "secondary"} style={{ fontSize: "0.8rem", padding: "5px 12px" }}>Todas las fuentes — escaneo nuevo completo</button>
                  <button onClick={() => setRescanSourceMode("selected")} className={rescanSourceMode === "selected" ? "" : "secondary"} style={{ fontSize: "0.8rem", padding: "5px 12px" }}>Elegir fuentes / categorías</button>
                </div>
              </div>
              {rescanSourceMode === "selected" ? (
                <div style={{ marginTop: 10, padding: "12px 14px", background: "var(--surface-2)", borderRadius: 8, border: "1px solid var(--border)" }}>
                  <div className="muted" style={{ fontSize: "0.72rem", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.5px" }}>Cómo aplicar</div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
                    <button onClick={() => setRescanPartial(false)} className={!rescanPartial ? "" : "secondary"} style={{ fontSize: "0.78rem", padding: "4px 11px" }}>Escaneo nuevo completo</button>
                    <button onClick={() => setRescanPartial(true)} className={rescanPartial ? "" : "secondary"} style={{ fontSize: "0.78rem", padding: "4px 11px" }}>Parcial — mergea sobre el último</button>
                  </div>
                  <p className="muted" style={{ fontSize: "0.78rem", marginTop: 0 }}>
                    {rescanPartial
                      ? "Re-corre SOLO estas fuentes sobre el último escaneo completado de cada dominio y mergea: no crea fila nueva ni borra las otras categorías."
                      : "Crea un escaneo NUEVO por dominio corriendo SOLO las fuentes elegidas (las no elegidas no se verifican en esta corrida)."}
                  </p>
                  <CollectorPicker onRun={(cols) => runRescan(cols, rescanPartial)} onCancel={() => setRescanSourceMode("all")} />
                  {rescanBusy && <p className="muted" style={{ fontSize: "0.8rem" }}>Lanzando re-escaneo…</p>}
                </div>
              ) : (
                <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                  <button onClick={() => runRescan()} disabled={rescanBusy || rescanSel.size === 0}>{rescanBusy ? "Lanzando..." : `Re-escanear ${rescanSel.size === allDomains.length ? "todos" : rescanSel.size}`}</button>
                  <button className="secondary" onClick={() => { setRescanOpen(false); setRescanResults(null); }}>Cerrar</button>
                </div>
              )}
            </>
          )}
          {rescanResults && <BulkResultsTable results={rescanResults} onChanged={loadAll} />}
        </div>
      )}

      {bulkOpen && (
        <div className="panel" style={{ marginBottom: 0 }}>
          <h3 style={{ marginTop: 0 }}>Escaneo masivo</h3>
          <p className="muted" style={{ fontSize: "0.82rem", marginTop: 0 }}>
            Pegá una lista de dominios o links (uno por línea; se normalizan al dominio y se deduplican).
            Por cada uno se crea un {noun.toLowerCase()}, se agrega el dominio y se lanza el escaneo.
          </p>
          <textarea value={bulkText} onChange={(e) => setBulkText(e.target.value)} placeholder={"techenterprise.com.py\nhttps://www.otraempresa.com.py/es/contacto\nempresa3.com"} style={{ width: "100%", minHeight: 120, fontFamily: "var(--font-mono)", fontSize: "0.85rem" }} />
          <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
            <button onClick={runBulk} disabled={bulkBusy || !bulkText.trim()}>{bulkBusy ? "Procesando..." : "Escanear todos"}</button>
            <button className="secondary" onClick={() => { setBulkOpen(false); setBulkResults(null); }}>Cerrar</button>
          </div>
          {bulkResults && <BulkResultsTable results={bulkResults} onChanged={loadAll} />}
        </div>
      )}

      {summaries.length === 0 ? (
        <Panel style={{ textAlign: "center", padding: 40 }}>
          <p style={{ color: "var(--text-dim)" }}>No hay {nounPlural.toLowerCase()} todavía.</p>
          <button className="ac-btn ac-btn--accent" onClick={() => setAdding(true)}>Crear el primero</button>
        </Panel>
      ) : (
        <>
          {/* Filtros: buscador + chips de categoría + orden */}
          <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
            <div style={{ position: "relative", flex: "1 1 240px", minWidth: 0 }}>
              <Search size={16} style={{ position: "absolute", left: 12, top: "50%", transform: "translateY(-50%)", color: "var(--text-faint)" }} />
              <input className="ac-input" value={clientQuery} onChange={(e) => setClientQuery(e.target.value)} placeholder={`Buscar ${noun.toLowerCase()} por nombre…`} style={{ width: "100%", paddingLeft: 36 }} />
            </div>
            <label style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, color: "var(--text-dim)", fontSize: 13, whiteSpace: "nowrap" }}>
              Ordenar por:
              <Select value={sortBy} onChange={(v) => setSortBy(v as "score" | "name" | "date")} width={200}
                options={[{ value: "score", label: "Mayor exposición" }, { value: "name", label: "Nombre (A–Z)" }, { value: "date", label: "Último escaneo" }]} />
            </label>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Chip active={sectorFilter === null} onClick={() => setSectorFilter(null)}>Todas · {summaries.length}</Chip>
            {sectorGroups.map(({ sector, items }) => (
              <Chip key={sector} active={sectorFilter === sector} onClick={() => setSectorFilter(sectorFilter === sector ? null : sector)}>
                <span style={{ width: 7, height: 7, borderRadius: "50%", background: groupColor(sector) }} />
                {groupLabel(sector)} · {items.length}
              </Chip>
            ))}
          </div>

          {/* Tabla densa */}
          {rowsSorted.length === 0 ? (
            <Panel style={{ textAlign: "center", padding: 28 }}>
              <p style={{ margin: 0, color: "var(--text-dim)" }}>Sin {nounPlural.toLowerCase()} que coincidan{cq ? ` con "${clientQuery.trim()}"` : ""}.</p>
            </Panel>
          ) : (
            <Panel style={{ padding: 0, overflow: "hidden" }}>
              <table className="ac-table">
                <thead>
                  <tr>
                    <th>{noun}</th>
                    <th>Sector</th>
                    <th>Exposición</th>
                    <th>Hallazgos</th>
                    <th>Dominios</th>
                    <th>Último escaneo</th>
                  </tr>
                </thead>
                <tbody>{rowsSorted.map(renderRow)}</tbody>
              </table>
            </Panel>
          )}
          <div style={{ fontSize: 12.5, color: "var(--text-faint)" }}>{rowsSorted.length} de {summaries.length} {nounPlural.toLowerCase()}</div>
        </>
      )}
    </div>
  );
}

function RISK_VAR(level: RiskLevel): string {
  return ({ critical: "--sev-critical", high: "--sev-high", medium: "--sev-medium", low: "--sev-low", minimal: "--sev-info" } as const)[level];
}

function StatTile({ label, value, sub, extra }: { label: string; value: React.ReactNode; sub?: string; extra?: React.ReactNode }) {
  return (
    <Panel style={{ padding: "14px 18px" }}>
      <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 0.6, textTransform: "uppercase", color: "var(--text-faint)" }}>{label}</div>
      <div className="ac-display" style={{ fontSize: 30, marginTop: 5, color: "var(--accent)" }}>{value}</div>
      {extra ? <div style={{ marginTop: 7 }}>{extra}</div> : sub ? <div style={{ fontSize: 12, color: "var(--text-faint)", marginTop: 3 }}>{sub}</div> : null}
    </Panel>
  );
}
