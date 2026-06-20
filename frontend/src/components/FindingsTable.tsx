import { useMemo, useState } from "react";
import { Lock } from "lucide-react";
import type { Finding, SensitiveDetail } from "../types";
import { SeverityBadge, StatusBadge } from "./DiffBadge";

const SEV_ORDER: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };
const SEV_COLOR: Record<string, string> = {
  high: "#e5484d", medium: "#e08c00", low: "#b8a006", info: "#5a6472",
};
const SEVERITIES = ["high", "medium", "low", "info"];

const CAT_META: Record<string, { label: string; order: number }> = {
  contact: { label: "Contacto (a quien enviar)", order: -1 },
  brand: { label: "Suplantacion / Marca", order: 0 },
  email: { label: "Correo / Spoofing", order: 1 },
  dns: { label: "DNS y registro", order: 2 },
  infra: { label: "Infraestructura / IPs", order: 3 },
  exposure: { label: "Exposicion", order: 4 },
  subdomain: { label: "Subdominios", order: 5 },
  tech: { label: "Tecnologia", order: 6 },
  archive: { label: "Historico (archive)", order: 7 },
};
const catLabel = (c: string) => CAT_META[c]?.label ?? c;

type GroupBy = "category" | "severity" | "none";

export function FindingsTable({ findings, onScanDomain, onRescanCategory }: {
  findings: Finding[];
  onScanDomain?: (domain: string) => void;
  // Re-escaneo granular: re-corre SOLO las fuentes de esa categoría sobre el mismo
  // scan (merge). Si se pasa, aparece un botón "Re-escanear" por grupo de categoría.
  onRescanCategory?: (category: string) => Promise<void> | void;
}) {
  const [groupBy, setGroupBy] = useState<GroupBy>("category");
  const [rescanCat, setRescanCat] = useState<string | null>(null);
  const [cat, setCat] = useState("");
  const [sev, setSev] = useState("");
  const [onlyNew, setOnlyNew] = useState(false);
  const [q, setQ] = useState("");
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  // Override manual de apertura por grupo; si no hay override, decide la severidad
  const [groupOverride, setGroupOverride] = useState<Record<string, boolean>>({});
  // Cuantos items mostrar por grupo (para no inundar con grupos enormes)
  const [limits, setLimits] = useState<Record<string, number>>({});
  const INITIAL_LIMIT = 12;

  const term = q.trim().toLowerCase();
  const filtered = useMemo(() => findings.filter((f) =>
    (!cat || f.category === cat) &&
    (!sev || f.severity === sev) &&
    (!onlyNew || f.status === "new") &&
    (!term || [f.title, f.description, f.evidence, f.source]
      .some((v) => (v || "").toLowerCase().includes(term)))
  ), [findings, cat, sev, onlyNew, term]);

  // Construir grupos segun el modo
  const groups = useMemo(() => buildGroups(filtered, groupBy), [filtered, groupBy]);

  function toggleFinding(id: number) {
    const n = new Set(expanded);
    n.has(id) ? n.delete(id) : n.add(id);
    setExpanded(n);
  }
  // Por defecto se abre si tiene algun hallazgo alto/medio; el usuario puede override
  function isOpen(g: Group): boolean {
    if (term) return true;   // al buscar, abrir todos para ver los resultados
    if (g.key in groupOverride) return groupOverride[g.key];
    return g.topSeverity === "high" || g.topSeverity === "medium";
  }
  function toggleGroup(g: Group) {
    setGroupOverride({ ...groupOverride, [g.key]: !isOpen(g) });
  }

  return (
    <div>
      <div className="filters">
        <input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Buscar palabra clave (dominio, IP, CVE, archivo...)"
          style={{ flex: "1 1 260px", minWidth: 180 }}
        />
        <label style={{ margin: 0, color: "var(--muted)" }}>Agrupar:</label>
        <select value={groupBy} onChange={(e) => setGroupBy(e.target.value as GroupBy)}
                title="Agrupar por categoría, o ver lo más grave primero sin importar la categoría">
          <option value="category">Por categoría</option>
          <option value="severity">Por severidad (peor primero)</option>
          <option value="none">Lista plana (por severidad)</option>
        </select>
        <select value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="">Todas las categorias</option>
          {Object.keys(CAT_META).map((c) => <option key={c} value={c}>{catLabel(c)}</option>)}
        </select>
        <select value={sev} onChange={(e) => setSev(e.target.value)}>
          <option value="">Todas las severidades</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <label style={{ display: "flex", alignItems: "center", gap: 6, margin: 0, color: "var(--text)" }}>
          <input type="checkbox" style={{ width: "auto" }}
                 checked={onlyNew} onChange={(e) => setOnlyNew(e.target.checked)} />
          Solo nuevos
        </label>
        <span className="muted">{filtered.length} de {findings.length}</span>
      </div>

      {groups.length === 0 && <p className="muted">Sin hallazgos con esos filtros.</p>}

      {groups.map((g) => {
        const open = isOpen(g);
        return (
          <div className="group" key={g.key}>
            <div className="group-head" onClick={() => toggleGroup(g)}>
              <span className={`chevron ${open ? "open" : ""}`}>&#8250;</span>
              <span className="sev-dot" style={{ background: SEV_COLOR[g.topSeverity] }} />
              <span className="group-title">{g.label}</span>
              <span className="group-count">{g.items.length}</span>
              {g.newCount > 0 && <span className="badge badge-new">{g.newCount} nuevo{g.newCount !== 1 ? "s" : ""}</span>}
              {groupBy === "category" && onRescanCategory && g.key !== "all" && (
                <button
                  className="secondary"
                  style={{ marginLeft: "auto", fontSize: "0.72rem", padding: "2px 10px", whiteSpace: "nowrap" }}
                  disabled={rescanCat !== null}
                  title="Re-escanear solo esta categoría: re-corre sus fuentes sobre este escaneo y mergea (las otras categorías no se tocan)"
                  onClick={async (e) => {
                    e.stopPropagation();
                    setRescanCat(g.key);
                    try { await onRescanCategory(g.key); }
                    finally { setRescanCat(null); }
                  }}
                >
                  {rescanCat === g.key ? "Re-escaneando…" : "↻ Re-escanear esta categoría"}
                </button>
              )}
            </div>
            {open && (() => {
              const limit = limits[g.key] ?? INITIAL_LIMIT;
              const shown = g.items.slice(0, limit);
              const rest = g.items.length - shown.length;
              return (
                <div className="group-body">
                  {shown.map((f) => (
                    <FindingRow key={f.id} f={f}
                                open={expanded.has(f.id)}
                                onToggle={() => toggleFinding(f.id)}
                                onScanDomain={onScanDomain} />
                  ))}
                  {rest > 0 && (
                    <button className="show-more"
                            onClick={() => setLimits({ ...limits, [g.key]: g.items.length })}>
                      Ver {rest} mas
                    </button>
                  )}
                </div>
              );
            })()}
          </div>
        );
      })}
    </div>
  );
}

function FindingRow({ f, open, onToggle, onScanDomain }: {
  f: Finding; open: boolean; onToggle: () => void;
  onScanDomain?: (domain: string) => void;
}) {
  const hasDetail = !!(f.description || f.evidence || f.recommendation || f.sensitive);
  // Hallazgo de "dominio relacionado" (urlscan/homepage): permite escanearlo.
  // Solo los dominios de terceros reales (título "Dominio relacionado encontrado:"),
  // NO los enlaces internos del sitio (info), que no son dominios para escanear.
  const relatedDomain = (f.source === "urlscan" && f.title.startsWith("Dominio relacionado encontrado:"))
    ? (f.evidence?.split(" ")[0] || f.title.split(": ").pop() || "").trim()
    : "";
  return (
    <div className="finding-row" style={{ borderLeftColor: SEV_COLOR[f.severity] }}>
      <div className="finding-row-head" onClick={onToggle}>
        {hasDetail && <span className={`chevron ${open ? "open" : ""}`}>&#8250;</span>}
        <SeverityBadge severity={f.severity} />
        {f.confidence && (
          <span className="badge" title="Confianza del hallazgo (pesa en el puntaje canónico)"
            style={{
              whiteSpace: "nowrap", border: "1px solid var(--glass-border)", background: "transparent",
              color: f.confidence === "confirmado" ? "var(--new)"
                : f.confidence === "probable" ? "var(--medium)" : "var(--text-faint)",
            }}>
            {f.confidence}
          </span>
        )}
        {f.status === "new" && <StatusBadge status={f.status} />}
        {f.state === "unverified" && (
          <span className="badge" style={{ background: "rgba(224,140,0,0.18)", color: "var(--medium)", whiteSpace: "nowrap" }}
            title={f.last_verified_at
              ? `Sigue ACTIVO pero no se pudo reverificar en el último escaneo (última verificación: ${(f.last_verified_at || "").replace("T", " ").slice(0, 16)})`
              : "Sigue ACTIVO pero no se pudo reverificar en el último escaneo"}>
            no reverificado
          </span>
        )}
        <span className="finding-title">{f.title}</span>
        {onScanDomain && relatedDomain && (
          <button
            onClick={(e) => { e.stopPropagation(); onScanDomain(relatedDomain); }}
            style={{ flex: "0 0 auto", fontSize: "0.72rem", padding: "2px 10px", marginRight: 6 }}
            title={`Agregar ${relatedDomain} al cliente y escanearlo`}
          >Escanear</button>
        )}
        <span className="finding-src">{f.source}</span>
      </div>
      {open && hasDetail && (
        <div className="finding-detail">
          {f.description && <div className="desc">{f.description}</div>}
          {f.evidence && <pre className="evidence">{linkify(f.evidence)}</pre>}
          {f.recommendation && (
            <div className="reco"><strong>Recomendacion:</strong> {f.recommendation}</div>
          )}
          {f.sensitive && <SensitiveBlock s={f.sensitive} />}
        </div>
      )}
    </div>
  );
}

// Bloque CONFIDENCIAL — solo se ve en la app (esta vista). El backend nunca lo manda a
// los reportes descargables. Muestra el dato sensible sin censurar: origen, URL del leak,
// clases de datos y la CONTRASEÑA real.
function SensitiveBlock({ s }: { s: SensitiveDetail }) {
  const subject = s.email || s.domain || "";
  return (
    <div style={{
      marginTop: 10, border: "1px solid #e5484d55", borderLeft: "4px solid #e5484d",
      borderRadius: 8, background: "rgba(229,72,77,0.06)", padding: "10px 12px",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: "0.72rem", fontWeight: 800, color: "#e5484d", letterSpacing: "0.4px" }}>
          <Lock size={12} strokeWidth={2.5} aria-hidden style={{ flexShrink: 0 }} />
          CONFIDENCIAL — solo visible aquí (no se incluye en teaser ni informe)
        </span>
      </div>

      {/* Credenciales expuestas en el código (default_creds): valor SIN censurar */}
      {s.credentials && s.credentials.length > 0 && (
        <div style={{ margin: "2px 0" }}>
          {s.credentials.map((c, i) => (
            <div key={i} style={{ marginBottom: 8 }}>
              <div style={{ fontSize: "0.82rem", marginBottom: 3 }}>
                <strong style={{ textTransform: "capitalize" }}>{c.type}</strong>
                <span className="muted"> · {c.location}</span>
              </div>
              <div style={{ fontFamily: "ui-monospace, monospace", fontSize: "0.85rem", background: "var(--surface-3, #00000022)", padding: "4px 8px", borderRadius: 4 }}>
                {c.username != null && (
                  <div>usuario: <span style={{ userSelect: "all" }}>{c.username || "∅"}</span></div>
                )}
                {c.password != null && (
                  <div>contraseña: <span style={{ userSelect: "all", color: "#e5484d", fontWeight: 700 }}>{c.password || "∅"}</span></div>
                )}
              </div>
              {c.snippet && (
                <div className="muted" style={{ fontSize: "0.72rem", marginTop: 2, fontFamily: "ui-monospace, monospace", wordBreak: "break-all" }}>…{c.snippet}…</div>
              )}
            </div>
          ))}
          {s.note && <div className="muted" style={{ fontSize: "0.76rem" }}>{s.note}</div>}
        </div>
      )}

      {/* Secretos detectados (motor gitleaks): VALOR COMPLETO solo en este panel (operador),
          para poder verificarlo. Nunca sale en teaser/informe. */}
      {s.secrets && s.secrets.length > 0 && (
        <div style={{ margin: "2px 0" }}>
          {s.secrets.map((c, i) => (
            <div key={i} style={{ marginBottom: 8 }}>
              <div style={{ fontSize: "0.82rem", marginBottom: 3 }}>
                <strong>{c.type}</strong>
                <span className="muted"> · {c.location}</span>
              </div>
              <div style={{ fontFamily: "ui-monospace, monospace", fontSize: "0.85rem", background: "var(--surface-3, #00000022)", padding: "4px 8px", borderRadius: 4 }}>
                {/* Valor real si lo tenemos (escaneos nuevos); preview redactado como respaldo. */}
                <span style={{ userSelect: "all", color: c.value ? "#e5484d" : undefined, fontWeight: c.value ? 700 : 400, wordBreak: "break-all" }}>
                  {c.value || c.preview}
                </span>
              </div>
              {c.snippet && (
                <div className="muted" style={{ fontSize: "0.72rem", marginTop: 2, fontFamily: "ui-monospace, monospace", wordBreak: "break-all" }}>…{c.snippet}…</div>
              )}
            </div>
          ))}
          {s.note && <div className="muted" style={{ fontSize: "0.76rem" }}>{s.note}</div>}
        </div>
      )}

      {subject && (
        <div style={{ fontSize: "0.85rem", marginBottom: 4 }}>
          <strong>{s.scope === "dominio" ? "Dominio" : "Correo"} encontrado:</strong> {subject}
          {s.found ? <span className="muted"> · {s.found} filtración{s.found !== 1 ? "es" : ""}</span> : null}
        </div>
      )}

      {s.passwords && s.passwords.length > 0 && (
        <div style={{ margin: "6px 0" }}>
          <div style={{ fontSize: "0.78rem", fontWeight: 700, color: "#e5484d", marginBottom: 2 }}>Contraseña(s) encontrada(s):</div>
          {s.passwords.map((p, i) => (
            <div key={i} style={{ fontFamily: "ui-monospace, monospace", fontSize: "0.85rem", background: "var(--surface-3, #00000022)", padding: "3px 8px", borderRadius: 4, marginBottom: 3 }}>
              <span style={{ userSelect: "all" }}>{p.value}</span>
              {p.source && <span className="muted" style={{ fontSize: "0.72rem" }}> · {p.source}</span>}
            </div>
          ))}
        </div>
      )}
      {s.note && !s.credentials && !s.secrets && (!s.passwords || s.passwords.length === 0) && (
        <div className="muted" style={{ fontSize: "0.76rem", margin: "4px 0" }}>{s.note}</div>
      )}

      {s.sources && s.sources.length > 0 && (
        <div style={{ marginTop: 4 }}>
          <div style={{ fontSize: "0.78rem", fontWeight: 700, marginBottom: 2 }}>Origen / filtraciones:</div>
          <ul style={{ margin: 0, paddingLeft: 16, fontSize: "0.82rem", lineHeight: 1.5 }}>
            {s.sources.map((b, i) => (
              <li key={i}>
                <strong>{b.name}</strong>{b.date && b.date !== "?" ? ` (${b.date})` : ""}
                {b.verified === true ? " · verificada" : b.verified === false ? " · no verificada" : ""}
                {b.data_classes && b.data_classes.length > 0 && (
                  <span className="muted"> · expuso: {b.data_classes.join(", ")}</span>
                )}
                {b.url && (
                  <> · <a href={b.url} target="_blank" rel="noopener" style={{ color: "var(--accent)" }}>validar / ver leak</a></>
                )}
                {b.site && <span className="muted"> · {b.site}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

// Convierte URLs en <a> dentro del <pre> de evidencia
function linkify(text: string) {
  const parts = text.split(/(https?:\/\/[^\s]+)/g);
  return parts.map((p, i) =>
    /^https?:\/\//.test(p)
      ? <a key={i} href={p} target="_blank" rel="noopener">{p}</a>
      : <span key={i}>{p}</span>
  );
}

interface Group {
  key: string; label: string; items: Finding[];
  topSeverity: string; newCount: number;
}

function buildGroups(items: Finding[], mode: GroupBy): Group[] {
  const sortItems = (arr: Finding[]) =>
    [...arr].sort((a, b) =>
      (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]) ||
      a.title.localeCompare(b.title));

  if (mode === "none") {
    if (items.length === 0) return [];
    return [{
      key: "all", label: "Todos los hallazgos", items: sortItems(items),
      topSeverity: topSev(items), newCount: items.filter((f) => f.status === "new").length,
    }];
  }

  const buckets = new Map<string, Finding[]>();
  for (const f of items) {
    const key = mode === "category" ? f.category : f.severity;
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key)!.push(f);
  }

  const groups: Group[] = [...buckets.entries()].map(([key, arr]) => ({
    key,
    label: mode === "category" ? catLabel(key) : `Severidad ${key}`,
    items: sortItems(arr),
    topSeverity: topSev(arr),
    newCount: arr.filter((f) => f.status === "new").length,
  }));

  // Ordenar grupos: por severidad mas alta presente, luego por cantidad
  groups.sort((a, b) =>
    (SEV_ORDER[a.topSeverity] - SEV_ORDER[b.topSeverity]) ||
    (b.items.length - a.items.length));
  return groups;
}

function topSev(items: Finding[]): string {
  return items.reduce((best, f) =>
    SEV_ORDER[f.severity] < SEV_ORDER[best] ? f.severity : best, "info");
}
