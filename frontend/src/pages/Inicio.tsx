// Inicio — dashboard de ENTRADA (release público passive-only): panorama global de los
// objetivos (stats + escaneos recientes). Sin workspace/engagement ni pipeline comercial.
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { Users, Layers, Share2, ArrowRight, ChevronRight } from "lucide-react";
import { api } from "../api";
import type { ClientSummaryRow, Scan } from "../types";
import { Panel, CountUp, SevPill, type RiskLevel } from "../ui/primitives";
import { ResumeBatchBanner } from "../components/ResumeBatchBanner";

interface RecentScan { scan: Scan; clientId: number; clientName: string; domain: string; }

function fmtDate(s?: string | null): string {
  return s ? new Date(s + "Z").toLocaleDateString() : "—";
}

const RISK_ORDER: RiskLevel[] = ["critical", "high", "medium", "low", "minimal"];

export function Inicio() {
  const navigate = useNavigate();
  const [rows, setRows] = useState<ClientSummaryRow[] | null>(null);

  useEffect(() => {
    let live = true;
    api.clientsSummary().then((r) => live && setRows(r)).catch(() => live && setRows([]));
    return () => { live = false; };
  }, []);

  // Derivados (memo) — una sola pasada sobre el summary.
  const stats = useMemo(() => {
    const rs = rows ?? [];
    let findings = 0, newF = 0, maxScore = 0;
    let topLevel: RiskLevel = "minimal";
    const recents: RecentScan[] = [];
    for (const r of rs) {
      for (const d of r.domains) {
        const st = r.scans[String(d.id)];
        if (!st) continue;
        if (st.latest) recents.push({ scan: st.latest, clientId: r.client.id, clientName: r.client.name, domain: d.domain });
        const done = st.latest_done;
        if (done) {
          findings += done.total_findings ?? 0;
          newF += done.new_since_last ?? 0;
          const sc = done.exposure_score ?? 0;
          if (sc > maxScore) maxScore = sc;
          const lv = (done.exposure_level as RiskLevel | null) ?? null;
          if (lv && RISK_ORDER.indexOf(lv) < RISK_ORDER.indexOf(topLevel)) topLevel = lv;
        }
      }
    }
    recents.sort((a, b) => (b.scan.started_at || "").localeCompare(a.scan.started_at || ""));
    return { count: rs.length, findings, newF, maxScore, topLevel, recents };
  }, [rows]);

  const loading = rows == null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
      {/* Cabecera */}
      <header style={{ display: "flex", alignItems: "flex-end", justifyContent: "space-between", gap: 16, flexWrap: "wrap" }}>
        <div>
          <h1 className="ac-display" style={{ fontSize: 32 }}>Inicio</h1>
          <p style={{ margin: "6px 0 0", fontSize: 14.5, color: "var(--text-dim)" }}>
            Panorama de los objetivos
            {" · "}{loading ? "cargando…" : `${stats.count} ${stats.count === 1 ? "cliente" : "clientes"}`}
          </p>
        </div>
      </header>

      {/* Aviso de lote masivo interrumpido (corte/reinicio): ofrece reanudar lo que falta. */}
      <ResumeBatchBanner onChanged={() => api.clientsSummary().then(setRows).catch(() => {})} />

      {/* Stats */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 14 }}>
        <StatCard label="Clientes" value={<CountUp to={stats.count} />} sub="con objetivos" onClick={() => navigate("/clients")} />
        <StatCard label="Hallazgos" value={<CountUp to={stats.findings} />} sub={stats.newF > 0 ? `+${stats.newF} nuevos` : "acumulados"} subColor={stats.newF > 0 ? "var(--accent)" : undefined} />
        <StatCard
          label="Exposición máx."
          value={loading ? "—" : <span style={{ color: "var(--c)" }}><CountUp to={stats.maxScore} decimals={1} /></span>}
          cssVar={RISK_VAR(stats.topLevel)}
          extra={!loading && stats.maxScore > 0 ? <SevPill level={stats.topLevel} /> : undefined}
        />
      </div>

      {/* Escaneos recientes */}
      <Panel style={{ padding: "8px 0 0" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", padding: "10px 18px 6px" }}>
          <CardTitle style={{ margin: 0 }}>Escaneos recientes</CardTitle>
          <button onClick={() => navigate("/clients")} style={{ background: "none", border: 0, color: "var(--accent)", cursor: "pointer", fontSize: 13, display: "inline-flex", alignItems: "center", gap: 4 }}>
            ver clientes <ArrowRight size={13} />
          </button>
        </div>
        {loading ? <div style={{ padding: "8px 18px 16px" }}><Loading /></div>
          : stats.recents.length === 0 ? <div style={{ padding: "8px 18px 18px" }}><Empty>Todavía no hay escaneos.</Empty></div>
          : (
            <table className="ac-table">
              <thead><tr><th>Fecha</th><th>Cliente</th><th>Dominio</th><th>Modo</th><th>Estado</th><th>Nuevos</th></tr></thead>
              <tbody>
                {stats.recents.slice(0, 8).map((r) => (
                  <tr key={r.scan.id} onClick={() => navigate(`/scans/${r.scan.id}`)}>
                    <td className="num">{fmtDate(r.scan.started_at)}</td>
                    <td style={{ color: "var(--text)" }}>{r.clientName}</td>
                    <td>{r.domain}</td>
                    <td style={{ textTransform: "capitalize" }}>{r.scan.mode}</td>
                    <td>{r.scan.status}</td>
                    <td>{r.scan.new_since_last > 0 ? <span style={{ color: "var(--accent)", fontWeight: 700 }}>+{r.scan.new_since_last}</span> : <span style={{ color: "var(--text-faint)" }}>0</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </Panel>

      {/* Accesos rápidos */}
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {([["/clients", "Clientes", <Users size={16} />], ["/exposicion", "Por tipo", <Layers size={16} />], ["/graph", "Grafo", <Share2 size={16} />]] as [string, string, JSX.Element][]).map(([to, label, icon]) => (
          <button key={to} onClick={() => navigate(to)} className="ac-btn" style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            {icon}{label}<ChevronRight size={14} style={{ opacity: 0.6 }} />
          </button>
        ))}
      </div>
    </div>
  );
}

// ── helpers de presentación ──────────────────────────────────────────────────
function RISK_VAR(level: RiskLevel): string {
  return ({ critical: "--sev-critical", high: "--sev-high", medium: "--sev-medium", low: "--sev-low", minimal: "--sev-info" } as const)[level];
}

function StatCard({ label, value, sub, subColor, onClick, extra, cssVar }: {
  label: string; value: React.ReactNode; sub?: string; subColor?: string; onClick?: () => void; extra?: React.ReactNode; cssVar?: string;
}) {
  return (
    <motion.div whileHover={onClick ? { y: -2 } : undefined}>
      <Panel onClick={onClick} style={{ padding: "16px 20px", cursor: onClick ? "pointer" : "default", ...(cssVar ? { ["--c" as string]: `var(${cssVar})` } : {}) } as React.CSSProperties}>
        <div style={{ fontSize: 11.5, fontWeight: 700, letterSpacing: 0.6, textTransform: "uppercase", color: "var(--text-faint)" }}>{label}</div>
        <div className="ac-display" style={{ fontSize: 34, marginTop: 6, color: "var(--accent)" }}>{value}</div>
        {extra ? <div style={{ marginTop: 8 }}>{extra}</div> : sub ? <div style={{ fontSize: 12.5, color: subColor ?? "var(--text-faint)", marginTop: 4 }}>{sub}</div> : null}
      </Panel>
    </motion.div>
  );
}

function CardTitle({ children, style }: { children: React.ReactNode; style?: React.CSSProperties }) {
  return <h3 style={{ margin: "0 0 12px", fontSize: 15, fontWeight: 600, color: "var(--text)", ...style }}>{children}</h3>;
}
function Empty({ children }: { children: React.ReactNode }) {
  return <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-faint)" }}>{children}</p>;
}
function Loading() {
  return <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-faint)" }}>Cargando…</p>;
}
