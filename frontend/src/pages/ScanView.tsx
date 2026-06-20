import { useEffect, useRef, useState } from "react";
import { Link, useParams, useNavigate } from "react-router-dom";
import { api } from "../api";
import type { CollectorRun, Finding, Scan } from "../types";
import { ScanProgress } from "../components/ScanProgress";
import { FindingsTable } from "../components/FindingsTable";
import { RiskSummary } from "../components/RiskSummary";
import { EntityGraph } from "../components/EntityGraph";
import { Select } from "../ui/Select";

const STATUS_COLOR: Record<string, string> = {
  ok: "var(--new)",
  error: "var(--high)",
  rate_limited: "var(--medium)",
  running: "var(--muted)",
};
const STATUS_LABEL: Record<string, string> = {
  ok: "ok",
  error: "error",
  rate_limited: "límite diario",
  running: "corriendo",
};

function isToday(iso: string): boolean {
  const d = new Date(iso + "Z");
  const n = new Date();
  return d.getFullYear() === n.getFullYear()
    && d.getMonth() === n.getMonth()
    && d.getDate() === n.getDate();
}

function shortError(err: string | null): string {
  if (!err) return "";
  const m = err.match(/HTTP \d{3}[^'"]*/);
  return (m ? m[0] : err).slice(0, 80);
}

/** Fecha del escaneo como dd/mm/aaaa hh:mm (UTC, igual que la que muestra el documento). */
function fmtScanDate(iso: string): string {
  if (!iso) return "—";
  const [d, t] = iso.replace("T", " ").split(" ");
  const [y, mo, da] = (d || "").split("-");
  return `${da}/${mo}/${y} ${(t || "").slice(0, 5)}`;
}

export function ScanView() {
  const { id } = useParams();
  const scanId = id!;
  const navigate = useNavigate();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState("");
  const [acting, setActing] = useState(false);
  const [activeTab, setActiveTab] = useState<"findings" | "graph">("findings");
  const [reloadKey, setReloadKey] = useState(0);
  const [meta, setMeta] = useState<{ clientId: number; clientName: string; domain: string } | null>(null);
  const [showSources, setShowSources] = useState(false);
  // Escaneos COMPLETADOS del dominio + cuál se usa para armar el teaser/informe.
  // Default = el PRIMERO (la investigación original): una reverificación posterior no pisa
  // la fecha original. El documento se arma con los hallazgos y la fecha de ESE escaneo.
  const [domainScans, setDomainScans] = useState<Scan[]>([]);
  const [docScanId, setDocScanId] = useState("");
  const timer = useRef<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function poll() {
      try {
        const s = await api.getScan(scanId);
        if (cancelled) return;
        setScan(s);
        if (s.status === "running" || s.status === "queued") {
          timer.current = window.setTimeout(poll, 1500);
        } else {
          setFindings(await api.getFindings(scanId));
        }
      } catch (e) {
        if (!cancelled) setError(String(e));
      }
    }
    poll();
    return () => {
      cancelled = true;
      if (timer.current) window.clearTimeout(timer.current);
    };
  }, [scanId, reloadKey]);

  // Cliente y dominio del scan, para el breadcrumb y la navegación de regreso
  useEffect(() => {
    if (!scan) return;
    let cancelled = false;
    (async () => {
      try {
        const d = await api.getDomain(scan.domain_id);
        const c = await api.getClient(d.client_id);
        if (!cancelled) setMeta({ clientId: d.client_id, clientName: c.name, domain: d.domain });
      } catch { /* breadcrumb mínimo si falla */ }
    })();
    return () => { cancelled = true; };
  }, [scan?.domain_id]);

  // Escaneos completados del dominio (para el selector de "documento del escaneo").
  useEffect(() => {
    if (!scan) return;
    let cancelled = false;
    (async () => {
      try {
        const list = await api.listDomainScans(scan.domain_id);
        const done = list
          .filter((s) => s.status === "done")
          .sort((a, b) => a.started_at.localeCompare(b.started_at)); // asc: el primero = más viejo
        if (cancelled) return;
        setDomainScans(done);
        // Default SIEMPRE el ÚLTIMO escaneo (la verificación más reciente), no el primero.
        setDocScanId(done.length ? done[done.length - 1].id : scanId);
      } catch {
        if (!cancelled) setDocScanId(scanId);
      }
    })();
    return () => { cancelled = true; };
  }, [scan?.domain_id]);

  async function retryFailed() {
    setActing(true); setError("");
    try {
      await api.rerunScan(scanId);              // reintenta solo las que fallaron
      setScan((s) => (s ? { ...s, status: "running" } : s));
      setReloadKey((k) => k + 1);               // re-dispara el polling
    } catch (e) {
      setError(String(e));
    } finally {
      setActing(false);
    }
  }

  // Re-escaneo GRANULAR: re-corre solo las fuentes de UNA categoría sobre ESTE scan y
  // mergea (las otras categorías no se tocan). Vuelve a hacer polling para ver el merge.
  async function rescanCategory(category: string) {
    setError("");
    try {
      await api.rerunScan(scanId, { categories: [category] });
      setScan((s) => (s ? { ...s, status: "running" } : s));
      setReloadKey((k) => k + 1);
    } catch (e) {
      setError(String(e)); throw e;
    }
  }

  async function fullRescan() {
    if (!scan) return;
    setActing(true); setError("");
    try {
      const ns = await api.launchScan(scan.domain_id);  // fila NUEVA, todas las fuentes
      navigate(`/scans/${ns.id}`);
    } catch (e) {
      setError(String(e)); setActing(false);
    }
  }

  // Agregar un dominio relacionado (encontrado en la pagina) al cliente y escanearlo
  async function scanRelated(d: string) {
    if (!meta) return;
    setError("");
    try {
      const dom = await api.addDomain(meta.clientId, d.toLowerCase(), undefined, false, "domain");
      const ns = await api.launchScan(dom.id);
      navigate(`/scans/${ns.id}`);
    } catch (e) {
      setError(`No se pudo agregar/escanear ${d}: ${String(e)}`);
    }
  }

  if (error) return <p className="error">{error}</p>;
  if (!scan) return <p className="spinner">Cargando...</p>;

  const running = scan.status === "running" || scan.status === "queued";
  const runs: CollectorRun[] = scan.collector_runs ?? [];
  const failed = runs.filter((r) => r.status === "error" || r.status === "rate_limited");
  const sameDay = isToday(scan.started_at);
  // Escaneo cuya FECHA usa el documento (default: el primero del target). Los DATOS son
  // siempre los activos acumulados del target, no este escaneo.
  const docId = docScanId || scanId;

  return (
    <div>
      <div className="crumb">
        <Link to="/">Inicio</Link>
        {meta && <> / <Link to={`/clients/${meta.clientId}`}>{meta.clientName}</Link> / {meta.domain}</>}
        {" "}/ Escaneo <code style={{ fontSize: "0.8em", color: "var(--muted)" }}>{scanId.slice(0, 8)}</code>
        <span className="muted" style={{ marginLeft: 8 }}>· modo {scan.mode}</span>
      </div>
      <h2>Resultado del escaneo{meta ? ` — ${meta.domain}` : ""}</h2>
      {meta && (
        <p className="muted" style={{ marginTop: -8, marginBottom: 16, fontSize: "0.88rem" }}>
          <Link to={`/clients/${meta.clientId}`}>← Volver a {meta.clientName}</Link>
        </p>
      )}

      {running ? (
        <ScanProgress scan={scan} />
      ) : (
        <>
          {/* Aviso de escaneo PARCIAL: una fuente de enumeración falló -> el inventario y los
              chequeos derivados pueden estar incompletos. NO se resolvió nada (el puntaje no baja). */}
          {scan.partial && (
            <div className="panel" style={{ borderColor: "var(--medium)", background: "rgba(224,140,0,0.07)", padding: "10px 14px", marginBottom: 12 }}>
              <strong style={{ color: "var(--medium)" }}>⚠ Escaneo parcial</strong>
              <span className="muted" style={{ marginLeft: 8, fontSize: "0.86rem" }}>
                Una fuente de enumeración (crt.sh / certspotter / subfinder…) no respondió. El
                inventario de subdominios y los chequeos derivados pueden estar incompletos; no se
                dio nada por "resuelto" en este escaneo (el puntaje se mantiene sobre lo activo).
              </span>
            </div>
          )}

          {/* Métricas rápidas */}
          <div className="panel">
            <div className="metrics">
              <div className="metric">
                <div className="num">{scan.total_findings}</div>
                <div className="lbl">Hallazgos totales</div>
              </div>
              <div className="metric">
                <div className="num" style={{ color: scan.new_since_last > 0 ? "var(--new)" : undefined }}>
                  {scan.new_since_last}
                </div>
                <div className="lbl">Nuevos desde el último</div>
              </div>
              <div className="metric">
                <div className="num">{(scan.collectors_run ?? []).length}</div>
                <div className="lbl">Fuentes consultadas</div>
              </div>
              <div style={{ marginLeft: "auto", alignSelf: "center", display: "flex", flexDirection: "column", gap: 8, alignItems: "flex-end" }}>
                {/* Control SOLO de presentación: cambia la FECHA impresa (de un escaneo real),
                    no los datos. Los DATOS son SIEMPRE el estado activo acumulado del target. */}
                {domainScans.length > 1 && (
                  <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: "0.82rem" }}>
                    <span className="muted">Fecha a mostrar en el documento:</span>
                    <Select value={docId} onChange={setDocScanId} width={210}
                      title="Solo cambia la fecha impresa. Los datos del documento son siempre el estado acumulado completo del target."
                      options={domainScans.map((s, i) => ({
                        value: s.id,
                        label: fmtScanDate(s.started_at).split(" ")[0]
                          + (i === 0 ? " (primer escaneo)" : i === domainScans.length - 1 ? " (último)" : ""),
                      }))} />
                  </div>
                )}
                {domainScans.length > 1 && (
                  <div className="muted" style={{ fontSize: "0.74rem", maxWidth: 380, textAlign: "right" }}>
                    Los datos son siempre el estado acumulado completo del target; esto solo cambia
                    la fecha impresa.
                  </div>
                )}
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
                  <a href={api.teaserUrl(docId)} target="_blank" rel="noopener">
                    <button className="secondary" style={{ borderColor: "var(--border)" }}>Ver Teaser</button>
                  </a>
                  <a href={api.teaserPdfUrl(docId)}>
                    <button>Teaser PDF</button>
                  </a>
                  <a href={api.reportPdfUrl(docId)}>
                    <button className="secondary">Informe PDF</button>
                  </a>
                  <a href={api.reportUrl(docId)} target="_blank" rel="noopener">
                    <button className="secondary" style={{ borderColor: "var(--border)" }}>Ver reporte</button>
                  </a>
                  <a href={api.exportUrl(docId)}>
                    <button className="secondary" style={{ borderColor: "var(--border)" }}>XML</button>
                  </a>
                </div>
              </div>
            </div>
            {scan.status === "error" && (
              <p className="error">El escaneo terminó con error: {scan.error_summary}</p>
            )}
          </div>

          {/* Estado de las fuentes + reintento */}
          <div className="panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10, flexWrap: "wrap", gap: 10 }}>
              <h3 style={{ margin: 0, cursor: "pointer", userSelect: "none", display: "flex", alignItems: "center", gap: 8 }}
                  onClick={() => setShowSources((v) => !v)} title="Mostrar / ocultar el detalle de fuentes">
                <span style={{ color: "var(--muted)", fontSize: "0.9rem" }}>{showSources ? "▾" : "▸"}</span>
                Fuentes consultadas
                <span style={{ color: "var(--muted)", fontWeight: 400, fontSize: "0.85rem" }}>({runs.length})</span>
                {failed.length > 0 && (
                  <span style={{ color: "var(--high)", fontWeight: 600, fontSize: "0.85rem" }}>
                    · {failed.length} con problema{failed.length !== 1 ? "s" : ""}
                  </span>
                )}
              </h3>
              <div style={{ display: "flex", gap: 8 }}>
                {failed.length > 0 && sameDay && (
                  <button onClick={retryFailed} disabled={acting}
                          title="Reintenta solo las fuentes que fallaron, sobre este mismo escaneo">
                    {acting ? "Reintentando..." : `Reintentar ${failed.length} con error`}
                  </button>
                )}
                <button className="secondary" onClick={fullRescan} disabled={acting}
                        title="Lanza un escaneo nuevo completo (fila nueva)">
                  Escanear de nuevo
                </button>
              </div>
            </div>

            {failed.length > 0 && !sameDay && (
              <p className="muted" style={{ fontSize: "0.82rem", marginTop: 0 }}>
                Este escaneo es de otro día. Para reintentar conviene lanzar un escaneo nuevo completo
                (las fuentes con límite diario, como hackertarget, ya se habrán reseteado).
              </p>
            )}

            {showSources && (
            <table>
              <tbody>
                {runs.map((r) => {
                  const problem = r.status === "error" || r.status === "rate_limited";
                  return (
                    <tr key={r.collector} style={problem ? { background: r.status === "rate_limited" ? "rgba(224,140,0,0.08)" : "rgba(229,72,77,0.08)" } : undefined}>
                      <td style={{ width: 150 }}>{r.collector}</td>
                      <td style={{ width: 130 }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: STATUS_COLOR[r.status] ?? "var(--muted)", fontWeight: 600, fontSize: "0.82rem" }}>
                          <span style={{ width: 8, height: 8, borderRadius: "50%", background: STATUS_COLOR[r.status] ?? "var(--muted)", flex: "0 0 auto" }} />
                          {STATUS_LABEL[r.status] ?? r.status}
                        </span>
                      </td>
                      <td style={{ width: 90, color: "var(--muted)", fontSize: "0.82rem" }}>{r.items_found} hallazgos</td>
                      <td style={{ color: r.status === "rate_limited" ? "var(--medium)" : "var(--high)", fontSize: "0.8rem" }}>
                        {shortError(r.error)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            )}
          </div>

          {/* Análisis rápido de riesgo */}
          {findings.length > 0 && (
            <RiskSummary findings={findings} scan={scan} />
          )}

          {/* Selector de Pestañas */}
          <div style={{ display: "flex", gap: 8, borderBottom: "1px solid var(--border)", marginBottom: 16 }}>
            <button onClick={() => setActiveTab("findings")}
              style={{ background: "transparent", border: "none", borderBottom: activeTab === "findings" ? "2px solid var(--accent)" : "2px solid transparent", color: activeTab === "findings" ? "var(--text)" : "var(--muted)", padding: "10px 16px", fontWeight: 600, fontSize: "0.9rem", borderRadius: 0, cursor: "pointer" }}>
              Hallazgos Detectados
            </button>
            <button onClick={() => setActiveTab("graph")}
              style={{ background: "transparent", border: "none", borderBottom: activeTab === "graph" ? "2px solid var(--accent)" : "2px solid transparent", color: activeTab === "graph" ? "var(--text)" : "var(--muted)", padding: "10px 16px", fontWeight: 600, fontSize: "0.9rem", borderRadius: 0, cursor: "pointer" }}>
              Grafo de Conexiones
            </button>
          </div>

          {activeTab === "findings" ? (
            <FindingsTable findings={findings} onScanDomain={meta ? scanRelated : undefined}
              onRescanCategory={rescanCategory} />
          ) : (
            <EntityGraph scanId={scanId} />
          )}
        </>
      )}
    </div>
  );
}
