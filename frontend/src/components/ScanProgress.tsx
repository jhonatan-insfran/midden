import { useState } from "react";
import { api } from "../api";
import type { Scan } from "../types";

/** Extrae el código HTTP del mensaje de error si existe, sino trunca a 60 chars */
function shortError(err: string | null): string | null {
  if (!err) return null;
  const m = err.match(/HTTP (\d{3})[^'"]*/);
  if (m) return m[0].slice(0, 60);
  return err.slice(0, 60) + (err.length > 60 ? "…" : "");
}

const STATUS_COLOR: Record<string, string> = {
  ok: "var(--new)",
  error: "var(--high)",
  rate_limited: "var(--medium)",
  no_data: "var(--medium)",
  skipped: "var(--muted)",
  running: "var(--muted)",
};

export function ScanProgress({ scan }: { scan: Scan }) {
  const runs = scan.collector_runs ?? [];
  const total = runs.length || 1;
  const done = runs.filter((r) => r.status !== "running").length;
  const pct = Math.round((done / total) * 100);
  const queued = scan.status === "queued";
  // Colectores que el usuario pidió omitir (mientras el próximo poll refleja 'skipped').
  const [skipping, setSkipping] = useState<Record<string, boolean>>({});

  async function omitir(collector: string) {
    setSkipping((s) => ({ ...s, [collector]: true }));
    try {
      await api.skipCollector(scan.id, collector);
    } catch {
      setSkipping((s) => ({ ...s, [collector]: false }));   // reactivar si falló
    }
  }

  return (
    <div className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <h3 style={{ margin: 0 }}>{queued ? "En cola" : "Escaneo en progreso"}</h3>
        <span style={{ color: "var(--muted)", fontSize: "0.82rem" }}>
          {queued ? "esperando turno del lote…" : `${done}/${runs.length || "?"} fuentes`}
        </span>
      </div>

      {/* Barra de progreso */}
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${pct}%` }} />
      </div>

      <table style={{ marginTop: 14 }}>
        <tbody>
          {runs.map((r) => {
            const short = shortError(r.error);
            const isRunning = r.status === "running";
            const isSkipping = skipping[r.collector];
            return (
              <tr key={r.collector}>
                <td style={{ color: "var(--text)", width: 130 }}>{r.collector}</td>
                <td style={{ width: 110 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: STATUS_COLOR[r.status] ?? "var(--muted)", fontWeight: 600, fontSize: "0.82rem" }}>
                    <span style={{ width: 8, height: 8, borderRadius: "50%", background: STATUS_COLOR[r.status] ?? "var(--muted)", flex: "0 0 auto" }} />
                    {statusLabel(r.status)}
                  </span>
                </td>
                <td style={{ color: "var(--muted)", width: 110, fontSize: "0.82rem" }}>
                  {!isRunning ? `${r.items_found} hallazgos` : ""}
                </td>
                <td>
                  {isRunning ? (
                    <button
                      type="button"
                      onClick={() => omitir(r.collector)}
                      disabled={isSkipping}
                      title="Omitir esta fuente (cancela sus reintentos y deja terminar el escaneo)"
                      style={{
                        background: "transparent", border: "1px solid var(--border, #ffffff22)",
                        color: "var(--muted)", borderRadius: 6, padding: "2px 8px",
                        fontSize: "0.75rem", cursor: isSkipping ? "default" : "pointer",
                      }}
                    >
                      {isSkipping ? "omitiendo…" : "omitir"}
                    </button>
                  ) : short ? (
                    <span
                      className="collector-error-short"
                      title={r.error ?? ""}
                      style={{ color: r.status === "rate_limited" || r.status === "no_data" || r.status === "skipped" ? "var(--medium)" : "var(--high)" }}
                    >
                      {short}
                    </span>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function statusLabel(s: string): string {
  switch (s) {
    case "running": return "corriendo…";
    case "ok": return "ok";
    case "error": return "error";
    case "rate_limited": return "límite";
    case "no_data": return "sin datos";
    case "skipped": return "omitido";
    default: return s;
  }
}
