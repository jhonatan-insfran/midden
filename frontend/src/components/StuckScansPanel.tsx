/**
 * Panel de escaneos colgados — aparece SOLO si hay scans en cola/corriendo.
 *
 * Distingue los HUÉRFANOS (figuran vivos en la BD pero sin tarea corriendo:
 * reinicio del server, tarea perdida — nunca van a avanzar) de los realmente
 * activos. "Limpiar huérfanos" los cierra como error (después se pueden
 * reintentar o borrar); "Cancelar todos" además aborta los activos.
 */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { StuckScansResponse } from "../types";

export function StuckScansPanel({ onChanged }: { onChanged?: () => void }) {
  const [data, setData] = useState<StuckScansResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load() {
    try { setData(await api.stuckScans()); }
    catch { /* sin red: el panel simplemente no aparece */ }
  }
  useEffect(() => { load(); }, []);

  async function cleanup(cancelActive: boolean) {
    if (cancelActive && !confirm("¿Cancelar también los escaneos que están corriendo ahora?")) return;
    setBusy(true); setError("");
    try {
      await api.cleanupStuck(cancelActive);
      await load();
      onChanged?.();
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusy(false); }
  }

  if (!data || data.stuck.length === 0) return null;

  return (
    <div className="panel" style={{ marginBottom: 16, borderColor: "var(--medium)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <div>
          <strong style={{ color: "var(--medium)" }}>
            Escaneos en curso / colgados: {data.stuck.length}
          </strong>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: "0.8rem" }}>
            {data.active_count > 0 && `${data.active_count} corriendo de verdad. `}
            {data.orphaned_count > 0 &&
              `${data.orphaned_count} huérfano${data.orphaned_count !== 1 ? "s" : ""} (sin tarea viva: no van a avanzar; limpialos y reintentá).`}
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="secondary" onClick={load} disabled={busy} style={{ fontSize: "0.8rem" }}>
            Actualizar
          </button>
          {data.orphaned_count > 0 && (
            <button onClick={() => cleanup(false)} disabled={busy} style={{ fontSize: "0.8rem" }}>
              {busy ? "Limpiando…" : `Limpiar ${data.orphaned_count} huérfano${data.orphaned_count !== 1 ? "s" : ""}`}
            </button>
          )}
          {data.active_count > 0 && (
            <button className="danger" onClick={() => cleanup(true)} disabled={busy} style={{ fontSize: "0.8rem" }}>
              Cancelar todos
            </button>
          )}
        </div>
      </div>
      {error && <p className="error" style={{ fontSize: "0.82rem" }}>{error}</p>}
      <table style={{ marginTop: 10 }}>
        <tbody>
          {data.stuck.map((s) => (
            <tr key={s.scan_id}>
              <td style={{ width: 220 }}><Link to={`/clients/${s.client_id}`}>{s.domain}</Link></td>
              <td className="muted" style={{ width: 160, fontSize: "0.82rem" }}>{s.client_name}</td>
              <td style={{ width: 130 }}>
                <span style={{ fontSize: "0.8rem", fontWeight: 600,
                  color: s.orphaned ? "var(--high)" : (s.status === "queued" ? "var(--muted)" : "var(--accent)") }}>
                  {s.orphaned ? "huérfano" : s.status === "queued" ? "en cola" : "escaneando…"}
                </span>
              </td>
              <td className="muted" style={{ fontSize: "0.78rem" }}>
                desde {new Date(s.started_at + "Z").toLocaleString()}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
