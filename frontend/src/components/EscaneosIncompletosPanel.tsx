/**
 * Panel "Escaneos incompletos" — aparece SOLO si hay targets cuyo ÚLTIMO escaneo
 * quedó con ERROR o INTERRUMPIDO (corte / reinicio del server).
 *
 * Muestra el motivo y la fecha de cada uno, con checkboxes para elegir cuáles
 * re-ejecutar, más "Re-ejecutar TODOS los incompletos". Cada re-ejecución respeta
 * el tipo de objetivo (dominio vs social) y el scope gate pasivo del backend.
 */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { IncompleteScansResponse, BulkScanResult } from "../types";
import { BulkResultsTable } from "./BulkResultsTable";

function fmtDate(s: string | null): string {
  if (!s) return "—";
  // Los datetime del backend son naive UTC: agregar "Z" para que el navegador los localice.
  return new Date(s + "Z").toLocaleString();
}

export function EscaneosIncompletosPanel({ onChanged }: { onChanged?: () => void }) {
  const [data, setData] = useState<IncompleteScansResponse | null>(null);
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [results, setResults] = useState<BulkScanResult[] | null>(null);

  async function load() {
    try { setData(await api.incompleteScans()); }
    catch { /* sin red: el panel simplemente no aparece */ }
  }
  useEffect(() => { load(); }, []);

  function toggle(id: number) {
    setSel((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  async function run(body: { domain_ids?: number[]; all?: boolean }) {
    setBusy(true); setError(""); setResults(null);
    try {
      const res = await api.rerunIncomplete(body);
      setResults(res);
      await load();
      onChanged?.();
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusy(false); }
  }

  if (!data || data.items.length === 0) return null;

  const ids = data.items.map((i) => i.domain_id);
  const allSelected = sel.size > 0 && sel.size === ids.length;

  return (
    <div className="panel" style={{ marginBottom: 16, borderColor: "var(--medium)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <div>
          <strong style={{ color: "var(--medium)" }}>
            Escaneos incompletos: {data.items.length}
          </strong>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: "0.8rem" }}>
            {data.interrumpido > 0 && `${data.interrumpido} interrumpido${data.interrumpido !== 1 ? "s" : ""} (corte/reinicio). `}
            {data.error > 0 && `${data.error} con error. `}
            Elegí cuáles re-ejecutar o corré todos.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="secondary" onClick={load} disabled={busy} style={{ fontSize: "0.8rem" }}>
            Actualizar
          </button>
          <button className="secondary" disabled={busy || sel.size === 0} style={{ fontSize: "0.8rem" }}
            onClick={() => run({ domain_ids: [...sel] })}>
            Re-ejecutar {sel.size > 0 ? sel.size : "seleccionados"}
          </button>
          <button disabled={busy} style={{ fontSize: "0.8rem" }}
            onClick={() => run({ all: true })}>
            {busy ? "Lanzando…" : "Re-ejecutar TODOS los incompletos"}
          </button>
        </div>
      </div>
      {error && <p className="error" style={{ fontSize: "0.82rem" }}>{error}</p>}
      <table style={{ marginTop: 10 }}>
        <thead>
          <tr>
            <th style={{ width: 28 }}>
              <input type="checkbox" style={{ width: "auto" }} checked={allSelected}
                onChange={() => setSel(allSelected ? new Set() : new Set(ids))}
                title="Seleccionar todos" />
            </th>
            <th>Objetivo</th><th>Cliente</th><th>Estado</th><th>Motivo</th><th>Fecha</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((s) => (
            <tr key={`${s.domain_id}-${s.scan_id ?? "x"}`}>
              <td>
                <input type="checkbox" style={{ width: "auto" }}
                  checked={sel.has(s.domain_id)} onChange={() => toggle(s.domain_id)} />
              </td>
              <td style={{ width: 200 }}><Link to={`/clients/${s.client_id}`}>{s.domain}</Link></td>
              <td className="muted" style={{ width: 150, fontSize: "0.82rem" }}>{s.client_name ?? "—"}</td>
              <td style={{ width: 110 }}>
                <span style={{ fontSize: "0.8rem", fontWeight: 600,
                  color: s.status === "error" ? "var(--high)" : "var(--medium)" }}>
                  {s.status === "error" ? "error" : "interrumpido"}
                </span>
              </td>
              <td className="muted" style={{ fontSize: "0.76rem", maxWidth: 280, overflow: "hidden",
                textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={s.reason ?? ""}>
                {s.reason ?? "—"}
              </td>
              <td className="muted" style={{ fontSize: "0.76rem", whiteSpace: "nowrap" }}>{fmtDate(s.finished_at ?? s.started_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {results && <BulkResultsTable results={results} onChanged={() => { load(); onChanged?.(); }} />}
    </div>
  );
}
