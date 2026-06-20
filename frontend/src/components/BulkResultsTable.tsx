/**
 * Tabla de resultados del escaneo masivo / re-escaneo, con ESTADO VIVO.
 *
 * El endpoint devuelve el lote aceptado ("en cola"); esta tabla hace polling de
 * cada scan hasta que TODOS terminan, mostrando la transición real por objetivo:
 * en cola → escaneando → completado / error (con el motivo). Nada queda "en cola"
 * sin feedback: si un scan muere, acá se ve el error.
 *
 * Acciones por fila: Reintentar (nuevo escaneo del dominio) y Borrar (el objetivo
 * que se guardó por accidente; si el cliente se creó en este lote, se borra entero).
 */
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { BulkScanResult } from "../types";

type Live = { status: string; total: number; error: string | null };

const TERMINAL = new Set(["done", "error", "interrumpido"]);

function estadoLabel(st: string): { text: string; color: string } {
  switch (st) {
    case "queued": return { text: "en cola", color: "var(--muted)" };
    case "running": return { text: "escaneando…", color: "var(--accent)" };
    case "done": return { text: "completado", color: "var(--new)" };
    case "error": return { text: "error", color: "var(--high)" };
    case "interrumpido": return { text: "interrumpido", color: "var(--medium)" };
    default: return { text: st, color: "var(--muted)" };
  }
}

export function BulkResultsTable({ results, onChanged }: {
  results: BulkScanResult[];
  onChanged?: () => void;          // tras borrar/reintentar (refresca el dashboard)
}) {
  const [rows, setRows] = useState<BulkScanResult[]>(results);
  const [live, setLive] = useState<Record<string, Live>>({});
  const [busyRow, setBusyRow] = useState<number | null>(null);
  const [error, setError] = useState("");
  const liveRef = useRef(live);
  liveRef.current = live;
  const rowsRef = useRef(rows);
  rowsRef.current = rows;

  useEffect(() => { setRows(results); setLive({}); }, [results]);

  // Polling del estado real de cada scan hasta que todos terminen
  useEffect(() => {
    let cancelled = false;
    let timer: number | null = null;

    async function tick() {
      const pending = rowsRef.current.filter((r) => {
        if (!r.scan_id) return false;
        const st = liveRef.current[r.scan_id]?.status;
        return !st || !TERMINAL.has(st);
      });
      if (pending.length === 0) return;          // todos terminales: dejar de pollear
      const updates: Record<string, Live> = {};
      await Promise.all(pending.map(async (r) => {
        try {
          const s = await api.getScan(r.scan_id!);
          updates[r.scan_id!] = { status: s.status, total: s.total_findings, error: s.error_summary };
        } catch { /* scan borrado o red: se reintenta en el próximo tick */ }
      }));
      if (cancelled) return;
      if (Object.keys(updates).length) setLive((prev) => ({ ...prev, ...updates }));
      timer = window.setTimeout(tick, 2500);
    }

    tick();
    return () => { cancelled = true; if (timer) window.clearTimeout(timer); };
  }, [rows]);

  async function retry(r: BulkScanResult, idx: number) {
    if (!r.domain_id) return;
    setBusyRow(idx); setError("");
    try {
      const scan = await api.launchScan(r.domain_id);
      setRows((prev) => prev.map((x, i) => (i === idx ? { ...x, scan_id: scan.id, status: "en cola" } : x)));
      setLive((prev) => ({ ...prev, [scan.id]: { status: scan.status, total: 0, error: null } }));
      onChanged?.();
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusyRow(null); }
  }

  async function remove(r: BulkScanResult, idx: number) {
    const what = r.client_created
      ? `el cliente "${r.client_name}" completo (con su dominio y escaneos)`
      : `el objetivo "${r.domain}" (con sus escaneos)`;
    if (!confirm(`¿Borrar ${what}?`)) return;
    setBusyRow(idx); setError("");
    try {
      if (r.client_created && r.client_id != null) await api.deleteClient(r.client_id);
      else if (r.domain_id != null) await api.deleteDomain(r.domain_id);
      setRows((prev) => prev.filter((_, i) => i !== idx));
      onChanged?.();
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusyRow(null); }
  }

  const counts = rows.reduce((acc, r) => {
    const st = r.scan_id ? (live[r.scan_id]?.status ?? "queued") : "invalid";
    acc[st] = (acc[st] ?? 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  return (
    <div style={{ marginTop: 14 }}>
      <p className="muted" style={{ fontSize: "0.82rem", margin: "0 0 6px" }}>
        {counts.done ? `${counts.done} completado${counts.done !== 1 ? "s" : ""} · ` : ""}
        {counts.running ? `${counts.running} escaneando · ` : ""}
        {counts.queued ? `${counts.queued} en cola · ` : ""}
        {counts.error ? `${counts.error} con error · ` : ""}
        {counts.invalid ? `${counts.invalid} no lanzado${counts.invalid !== 1 ? "s" : ""} · ` : ""}
        {rows.length} en total
      </p>
      {error && <p className="error" style={{ fontSize: "0.82rem" }}>{error}</p>}
      <table>
        <thead><tr><th>Objetivo (normalizado)</th><th>Cliente</th><th>Estado</th><th></th></tr></thead>
        <tbody>
          {rows.map((r, i) => {
            const lv = r.scan_id ? live[r.scan_id] : null;
            const st = r.scan_id ? (lv?.status ?? "queued") : null;
            const meta = st ? estadoLabel(st) : null;
            const terminal = st ? TERMINAL.has(st) : true;
            return (
              <tr key={r.scan_id ?? `${r.target}-${i}`}>
                <td>
                  {r.domain || r.target}
                  {r.domain && r.domain !== r.target.trim() && (
                    <span className="muted" style={{ fontSize: "0.72rem", display: "block" }}
                      title={`Entrada original: ${r.target}`}>← {r.target.length > 48 ? r.target.slice(0, 48) + "…" : r.target}</span>
                  )}
                </td>
                <td>{r.client_id
                  ? <Link to={`/clients/${r.client_id}`}>{r.client_name}</Link>
                  : <span className="muted">—</span>}</td>
                <td>
                  {meta ? (
                    <span style={{ color: meta.color, fontWeight: 600, fontSize: "0.84rem" }}>
                      {meta.text}
                      {st === "done" && lv ? <span className="muted" style={{ fontWeight: 400 }}> · {lv.total} hallazgos</span> : null}
                      {st === "error" && lv?.error && (
                        <span className="muted" style={{ fontWeight: 400, display: "block", fontSize: "0.74rem" }}
                          title={lv.error}>{lv.error.slice(0, 70)}{lv.error.length > 70 ? "…" : ""}</span>
                      )}
                    </span>
                  ) : (
                    <span className="muted" style={{ fontSize: "0.84rem" }}>{r.status}</span>
                  )}
                </td>
                <td style={{ whiteSpace: "nowrap", textAlign: "right" }}>
                  {r.scan_id && st !== "queued" && (
                    <Link to={`/scans/${r.scan_id}`} style={{ fontSize: "0.78rem", marginRight: 8 }}>ver</Link>
                  )}
                  {r.domain_id != null && terminal && (
                    <button className="secondary" disabled={busyRow === i}
                      style={{ padding: "2px 8px", fontSize: "0.74rem", marginRight: 6 }}
                      onClick={() => retry(r, i)}
                      title="Lanza un escaneo nuevo de este dominio">
                      Reintentar
                    </button>
                  )}
                  {/* No ofrecer "Borrar" en filas REUSADAS: ese dominio ya existía
                      (borrarlo desde acá eliminaría datos previos). */}
                  {r.domain_id != null && terminal && !r.reused && (
                    <button className="danger" disabled={busyRow === i}
                      style={{ padding: "2px 8px", fontSize: "0.74rem" }}
                      onClick={() => remove(r, i)}
                      title={r.client_created ? "Borra el cliente creado por este lote" : "Borra este objetivo"}>
                      Borrar
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
