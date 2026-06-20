/**
 * Banner "Lote interrumpido" — aparece SOLO si, al reabrir la app, quedó un escaneo
 * masivo a medias por un corte/reinicio.
 *
 * Muestra "Lote interrumpido: X hechos, Y pendientes, Z con error. ¿Reanudar?" y un
 * botón Reanudar que re-corre SOLO lo que falta (los ya hechos no se re-escanean).
 * Tras reanudar, hace polling del progreso hasta terminar.
 */
import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { Batch } from "../types";

export function ResumeBatchBanner({ onChanged }: { onChanged?: () => void }) {
  const [batch, setBatch] = useState<Batch | null>(null);
  const [resuming, setResuming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const timer = useRef<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.latestIncompleteBatch()
      .then((r) => { if (!cancelled) setBatch(r.batch); })
      .catch(() => { /* sin red: el banner no aparece */ });
    return () => { cancelled = true; if (timer.current) window.clearTimeout(timer.current); };
  }, []);

  // Polling del progreso una vez que se reanuda, hasta que el lote termine.
  function poll(id: string) {
    api.getBatch(id).then((b) => {
      setBatch(b);
      const pend = b.counts.pendiente + b.counts.corriendo + b.counts.interrumpido;
      if (pend > 0 && b.status !== "hecho") {
        timer.current = window.setTimeout(() => poll(id), 2500);
      } else {
        setResuming(false);
        onChanged?.();
      }
    }).catch(() => { setResuming(false); });
  }

  async function resume(retryErrors: boolean) {
    if (!batch) return;
    setBusy(true); setError("");
    try {
      const b = await api.resumeBatch(batch.id, retryErrors);
      setBatch(b);
      setResuming(true);
      poll(b.id);
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusy(false); }
  }

  if (!batch) return null;

  const hechos = batch.counts.hecho;
  const pendientes = batch.counts.pendiente + batch.counts.corriendo + batch.counts.interrumpido;
  const errores = batch.counts.error;

  return (
    <div className="panel" style={{ marginBottom: 16, borderColor: "var(--medium)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <div style={{ minWidth: 0 }}>
          <strong style={{ color: "var(--medium)" }}>
            {resuming ? "Reanudando lote…" : "Lote interrumpido"}
          </strong>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: "0.85rem" }}>
            {hechos} hecho{hechos !== 1 ? "s" : ""}, {pendientes} pendiente{pendientes !== 1 ? "s" : ""}, {errores} con error
            {" "}· de {batch.total} objetivos.
            {!resuming && " El escaneo masivo se cortó (cierre/reinicio). ¿Reanudar lo que falta?"}
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {!resuming && (
            <>
              <button onClick={() => resume(false)} disabled={busy} style={{ fontSize: "0.8rem" }}>
                {busy ? "Reanudando…" : "Reanudar pendientes"}
              </button>
              {errores > 0 && (
                <button className="secondary" onClick={() => resume(true)} disabled={busy} style={{ fontSize: "0.8rem" }}
                  title="Reanudar pendientes y además reintentar los que dieron error">
                  Reanudar + reintentar errores
                </button>
              )}
            </>
          )}
          {resuming && (
            <span className="muted" style={{ fontSize: "0.8rem" }}>
              {hechos}/{batch.total} listos…
            </span>
          )}
        </div>
      </div>
      {error && <p className="error" style={{ fontSize: "0.82rem", margin: "8px 0 0" }}>{error}</p>}
    </div>
  );
}
