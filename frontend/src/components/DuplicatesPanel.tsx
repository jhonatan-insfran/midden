/**
 * Panel de DUPLICADOS de dominio — aparece solo si hay duplicados.
 *
 * Detecta dominios con el mismo dominio normalizado en distintos registros/clientes
 * (incluye www. vs apex de datos viejos). "Fusionar" los une hacia el más viejo
 * (canónico) sin perder datos — SOLO dentro del mismo engagement. Los que cruzan
 * engagements se marcan para revisar a mano (no se fusionan automático).
 */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { DuplicatesResponse } from "../types";

export function DuplicatesPanel({ onChanged }: { onChanged?: () => void }) {
  const [data, setData] = useState<DuplicatesResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  async function load() {
    try { setData(await api.duplicates()); }
    catch { /* sin red: el panel no aparece */ }
  }
  useEffect(() => { load(); }, []);

  async function merge() {
    if (!confirm("Fusionar los duplicados del mismo engagement hacia el dominio más viejo? "
      + "Se mueven scans, hallazgos y entidades; no se pierde nada. Los que cruzan engagements no se tocan.")) return;
    setBusy(true); setError(""); setNote("");
    try {
      const r = await api.mergeDuplicates();
      setNote(`Fusionados: ${r.domains_merged} dominio(s) en ${r.groups_merged} grupo(s)`
        + (r.clients_removed ? `, ${r.clients_removed} cliente(s) vacío(s) unificado(s)` : "")
        + (r.cross_engagement_skipped.length
          ? `. Sin tocar (cruzan engagements): ${r.cross_engagement_skipped.join(", ")}` : "."));
      await load();
      onChanged?.();
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
    finally { setBusy(false); }
  }

  if (!data || data.groups.length === 0) {
    return note ? <div className="panel" style={{ marginBottom: 16, borderColor: "var(--new)" }}>
      <strong style={{ color: "var(--new)" }}>✓ Sin duplicados.</strong>{" "}
      <span className="muted" style={{ fontSize: "0.85rem" }}>{note}</span>
    </div> : null;
  }

  return (
    <div className="panel" style={{ marginBottom: 16, borderColor: "var(--medium)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <div>
          <strong style={{ color: "var(--medium)" }}>
            Dominios duplicados: {data.groups.length} grupo{data.groups.length !== 1 ? "s" : ""}
          </strong>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: "0.8rem" }}>
            {data.mergeable_domains > 0
              ? `${data.mergeable_domains} dominio(s) duplicado(s) se fusionarían hacia el más viejo (sin perder datos). `
              : "Nada auto-fusionable. "}
            {data.cross_engagement_groups > 0 &&
              `${data.cross_engagement_groups} grupo(s) cruzan engagements: revisá a mano.`}
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="secondary" onClick={load} disabled={busy} style={{ fontSize: "0.8rem" }}>Actualizar</button>
          {data.mergeable_domains > 0 && (
            <button onClick={merge} disabled={busy} style={{ fontSize: "0.8rem" }}>
              {busy ? "Fusionando…" : `Fusionar ${data.mergeable_domains} duplicado${data.mergeable_domains !== 1 ? "s" : ""}`}
            </button>
          )}
        </div>
      </div>
      {error && <p className="error" style={{ fontSize: "0.82rem" }}>{error}</p>}
      {note && <p className="muted" style={{ fontSize: "0.82rem", color: "var(--new)" }}>{note}</p>}

      <div style={{ marginTop: 10, display: "flex", flexDirection: "column", gap: 10 }}>
        {data.groups.map((g) => (
          <div key={g.normalized} style={{ border: "1px solid var(--border)", borderRadius: 8, padding: "8px 12px" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
              <code style={{ fontSize: "0.85rem", fontWeight: 700 }}>{g.normalized}</code>
              {g.cross_engagement && (
                <span style={{ fontSize: "0.68rem", fontWeight: 700, color: "#b45309",
                  background: "#fffbeb", border: "1px solid #fde68a", borderRadius: 4, padding: "1px 6px" }}>
                  cruza engagements · revisar a mano
                </span>
              )}
            </div>
            <table>
              <tbody>
                {g.members.map((m) => (
                  <tr key={m.domain_id}>
                    <td style={{ width: 220 }}>
                      <Link to={`/clients/${m.client_id}`}>{m.domain}</Link>
                      {m.is_canonical && (
                        <span className="muted" style={{ fontSize: "0.7rem" }}> · canónico (más viejo)</span>
                      )}
                    </td>
                    <td className="muted" style={{ width: 160, fontSize: "0.82rem" }}>{m.client_name}</td>
                    <td className="muted" style={{ fontSize: "0.78rem" }}>
                      {m.scans} scan{m.scans !== 1 ? "s" : ""} · {new Date(m.created_at + "Z").toLocaleDateString()}
                      {m.mergeable && <span style={{ color: "var(--medium)" }}> · se fusiona →</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
      </div>
    </div>
  );
}
