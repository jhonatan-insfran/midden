import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { CollectorInfo } from "../types";

// Etiqueta y orden de las categorías del MODO PASIVO (CAMBIO 3).
const CAT_LABEL: Record<string, string> = {
  dns: "DNS", email: "Correo", subdomain: "Subdominios", infra: "Infraestructura",
  exposure: "Exposición", archive: "Histórico", brand: "Marca / Typosquatting",
  contact: "Contacto", tech: "Tecnología",
};
const CAT_ORDER = ["dns", "email", "subdomain", "infra", "tech", "exposure", "archive", "brand", "contact"];

export function CollectorPicker({ onRun, onCancel, socialMode = false }: {
  onRun: (collectors: string[]) => void;
  onCancel: () => void;
  socialMode?: boolean;
}) {
  const [catalog, setCatalog] = useState<CollectorInfo[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  useEffect(() => {
    api.listCollectors().then((c) => {
      // MODO PASIVO: SOLO fuentes passive del tipo de objetivo correcto.
      // (Las herramientas activas viven en el modo activo, ya no se mezclan acá.)
      const filtered = c.filter(
        (x) =>
          x.classification === "passive" &&
          (socialMode ? x.target_type === "social" : x.target_type === "domain"),
      );
      setCatalog(filtered);
      setSelected(new Set(filtered.filter((x) => x.available).map((x) => x.name)));
    });
  }, [socialMode]);

  // Agrupar por categoría, en el orden definido.
  const groups = useMemo(() => {
    const by: Record<string, CollectorInfo[]> = {};
    for (const c of catalog) (by[c.category] ??= []).push(c);
    const keys = Object.keys(by).sort((a, b) => {
      const ia = CAT_ORDER.indexOf(a), ib = CAT_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    });
    return keys.map((k) => [k, by[k]] as const);
  }, [catalog]);

  function toggle(name: string) {
    const next = new Set(selected);
    next.has(name) ? next.delete(name) : next.add(name);
    setSelected(next);
  }
  const selectAll = () => setSelected(new Set(catalog.filter((c) => c.available).map((c) => c.name)));
  const selectNone = () => setSelected(new Set());

  if (catalog.length === 0) {
    return (
      <div style={{ marginTop: 8 }}>
        <p className="muted" style={{ fontSize: "0.82rem" }}>Cargando fuentes pasivas…</p>
        <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
          <button className="secondary" onClick={onCancel}>Cancelar</button>
        </div>
      </div>
    );
  }

  return (
    <div style={{ marginTop: 4 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
        <h4 style={{ margin: 0, fontSize: "0.85rem", color: "var(--text)" }}>
          {socialMode ? "Fuentes de Social OSINT" : "Fuentes pasivas a consultar"}
        </h4>
        <div style={{ display: "flex", gap: 6 }}>
          <button className="secondary" style={{ fontSize: "0.75rem", padding: "3px 10px" }} onClick={selectAll}>Todas</button>
          <button className="secondary" style={{ fontSize: "0.75rem", padding: "3px 10px" }} onClick={selectNone}>Ninguna</button>
        </div>
      </div>

      {groups.map(([cat, items]) => (
        <div key={cat} style={{ marginBottom: 12 }}>
          <div className="muted" style={{ fontSize: "0.7rem", textTransform: "uppercase", letterSpacing: "0.6px", margin: "0 2px 6px" }}>
            {CAT_LABEL[cat] ?? cat}
          </div>
          <div className="collectors-grid">
            {items.map((c) => {
              const isCli = !!c.install_cmd;
              const hint = !c.available
                ? c.install_cmd
                  ? c.install_cmd
                  : c.requires_key
                    ? `requiere API key: ${c.requires_key}`
                    : "no disponible"
                : isCli
                  ? "CLI · " + (c.modo || "pasivo")
                  : null;
              return (
                <label key={c.name} className={`collector-chip ${c.available ? "" : "disabled"}`}>
                  <input type="checkbox" style={{ width: "auto" }}
                    disabled={!c.available}
                    checked={selected.has(c.name)}
                    onChange={() => toggle(c.name)} />
                  <span style={{ minWidth: 0 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      {c.name}
                      {isCli && (
                        <span style={{
                          fontSize: "0.6rem", fontWeight: 700, letterSpacing: "0.5px",
                          color: "var(--muted)", border: "1px solid var(--border)",
                          borderRadius: 4, padding: "0 4px",
                        }}>CLI</span>
                      )}
                    </span>
                    {hint && (
                      <span className="muted" style={{ fontSize: "0.7rem", display: "block",
                        overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={hint}>
                        {hint}
                      </span>
                    )}
                  </span>
                </label>
              );
            })}
          </div>
        </div>
      ))}

      <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
        <button onClick={() => onRun([...selected])} disabled={selected.size === 0} id="btn-run-collectors">
          Ejecutar {selected.size} fuente{selected.size !== 1 ? "s" : ""}
        </button>
        <button className="secondary" onClick={onCancel}>Cancelar</button>
      </div>
    </div>
  );
}
