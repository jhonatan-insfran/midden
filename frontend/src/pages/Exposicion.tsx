// Búsqueda CROSS-CLIENTE por TIPO de hallazgo: elegí un tipo (p.ej. "breach") y ves qué
// clientes/objetivos lo tienen en su último escaneo completado, con link al scan.
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { FindingTypeMatch } from "../types";
import { SeverityBadge } from "../components/DiffBadge";
import { Select } from "../ui/Select";

// Presets de "tipo de vulnerabilidad" -> filtros de source/category del backend.
interface VulnType { key: string; label: string; sources?: string[]; categories?: string[]; hint?: string; }
const TYPES: VulnType[] = [
  { key: "breach", label: "Filtraciones / brechas de datos (breach)", sources: ["breach_check", "leak_check"],
    hint: "Correos del personal o el dominio aparecen en filtraciones públicas." },
  { key: "creds", label: "Credenciales / secretos expuestos", sources: ["default_creds", "github_secrets"],
    hint: "Claves de API o pares usuario:contraseña en el código público / GitHub." },
  { key: "email", label: "Correo mal configurado (SPF / DMARC)", categories: ["email"],
    hint: "Falta o debilidad de SPF/DMARC: habilita suplantación de correo." },
  { key: "takeover", label: "Subdomain takeover", sources: ["subdomain_takeover"],
    hint: "CNAME colgante hacia un servicio de terceros reclamable." },
  { key: "exposed", label: "Archivos / paneles sensibles expuestos", sources: ["wayback_sensitive"],
    hint: ".env, .git, backups o paneles indexados en Wayback." },
  { key: "tech", label: "Tecnología / CVE", categories: ["tech"],
    hint: "Tecnologías detectadas y CVEs asociadas." },
];

export function Exposicion() {
  const [typeKey, setTypeKey] = useState("breach");
  const [severity, setSeverity] = useState("");
  const [rows, setRows] = useState<FindingTypeMatch[]>([]);
  const [totals, setTotals] = useState({ clients: 0, domains: 0 });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const type = useMemo(() => TYPES.find((t) => t.key === typeKey) ?? TYPES[0], [typeKey]);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    api.searchFindings({
      sources: type.sources,
      categories: type.categories,
      severity: severity || undefined,
    })
      .then((r) => {
        if (!alive) return;
        setRows(r.matches);
        setTotals({ clients: r.total_clients, domains: r.total_domains });
      })
      .catch((e) => { if (alive) setError(String(e.message || e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [typeKey, severity, type]);

  return (
    <div className="wide-page" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: 0 }}>Buscar por tipo de hallazgo</h2>
        <p className="muted" style={{ margin: "4px 0 0", fontSize: "0.85rem" }}>
          Filtrá entre todos tus clientes por tipo de vulnerabilidad y mirá quiénes lo tienen
          en su último escaneo completado.
        </p>
      </div>

      <div className="panel" style={{ display: "flex", gap: 18, alignItems: "flex-end", flexWrap: "wrap", padding: "12px 14px" }}>
        <label style={{ flex: "1 1 340px", margin: 0 }}>
          <div className="muted" style={{ fontSize: "0.78rem", marginBottom: 4 }}>Tipo de vulnerabilidad</div>
          <Select value={typeKey} onChange={setTypeKey} width="100%"
            options={TYPES.map((t) => ({ value: t.key, label: t.label }))} />
        </label>
        <label style={{ margin: 0 }}>
          <div className="muted" style={{ fontSize: "0.78rem", marginBottom: 4 }}>Severidad</div>
          <Select value={severity} onChange={setSeverity} width={150}
            options={[{ value: "", label: "Cualquiera" }, { value: "high", label: "Alta" },
                      { value: "medium", label: "Media" }, { value: "low", label: "Baja" }, { value: "info", label: "Info" }]} />
        </label>
        {type.hint && (
          <div className="muted" style={{ flexBasis: "100%", fontSize: "0.8rem" }}>{type.hint}</div>
        )}
      </div>

      {error && (
        <div className="panel" style={{ borderColor: "var(--high)", padding: 12 }}>
          <p className="error" style={{ margin: 0 }}>{error}</p>
        </div>
      )}

      {loading ? (
        <p className="muted">Buscando…</p>
      ) : (
        <>
          <div className="muted">
            {totals.clients === 0
              ? "Ningún cliente con este tipo de hallazgo en su último escaneo."
              : <><strong style={{ color: "var(--text)" }}>{totals.clients}</strong> cliente{totals.clients !== 1 ? "s" : ""}
                  {" · "}<strong style={{ color: "var(--text)" }}>{totals.domains}</strong> objetivo{totals.domains !== 1 ? "s" : ""}</>}
          </div>

          {rows.length > 0 && (
            <div className="panel" style={{ padding: 0, overflow: "hidden" }}>
              <table style={{ width: "100%" }}>
                <thead>
                  <tr>
                    <th style={{ textAlign: "left" }}>Cliente</th>
                    <th style={{ textAlign: "left" }}>Objetivo</th>
                    <th>Severidad</th>
                    <th>#</th>
                    <th style={{ textAlign: "left" }}>Fuentes</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((m) => (
                    <tr key={m.scan_id}>
                      <td><Link to={`/clients/${m.client_id}`}>{m.client_name}</Link></td>
                      <td className="muted">{m.domain}</td>
                      <td style={{ textAlign: "center" }}><SeverityBadge severity={m.top_severity} /></td>
                      <td style={{ textAlign: "center" }}>{m.count}</td>
                      <td className="muted" style={{ fontSize: "0.8rem" }}>{m.sources.join(", ")}</td>
                      <td><Link to={`/scans/${m.scan_id}`}>ver hallazgos →</Link></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
