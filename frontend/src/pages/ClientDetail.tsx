import { useEffect, useState } from "react";
import { Link, useParams, useNavigate } from "react-router-dom";
import { api } from "../api";
import type { Client, Domain, Scan, DomainChanges, ChangeFinding } from "../types";
import { CollectorPicker } from "../components/CollectorPicker";
import { EntityGraph } from "../components/EntityGraph";
import type { RiskLevel } from "../components/RiskSummary";

// ─── Íconos SVG inline ───────────────────────────────────────────────────────
const GlobeIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
    <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
  </svg>
);
const UsersIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/>
    <path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>
  </svg>
);

type TargetType = "domain" | "social";

export function ClientDetail() {
  const { id } = useParams();
  const clientId = Number(id);
  const navigate = useNavigate();

  const [client, setClient] = useState<Client | null>(null);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");   // aviso de dedup (dominio ya existía)
  const [editingName, setEditingName] = useState(false);
  const [nameInput, setNameInput] = useState("");
  const [showGraph, setShowGraph] = useState(false);

  // Form state — tipo de objetivo
  const [targetType, setTargetType] = useState<TargetType>("domain");
  const [newDomain, setNewDomain] = useState("");
  const [authOnFile, setAuthOnFile] = useState(false);
  const [socialHandle, setSocialHandle] = useState("");
  const [socialEmail, setSocialEmail] = useState("");
  const [ruc, setRuc] = useState("");
  const [companyName, setCompanyName] = useState("");

  async function load() {
    try {
      setClient(await api.getClient(clientId));
      setDomains(await api.listDomains(clientId));
    } catch (e) { setError(String(e)); }
  }
  useEffect(() => { load(); }, [clientId]);

  async function addDomain() {
    setNotice("");
    try {
      if (targetType === "domain") {
        if (!newDomain.trim()) return;
        const res = await api.addDomain(clientId, newDomain.trim().toLowerCase(), undefined, authOnFile, "domain");
        if (res.reused && res.message) setNotice(res.message);
        setNewDomain(""); setAuthOnFile(false);
      } else {
        const name = companyName.trim() || socialHandle.trim();
        if (!name) return;
        await api.addDomain(
          clientId,
          name,
          undefined,
          authOnFile,
          "social",
          socialHandle.trim().replace(/^@/, ""),
          socialEmail.trim(),
          ruc.trim(),
        );
        setCompanyName(""); setSocialHandle(""); setSocialEmail(""); setRuc(""); setAuthOnFile(false);
      }
      await load();
    } catch (e) { setError(String(e)); }
  }

  async function removeClient() {
    if (!client) return;
    if (!confirm(`Eliminar el cliente "${client.name}" y TODOS sus dominios, escaneos y hallazgos?`)) return;
    try { await api.deleteClient(client.id); navigate("/clients"); }
    catch (e) { setError(String(e)); }
  }

  function startEdit() { if (!client) return; setNameInput(client.name); setEditingName(true); }
  async function saveEdit() {
    if (!client || !nameInput.trim()) return;
    try { setClient(await api.updateClient(client.id, { name: nameInput.trim() })); setEditingName(false); }
    catch (e) { setError(String(e)); }
  }
  function cancelEdit() { setEditingName(false); setNameInput(""); }

  return (
    <div>
      <div className="crumb"><Link to="/">Inicio</Link> · <Link to="/clients">Clientes</Link> / {client?.name ?? "..."}</div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
          {editingName ? (
            <>
              <input autoFocus value={nameInput} onChange={(e) => setNameInput(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") saveEdit(); if (e.key === "Escape") cancelEdit(); }}
                style={{ fontSize: "1.15rem", fontWeight: 700, maxWidth: 340 }} />
              <button onClick={saveEdit} disabled={!nameInput.trim()}>Guardar</button>
              <button className="secondary" onClick={cancelEdit}>Cancelar</button>
            </>
          ) : (
            <>
              <h2 style={{ margin: 0 }}>{client?.name}</h2>
              <button className="secondary" title="Editar nombre" onClick={startEdit}
                style={{ fontSize: "0.75rem", padding: "4px 10px" }}>Editar</button>
            </>
          )}
        </div>
        {!editingName && <button className="danger" onClick={removeClient}>Eliminar cliente</button>}
      </div>

      {error && <p className="error">{error}</p>}

      {client && <CategoryPicker client={client} onSaved={setClient} />}

      {/* ── Panel de agregar objetivo de investigación ── */}
      <div className="panel">
        <h3>Agregar objetivo de investigación</h3>

        {/* Selector de tipo de objetivo */}
        <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
          <button
            id="btn-target-domain"
            onClick={() => setTargetType("domain")}
            style={{
              display: "flex", alignItems: "center", gap: 6,
              background: targetType === "domain" ? "var(--accent)" : "var(--surface-2)",
              color: targetType === "domain" ? "#fff" : "var(--text-2)",
              border: `1.5px solid ${targetType === "domain" ? "var(--accent)" : "var(--border)"}`,
              borderRadius: 8, padding: "6px 14px", fontWeight: 600, fontSize: "0.85rem", cursor: "pointer",
            }}
          >
            <GlobeIcon /> Dominio Web
          </button>
          <button
            id="btn-target-social"
            onClick={() => setTargetType("social")}
            style={{
              display: "flex", alignItems: "center", gap: 6,
              background: targetType === "social" ? "var(--accent)" : "var(--surface-2)",
              color: targetType === "social" ? "#fff" : "var(--text-2)",
              border: `1.5px solid ${targetType === "social" ? "var(--accent)" : "var(--border)"}`,
              borderRadius: 8, padding: "6px 14px", fontWeight: 600, fontSize: "0.85rem", cursor: "pointer",
            }}
          >
            <UsersIcon /> Solo Redes Sociales
          </button>
        </div>

        {/* Formulario dinámico según tipo */}
        {targetType === "domain" ? (
          <div className="row">
            <div>
              <label>Dominio</label>
              <input value={newDomain} onChange={(e) => setNewDomain(e.target.value)}
                placeholder="ejemplo.com" id="input-domain" />
            </div>
            <div style={{ flex: "0 0 auto" }}>
              <label>Autorización firmada</label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--text)" }}>
                <input type="checkbox" style={{ width: "auto" }}
                  checked={authOnFile} onChange={(e) => setAuthOnFile(e.target.checked)} />
                En archivo
              </label>
            </div>
            <button onClick={addDomain} id="btn-add-domain">Agregar</button>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="row">
              <div>
                <label>Nombre / Razón Social</label>
                <input value={companyName} onChange={(e) => setCompanyName(e.target.value)}
                  placeholder="Empresa SA" id="input-company-name" />
              </div>
              <div>
                <label>Handle de Instagram / Facebook</label>
                <input value={socialHandle} onChange={(e) => setSocialHandle(e.target.value)}
                  placeholder="compumarket_py (sin @)" id="input-social-handle" />
              </div>
            </div>
            <div className="row">
              <div>
                <label>Email del objetivo</label>
                <input type="email" value={socialEmail} onChange={(e) => setSocialEmail(e.target.value)}
                  placeholder="contacto@empresa.com.py" id="input-social-email" />
              </div>
              <div>
                <label>RUC Paraguay</label>
                <input value={ruc} onChange={(e) => setRuc(e.target.value)}
                  placeholder="800123456" id="input-ruc" />
              </div>
              <button onClick={addDomain} id="btn-add-social"
                disabled={!companyName.trim() && !socialHandle.trim()}>
                Agregar
              </button>
            </div>
            <p className="muted" style={{ fontSize: "0.78rem", margin: 0 }}>
              Modo Social OSINT: para empresas sin dominio web propio (solo Instagram, Facebook, etc.).
              Se usarán collectors especializados: búsqueda de username, RUC Paraguay, meta-tags de perfiles públicos.
            </p>
          </div>
        )}
      </div>

      {notice && (
        <p style={{ background: "var(--surface-2)", border: "1px solid var(--medium)",
          color: "var(--text)", borderRadius: 8, padding: "8px 12px", fontSize: "0.85rem" }}>
          ℹ️ {notice}
        </p>
      )}

      {domains.length > 0 && (
        <div style={{ margin: "4px 0 12px" }}>
          <button className={showGraph ? "" : "secondary"} onClick={() => setShowGraph((v) => !v)}>
            {showGraph ? "Ocultar grafo del cliente" : "Ver grafo del cliente"}
          </button>
          {domains.length > 1 && (
            <span className="muted" style={{ marginLeft: 10, fontSize: "0.82rem" }}>
              Une los dominios por lo que comparten (IP, ASN, certificado, enlaces). Los nodos
              compartidos se marcan con ★.
            </span>
          )}
        </div>
      )}

      {showGraph && (
        <div style={{ marginBottom: 16 }}>
          <EntityGraph clientId={clientId} />
        </div>
      )}

      {domains.map((d) => (
        <DomainCard key={d.id} domain={d}
          onScanLaunched={(sid) => navigate(`/scans/${sid}`)}
          onDeleted={load} />
      ))}
      {domains.length === 0 && <p className="muted">Sin objetivos todavía.</p>}
    </div>
  );
}

// ─── Categoría (carpeta) del objetivo — reutilizable, una por objetivo ──
function CategoryPicker({ client, onSaved }: {
  client: Client; onSaved: (c: Client) => void;
}) {
  const [value, setValue] = useState(client.category ?? "");
  const [cats, setCats] = useState<string[]>([]);
  const [saved, setSaved] = useState(false);
  useEffect(() => { api.listClientCategories().then(setCats).catch(() => { /* ignore */ }); }, []);

  async function save() {
    const v = value.trim();
    if (v === (client.category ?? "")) return;
    try { onSaved(await api.updateClient(client.id, { category: v || null })); setSaved(true); setTimeout(() => setSaved(false), 1500); }
    catch { /* ignore */ }
  }
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 16 }}>
      <label style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
        Categoría:
        <input list="cd-categories" value={value} placeholder="sin categoría — elegí o creá una"
          onChange={(e) => setValue(e.target.value)} onBlur={save}
          onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
          style={{ width: 240 }} />
        <datalist id="cd-categories">{cats.map((c) => <option key={c} value={c} />)}</datalist>
      </label>
      {saved && <span style={{ color: "var(--new)", fontSize: "0.8rem" }}>guardada ✓</span>}
    </div>
  );
}

// ─── DomainCard ───────────────────────────────────────────────────────────────
function DomainCard({ domain, onScanLaunched, onDeleted }: {
  domain: Domain;
  onScanLaunched: (scanId: string) => void; onDeleted: () => void;
}) {
  const [scans, setScans] = useState<Scan[]>([]);
  const [picking, setPicking] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [maigretAll, setMaigretAll] = useState(false);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<"scans" | "changes">("scans");
  const [changes, setChanges] = useState<DomainChanges | null>(null);
  const [changesLoading, setChangesLoading] = useState(false);
  // Edición del dominio (se normaliza al guardar: sin www./path, apex)
  const [editingDom, setEditingDom] = useState(false);
  const [domInput, setDomInput] = useState("");
  const [savingDom, setSavingDom] = useState(false);
  const isSocial = domain.target_type === "social";

  async function loadChanges() {
    setChangesLoading(true);
    try { setChanges(await api.domainChanges(domain.id)); }
    catch (e) { setError(String(e)); }
    finally { setChangesLoading(false); }
  }

  async function loadScans() {
    try {
      const data = await api.listDomainScans(domain.id);
      setScans(data);
      // Pre-cargar el diff si hay historia (>=2 escaneos completados), para el badge
      // de la pestaña y para que "Resueltos" esté listo al abrirla.
      if (data.filter((s) => s.status === "done").length >= 2) loadChanges();
    } catch (e) { setError(String(e)); }
  }
  useEffect(() => { loadScans(); }, [domain.id]);

  async function removeDomain() {
    if (!confirm(`Eliminar "${domain.domain}" y todos sus escaneos y hallazgos?`)) return;
    try { await api.deleteDomain(domain.id); onDeleted(); }
    catch (e) { setError(String(e)); }
  }

  async function removeScan(scanId: string, fecha: string) {
    if (!confirm(`Eliminar el escaneo del ${fecha}? Se borran su historial y grafo (los demas escaneos no se tocan).`)) return;
    try { await api.deleteScan(scanId); await loadScans(); onDeleted(); }
    catch (e) { setError(String(e)); }
  }

  async function launch(collectors: string[]) {
    setLaunching(true); setError("");
    try {
      const scan = await api.launchScan(domain.id, collectors.length ? collectors : undefined, maigretAll);
      onScanLaunched(scan.id);
    } catch (e) { setError(String(e)); setLaunching(false); }
  }

  // Guarda el dominio editado (el backend lo normaliza); opcionalmente re-escanea
  async function saveDomain(rescanAfter: boolean) {
    const value = domInput.trim();
    if (!value) return;
    setSavingDom(true); setError("");
    try {
      const updated = await api.updateDomain(domain.id, { domain: value });
      setEditingDom(false);
      onDeleted();   // recarga la lista del cliente (muestra el dominio normalizado)
      if (rescanAfter) {
        const scan = await api.launchScan(updated.id);
        onScanLaunched(scan.id);
      }
    } catch (e) { setError(String(e)); }
    finally { setSavingDom(false); }
  }

  const latestDone = scans.find((s) => s.status === "done") ?? null;

  return (
    <div className="panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div style={{ minWidth: 0 }}>
          {/* Badge de tipo */}
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
            {isSocial ? (
              <span style={{
                display: "inline-flex", alignItems: "center", gap: 4,
                background: "rgba(139,92,246,0.12)", color: "#a78bfa",
                border: "1px solid rgba(139,92,246,0.3)", borderRadius: 6,
                padding: "2px 8px", fontSize: "0.72rem", fontWeight: 700,
              }}>
                <UsersIcon /> Social OSINT
              </span>
            ) : (
              <span style={{
                display: "inline-flex", alignItems: "center", gap: 4,
                background: "rgba(59,130,246,0.1)", color: "#60a5fa",
                border: "1px solid rgba(59,130,246,0.25)", borderRadius: 6,
                padding: "2px 8px", fontSize: "0.72rem", fontWeight: 700,
              }}>
                <GlobeIcon /> Dominio Web
              </span>
            )}
            {domain.authorization_on_file && (
              <span className="badge badge-new" style={{ marginLeft: 4 }}>autorizado</span>
            )}
          </div>

          {/* Nombre principal (editable: corrige www./path y re-escanea) */}
          {editingDom ? (
            <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
              <input autoFocus value={domInput} onChange={(e) => setDomInput(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") saveDomain(false); if (e.key === "Escape") setEditingDom(false); }}
                style={{ fontSize: "0.95rem", width: 260 }} />
              <button onClick={() => saveDomain(false)} disabled={savingDom || !domInput.trim()}
                style={{ padding: "4px 10px", fontSize: "0.78rem" }}>
                {savingDom ? "Guardando…" : "Guardar"}
              </button>
              <button onClick={() => saveDomain(true)} disabled={savingDom || !domInput.trim()}
                title="Guarda el dominio corregido y lanza un escaneo nuevo"
                style={{ padding: "4px 10px", fontSize: "0.78rem" }}>
                Guardar y re-escanear
              </button>
              <button className="secondary" onClick={() => setEditingDom(false)}
                style={{ padding: "4px 10px", fontSize: "0.78rem" }}>Cancelar</button>
              {!isSocial && (
                <span className="muted" style={{ fontSize: "0.72rem", width: "100%" }}>
                  Se normaliza al guardar: sin https://, sin www., sin ruta (queda el dominio, ej. contapy.com.py).
                </span>
              )}
            </div>
          ) : (
            <span style={{ display: "inline-flex", gap: 8, alignItems: "center" }}>
              <strong style={{ fontSize: "1.05rem" }}>{domain.domain}</strong>
              <button className="secondary" title="Editar el dominio (ej. quitar www.) y re-escanear"
                onClick={() => { setDomInput(domain.domain); setEditingDom(true); }}
                style={{ padding: "2px 8px", fontSize: "0.72rem" }}>
                Editar
              </button>
            </span>
          )}

          {/* Campos sociales */}
          {isSocial && (
            <div style={{ marginTop: 6, display: "flex", flexWrap: "wrap", gap: "4px 16px", fontSize: "0.8rem", color: "var(--text-2)" }}>
              {domain.social_handle && <span>@{domain.social_handle}</span>}
              {domain.social_email && <span>{domain.social_email}</span>}
              {domain.ruc && <span>RUC: {domain.ruc}</span>}
            </div>
          )}
        </div>

        <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
          {latestDone && (
            <button onClick={() => onScanLaunched(latestDone.id)} title="Ver el resultado del último escaneo">
              Ver Resultados
            </button>
          )}
          <button className="secondary" onClick={() => setPicking(!picking)} disabled={launching} id={`btn-scan-${domain.id}`}>
            {launching ? "Lanzando..." : (isSocial ? "Escaneo Social" : "Nuevo escaneo pasivo")}
          </button>
          <button className="danger" onClick={removeDomain} title="Eliminar objetivo">Eliminar</button>
        </div>
      </div>

      {/* Opciones del scan */}
      {picking && !launching && (
        <div style={{ marginTop: 12, padding: "12px 16px", background: "var(--surface-2)", borderRadius: 8, border: "1px solid var(--border)" }}>
          {/* Opción Maigret solo para Social OSINT */}
          {isSocial && (
            <div style={{ marginBottom: 12 }}>
              <label style={{ fontWeight: 600, fontSize: "0.85rem", display: "block", marginBottom: 6 }}>
                Profundidad de búsqueda de username (Maigret)
              </label>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  onClick={() => setMaigretAll(false)}
                  style={{
                    padding: "5px 14px", borderRadius: 6, fontSize: "0.8rem", fontWeight: 600,
                    background: !maigretAll ? "var(--accent)" : "var(--surface-3)",
                    color: !maigretAll ? "#fff" : "var(--text-2)",
                    border: `1.5px solid ${!maigretAll ? "var(--accent)" : "var(--border)"}`,
                    cursor: "pointer",
                  }}
                >
                  Rápido — top 500 sitios (~2 min)
                </button>
                <button
                  onClick={() => setMaigretAll(true)}
                  style={{
                    padding: "5px 14px", borderRadius: 6, fontSize: "0.8rem", fontWeight: 600,
                    background: maigretAll ? "#7c3aed" : "var(--surface-3)",
                    color: maigretAll ? "#fff" : "var(--text-2)",
                    border: `1.5px solid ${maigretAll ? "#7c3aed" : "var(--border)"}`,
                    cursor: "pointer",
                  }}
                >
                  Completo — 3,000+ sitios (~15 min)
                </button>
              </div>
            </div>
          )}
          <CollectorPicker onRun={launch} onCancel={() => setPicking(false)} socialMode={isSocial} />
        </div>
      )}

      {error && <p className="error">{error}</p>}

      {scans.length > 0 && (
        <>
          {/* Pestañas internas del dominio: Escaneos | Resueltos */}
          <div style={{ display: "flex", gap: 4, marginTop: 14, borderBottom: "1px solid var(--border)" }}>
            <button onClick={() => setTab("scans")} className={tab === "scans" ? "" : "secondary"}
              style={{ borderRadius: "6px 6px 0 0", padding: "5px 14px", fontSize: "0.82rem",
                       borderBottom: tab === "scans" ? "2px solid var(--accent)" : "2px solid transparent" }}>
              Escaneos ({scans.length})
            </button>
            <button onClick={() => { setTab("changes"); if (!changes && !changesLoading) loadChanges(); }}
              className={tab === "changes" ? "" : "secondary"}
              title="Qué se resolvió desde el escaneo anterior"
              style={{ borderRadius: "6px 6px 0 0", padding: "5px 14px", fontSize: "0.82rem",
                       borderBottom: tab === "changes" ? "2px solid var(--accent)" : "2px solid transparent" }}>
              Resueltos{changes?.available ? ` (${changes.resolved_count})` : ""}
            </button>
          </div>

          {tab === "scans" ? (
            <table style={{ marginTop: 12 }}>
              <thead>
                <tr><th>Fecha</th><th>Modo</th><th>Estado</th><th>Hallazgos</th><th>Nuevos</th><th>Riesgo</th><th></th></tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td>{new Date(s.started_at + "Z").toLocaleString()}</td>
                    <td><span style={{ fontSize: "0.75rem", opacity: 0.7 }}>{s.mode}</span></td>
                    <td>{({ queued: "en cola", running: "escaneando" } as Record<string, string>)[s.status] ?? s.status}</td>
                    <td>{s.total_findings}</td>
                    <td>{s.new_since_last > 0
                      ? <span className="badge badge-new">+{s.new_since_last}</span>
                      : <span className="muted">0</span>}</td>
                    <td>
                      {s.status === "done" && s.exposure_level && (
                        <RiskPill level={s.exposure_level} score={s.exposure_score ?? undefined} />
                      )}
                    </td>
                    <td style={{ whiteSpace: "nowrap", textAlign: "right" }}>
                      <button
                        className="icon-btn danger"
                        title="Eliminar este escaneo"
                        onClick={() => removeScan(s.id, new Date(s.started_at + "Z").toLocaleString())}
                      >×</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <ResueltosPanel changes={changes} loading={changesLoading} onOpenScan={onScanLaunched} />
          )}
        </>
      )}
    </div>
  );
}

// ─── Risk pill ────────────────────────────────────────────────────────────────
const RISK_PILL_META: Record<RiskLevel, { label: string; bg: string; color: string }> = {
  critical: { label: "Crítico", bg: "rgba(229,72,77,0.18)", color: "var(--high)" },
  high:     { label: "Alto",    bg: "rgba(229,72,77,0.12)", color: "#e5484d" },
  medium:   { label: "Medio",   bg: "rgba(224,140,0,0.15)", color: "var(--medium)" },
  low:      { label: "Bajo",    bg: "rgba(212,177,6,0.12)", color: "var(--low)" },
  minimal:  { label: "Mínimo",  bg: "rgba(47,143,78,0.12)", color: "var(--new)" },
};
function RiskPill({ level, score }: { level: RiskLevel; score?: number }) {
  const m = RISK_PILL_META[level];
  return (
    <span style={{
      display: "inline-block", padding: "2px 10px", borderRadius: 20,
      background: m.bg, color: m.color, fontSize: "0.75rem", fontWeight: 700,
      border: `1px solid ${m.color}33`, letterSpacing: "0.3px",
    }}>
      {m.label}{score != null ? ` ${score.toFixed(1)}` : ""}
    </span>
  );
}

// ─── Panel "Resueltos" (qué cambió entre los 2 últimos escaneos del dominio) ───
const CHG_SEV_COLOR: Record<string, string> = {
  high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--text-2)",
};

function ChangeRow({ f }: { f: ChangeFinding }) {
  return (
    <li style={{ display: "flex", alignItems: "baseline", gap: 8, padding: "4px 0" }}>
      <span style={{ width: 8, height: 8, borderRadius: "50%", flexShrink: 0,
        background: CHG_SEV_COLOR[f.severity] ?? "var(--text-2)", transform: "translateY(1px)" }} />
      <span style={{ fontSize: "0.88rem" }}>{f.title}</span>
      <span className="muted" style={{ fontSize: "0.72rem" }}>· {f.category} · {f.source}</span>
    </li>
  );
}

function ResueltosPanel({ changes, loading, onOpenScan }: {
  changes: DomainChanges | null; loading: boolean; onOpenScan: (scanId: string) => void;
}) {
  if (loading) return <p className="muted" style={{ marginTop: 14 }}>Comparando los dos últimos escaneos…</p>;
  if (!changes) return <p className="muted" style={{ marginTop: 14 }}>Sin datos.</p>;
  if (!changes.available) {
    return (
      <p className="muted" style={{ marginTop: 14, fontSize: "0.85rem" }}>
        {changes.reason ?? "Sin datos suficientes."}{" "}
        {typeof changes.scans_done === "number" ? `(Escaneos completados: ${changes.scans_done}/2)` : ""}
        {" "}Re-escaneá el dominio para tener una comparación.
      </p>
    );
  }
  const fmt = (s?: string | null) => (s ? new Date(s + "Z").toLocaleDateString() : "—");
  const chip = (n: number, label: string, color: string) => (
    <div style={{ background: "var(--surface-2)", border: "1px solid var(--border)", borderRadius: 8, padding: "8px 12px", minWidth: 92 }}>
      <div style={{ fontSize: "1.3rem", fontWeight: 800, color }}>{n}</div>
      <div className="muted" style={{ fontSize: "0.72rem" }}>{label}</div>
    </div>
  );
  return (
    <div style={{ marginTop: 14 }}>
      <p className="muted" style={{ fontSize: "0.8rem", margin: "0 0 10px" }}>
        Comparando el escaneo del <b>{fmt(changes.current_scan?.started_at)}</b> contra el del{" "}
        <b>{fmt(changes.previous_scan?.started_at)}</b>.{" "}
        {changes.current_scan && (
          <a onClick={() => onOpenScan(changes.current_scan!.id)} style={{ cursor: "pointer", color: "var(--accent)" }}>
            ver escaneo actual
          </a>
        )}
      </p>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
        {chip(changes.resolved_count, "Resueltos", "var(--new)")}
        {chip(changes.unverified_count, "Sin verificar", "var(--medium)")}
        {chip(changes.new_count, "Nuevos", "var(--high)")}
        {chip(changes.persistent_count, "Persisten", "var(--text-2)")}
      </div>

      <h4 style={{ margin: "0 0 2px", fontSize: "0.92rem", color: "var(--new)" }}>✓ Resueltos (confirmado)</h4>
      <p className="muted" style={{ fontSize: "0.76rem", margin: "0 0 6px" }}>
        Estaban en el escaneo anterior y ya no aparecen; la fuente que los detecta volvió a correr con éxito.
      </p>
      {changes.resolved.length ? (
        <ul style={{ margin: 0, paddingLeft: 2, listStyle: "none" }}>
          {changes.resolved.map((f, i) => <ChangeRow key={i} f={f} />)}
        </ul>
      ) : (
        <p className="muted" style={{ fontSize: "0.82rem", margin: 0 }}>Nada confirmado como resuelto entre estos dos escaneos.</p>
      )}

      {changes.unverified.length > 0 && (
        <>
          <h4 style={{ margin: "16px 0 2px", fontSize: "0.92rem", color: "var(--medium)" }}>⚠ Sin verificar</h4>
          <p className="muted" style={{ fontSize: "0.76rem", margin: "0 0 6px" }}>
            Desaparecieron, pero su fuente no respondió en este escaneo: no se puede confirmar que se hayan arreglado.
          </p>
          <ul style={{ margin: 0, paddingLeft: 2, listStyle: "none" }}>
            {changes.unverified.map((f, i) => <ChangeRow key={i} f={f} />)}
          </ul>
        </>
      )}
    </div>
  );
}
