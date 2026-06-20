// Tokens / API Keys (Configuración): cargar, ver ENMASCARADO y borrar tokens. El valor
// en claro nunca vuelve del backend; se guarda en el store local (data/secrets.json,
// fuera del repo). El colector lee de ahí con fallback al .env.
import { useEffect, useState } from "react";
import { KeyRound, Save, Trash2, ShieldCheck, CheckCircle2, XCircle } from "lucide-react";
import { api } from "../api";
import type { SecretStatus, SecretTestResult } from "../types";
import { Panel, Divider } from "../ui/primitives";

function SecretRow({ s, onChange }: { s: SecretStatus; onChange: (s: SecretStatus) => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState<"" | "save" | "del" | "test">("");
  const [msg, setMsg] = useState<string | null>(null);
  const [test, setTest] = useState<SecretTestResult | null>(null);

  async function save() {
    if (!value.trim()) return;
    setBusy("save"); setMsg(null); setTest(null);
    try { onChange(await api.saveSecret(s.key, value.trim())); setValue(""); setMsg("Guardado."); }
    catch (e) { setMsg(e instanceof Error ? e.message : "Error al guardar"); }
    setBusy("");
  }
  async function del() {
    setBusy("del"); setMsg(null); setTest(null);
    try { onChange(await api.deleteSecret(s.key)); setMsg("Borrado."); }
    catch (e) { setMsg(e instanceof Error ? e.message : "Error al borrar"); }
    setBusy("");
  }
  async function probar() {
    setBusy("test"); setMsg(null); setTest(null);
    try { setTest(await api.testSecret(s.key)); }
    catch (e) { setTest({ ok: false, detail: e instanceof Error ? e.message : "Error" }); }
    setBusy("");
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span style={{ fontWeight: 600, color: "var(--text)", fontSize: 14 }}>{s.label}</span>
        {s.configured ? (
          <span style={{
            display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 600,
            color: "var(--accent)", border: "1px solid color-mix(in srgb, var(--accent) 35%, transparent)",
            background: "var(--accent-soft)", borderRadius: "var(--radius-pill)", padding: "3px 10px",
          }}>
            <span className="ac-mono">{s.masked}</span>
            <span style={{ color: "var(--text-faint)", fontWeight: 500 }}>· {s.source === "local" ? "guardado" : ".env"}</span>
          </span>
        ) : (
          <span style={{ fontSize: 12, color: "var(--text-faint)", border: "1px solid var(--glass-border)", borderRadius: "var(--radius-pill)", padding: "3px 10px" }}>
            no configurado
          </span>
        )}
      </div>
      {s.hint && <p style={{ margin: 0, fontSize: 12.5, color: "var(--text-faint)" }}>{s.hint}</p>}
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <input
          className="ac-input" type="password" autoComplete="off" spellCheck={false}
          value={value} onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && save()}
          placeholder={s.configured ? "Pegá un valor nuevo para reemplazar…" : "Pegá el token…"}
          style={{ flex: "1 1 280px", minWidth: 0, fontFamily: "var(--font-mono)", fontSize: 13 }}
        />
        <button className="ac-btn ac-btn--accent" onClick={save} disabled={!value.trim() || busy === "save"}
          style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
          <Save size={14} /> {busy === "save" ? "Guardando…" : "Guardar"}
        </button>
        {s.configured && (
          <button className="ac-btn" onClick={del} disabled={busy === "del"}
            style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
            <Trash2 size={14} /> Borrar
          </button>
        )}
        {s.can_test && s.configured && (
          <button className="ac-btn" onClick={probar} disabled={busy === "test"}
            style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
            <ShieldCheck size={14} /> {busy === "test" ? "Probando…" : "Probar"}
          </button>
        )}
      </div>
      {msg && <span style={{ fontSize: 12.5, color: "var(--text-dim)" }}>{msg}</span>}
      {test && (
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5, color: test.ok ? "var(--sev-low)" : "var(--sev-high)" }}>
          {test.ok ? <CheckCircle2 size={14} /> : <XCircle size={14} />} {test.detail}
        </span>
      )}
    </div>
  );
}

export function TokensPanel() {
  const [secrets, setSecrets] = useState<SecretStatus[] | null>(null);
  useEffect(() => { api.listSecrets().then(setSecrets).catch(() => setSecrets([])); }, []);
  function update(st: SecretStatus) {
    setSecrets((prev) => prev?.map((x) => (x.key === st.key ? st : x)) ?? prev);
  }

  return (
    <Panel style={{ padding: 20, marginBottom: 16 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
        <KeyRound size={18} style={{ color: "var(--accent)" }} />
        <h3 style={{ margin: 0, fontSize: 16, color: "var(--text)" }}>Tokens / API Keys</h3>
      </div>
      <p style={{ margin: "0 0 16px", fontSize: 13, color: "var(--text-dim)", maxWidth: 640 }}>
        Se guardan en el almacenamiento local de la app (fuera del repo) y se muestran siempre
        enmascarados. El colector los lee de acá; si no hay, cae al <span className="ac-mono">.env</span>.
        El valor en claro nunca se muestra ni se envía a ningún reporte.
      </p>
      {secrets === null ? (
        <p style={{ fontSize: 13, color: "var(--text-faint)" }}>Cargando…</p>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {secrets.map((s, i) => (
            <div key={s.key} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {i > 0 && <Divider />}
              <SecretRow s={s} onChange={update} />
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}
