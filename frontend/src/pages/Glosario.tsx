// Glosario / Guía (Hunter) — MASTER-DETAIL a ancho completo, tipo app de documentación.
// Izquierda: índice agrupado (Metodología como stepper numerado / Puertos / Web-OWASP),
// el buscador lo filtra. Derecha: panel de lectura ancho con qué/por qué/comando.
// EDUCATIVO: no ejecuta nada. Sin border-left de acento; aviso integrado (no caja-alerta).
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { motion, useReducedMotion } from "framer-motion";
import { ShieldAlert, Search, ArrowRight, ArrowUpRight, Compass } from "lucide-react";
import { GLOSSARY, GLOSSARY_CATEGORIES, RECON_PRINCIPLE } from "../data/glossary";
import type { GlossaryCard, GlossaryKind } from "../data/glossary";
import { Panel, Badge, CommandBlock, Divider } from "../ui/primitives";

const KIND_LABEL: Record<GlossaryKind, string> = {
  recon: "Metodología de Recon", ports: "Puerto / servicio", web: "Web / OWASP",
};
const stripNum = (t: string) => t.replace(/^\d+\.\s*/, "");

// ── Panel de lectura (derecha) ─────────────────────────────────────────────
function Reader({ card, onOpenCard }: { card: GlossaryCard; onOpenCard: (id: string) => void }) {
  const reduce = useReducedMotion();
  return (
    <motion.article
      key={card.id}
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
      style={{ display: "flex", flexDirection: "column", gap: 18 }}
    >
      {/* Encabezado de la entrada */}
      <header style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {card.glossary === "recon" && card.order != null && (
            <span className="ac-mono" style={{ fontSize: 13, color: "var(--accent)" }}>Paso {card.order} / 9</span>
          )}
          <Badge tone="accent">{KIND_LABEL[card.glossary]}</Badge>
        </div>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, flexWrap: "wrap" }}>
          <h1 className="ac-display" style={{ fontSize: 30 }}>{stripNum(card.title)}</h1>
          {card.subtitle && <span style={{ fontSize: 15, color: "var(--text-faint)" }}>{card.subtitle}</span>}
        </div>
        <p style={{ margin: 0, fontSize: 15.5, color: "var(--text-dim)", maxWidth: 760, lineHeight: 1.6 }}>{card.summary}</p>
      </header>

      {/* Principio (solo metodología) — integrado con ícono, SIN barra lateral */}
      {card.glossary === "recon" && (
        <div style={{ display: "flex", gap: 10, alignItems: "flex-start", color: "var(--text-faint)" }}>
          <Compass size={16} style={{ marginTop: 3, flexShrink: 0, color: "var(--accent)" }} />
          <span style={{ fontStyle: "italic", fontSize: 14, maxWidth: 700 }}>{RECON_PRINCIPLE}</span>
        </div>
      )}

      <Divider />

      {/* Secciones — jerarquía por tipografía y espaciado, sin sub-cajas */}
      <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
        {card.sections.map((sec, i) => (
          <section key={i} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <h2 style={{ margin: 0, fontSize: 12.5, fontWeight: 700, letterSpacing: 0.7, textTransform: "uppercase", color: "var(--accent)" }}>{sec.label}</h2>
            {sec.body && <p style={{ margin: 0, fontSize: 14.5, color: "var(--text-dim)", maxWidth: 760, lineHeight: 1.65 }}>{sec.body}</p>}
            {sec.items && (
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 14.5, color: "var(--text-dim)", lineHeight: 1.75, maxWidth: 760 }}>
                {sec.items.map((it, j) => <li key={j}>{it}</li>)}
              </ul>
            )}
            {sec.cmds && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 2 }}>
                {sec.cmds.map((b, j) => <CommandBlock key={j} cmd={b.cmd} tool={b.tool} note={b.note} />)}
              </div>
            )}
          </section>
        ))}
      </div>

      {/* Relacionado */}
      {card.links && card.links.length > 0 && (
        <>
          <Divider />
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div style={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.6, textTransform: "uppercase", color: "var(--text-faint)" }}>Relacionado</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {card.links.map((lk, i) => {
                const inner = <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>{lk.label}{lk.to ? <ArrowRight size={13} /> : lk.url ? <ArrowUpRight size={13} /> : null}</span>;
                if (lk.to) return <Link key={i} to={lk.to} className="ac-chip" style={{ textDecoration: "none", color: "var(--accent)" }}>{inner}</Link>;
                if (lk.card) return <button key={i} className="ac-chip" onClick={() => onOpenCard(lk.card!)} type="button">{lk.label}</button>;
                if (lk.url) return <a key={i} href={lk.url} target="_blank" rel="noopener noreferrer" className="ac-chip" style={{ textDecoration: "none", color: "var(--accent)" }}>{inner}</a>;
                return null;
              })}
            </div>
          </div>
        </>
      )}

      {card.reference && (
        <div style={{ fontSize: 13.5, color: "var(--text-dim)" }}>
          Referencia:{" "}
          <a href={card.reference.url} target="_blank" rel="noopener noreferrer" style={{ color: "var(--accent)", textDecoration: "none" }}>
            {card.reference.label} ↗
          </a>
        </div>
      )}
    </motion.article>
  );
}

export function Glosario() {
  const [query, setQuery] = useState("");
  const [selId, setSelId] = useState<string>(GLOSSARY[0].id);

  const q = query.trim().toLowerCase();
  const matches = (c: GlossaryCard) =>
    !q || (c.title + " " + (c.subtitle ?? "") + " " + c.summary + " " + c.tags.join(" ")).toLowerCase().includes(q);

  // Índice agrupado por categoría (recon ordenado por paso).
  const groups = useMemo(() => GLOSSARY_CATEGORIES.map((cat) => {
    let items = GLOSSARY.filter((c) => c.glossary === cat.key && matches(c));
    if (cat.key === "recon") items = [...items].sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
    return { ...cat, items };
  }), [q]);

  const total = groups.reduce((n, g) => n + g.items.length, 0);
  const selected = GLOSSARY.find((c) => c.id === selId) ?? GLOSSARY[0];

  function openCard(id: string) {
    setSelId(id);
    document.querySelector(".ac-reader-scroll")?.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, width: "100%" }}>
      {/* Cabecera — aviso integrado como chip discreto (no caja-alerta) */}
      <header style={{ display: "flex", alignItems: "flex-end", justifyContent: "space-between", gap: 16, flexWrap: "wrap" }}>
        <div>
          <h1 className="ac-display" style={{ fontSize: 30 }}>Glosario / Guía</h1>
          <p style={{ margin: "6px 0 0", fontSize: 14, color: "var(--text-dim)", maxWidth: 620 }}>
            Referencia mientras trabajás: metodología de recon, puertos/servicios y Web/OWASP. Material educativo.
          </p>
        </div>
        <span title="Los comandos los corrés vos, solo contra objetivos autorizados" style={{
          display: "inline-flex", alignItems: "center", gap: 7, fontSize: 12.5, color: "var(--text-faint)",
          border: "1px solid var(--glass-border)", borderRadius: "var(--radius-pill)", padding: "5px 12px", whiteSpace: "nowrap",
        }}>
          <ShieldAlert size={14} style={{ color: "var(--sev-medium)" }} /> Solo objetivos in-scope
        </span>
      </header>

      {/* Master-detail */}
      <div style={{ display: "grid", gridTemplateColumns: "288px minmax(0, 1fr)", gap: 16, alignItems: "start" }}>
        {/* ── Índice (izquierda) ── */}
        <Panel style={{ padding: 12, position: "sticky", top: 92, maxHeight: "calc(100vh - 116px)", overflowY: "auto", display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ position: "relative" }}>
            <Search size={15} style={{ position: "absolute", left: 11, top: "50%", transform: "translateY(-50%)", color: "var(--text-faint)" }} />
            <input className="ac-input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filtrar índice…" style={{ width: "100%", paddingLeft: 34, fontSize: 13.5 }} />
          </div>

          {groups.map((g) => g.items.length > 0 && (
            <nav key={g.key} style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "2px 6px 6px" }}>
                <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: 0.7, textTransform: "uppercase", color: "var(--text-faint)" }}>{g.label}</span>
                <span className="ac-mono" style={{ fontSize: 11, color: "var(--text-faint)" }}>{g.items.length}</span>
              </div>
              {g.items.map((c) => (
                <button key={c.id} className="ac-idx" data-on={c.id === selId} onClick={() => openCard(c.id)} type="button">
                  {g.key === "recon"
                    ? <span className="ac-stepnum">{c.order}</span>
                    : <span style={{ flexShrink: 0, width: 6, height: 6, borderRadius: "50%", background: c.id === selId ? "var(--accent)" : "var(--glass-border-strong)" }} />}
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{stripNum(c.title)}</span>
                </button>
              ))}
            </nav>
          ))}

          {total === 0 && <div style={{ padding: "8px 6px", fontSize: 13, color: "var(--text-faint)" }}>Sin resultados para “{query}”.</div>}
        </Panel>

        {/* ── Lectura (derecha) ── */}
        <Panel className="ac-reader-scroll" style={{ padding: "26px 30px", minHeight: 480 }}>
          <Reader card={selected} onOpenCard={openCard} />
        </Panel>
      </div>
    </div>
  );
}
