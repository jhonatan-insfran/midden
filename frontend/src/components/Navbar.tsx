// Midden — NAVBAR flotante tipo HUD de videojuego. Vidrio nivel 1, pill con
// margen de los bordes. Izquierda: logo. Centro: navegación con indicador de luz que
// DESLIZA entre opciones (framer-motion layoutId). Derecha: toggle Pasivo/Hunter.
// Presentacional (controlado por props) para reusarse igual en preview y en la app.
import { motion, useReducedMotion } from "framer-motion";
import type { ReactNode } from "react";

export interface NavItem { to: string; label: string; icon?: ReactNode; }

export function ModeToggle({ mode, onToggle }: { mode: "passive" | "active"; onToggle: () => void }) {
  const reduce = useReducedMotion();
  const opts: { key: "passive" | "active"; label: string }[] = [
    { key: "passive", label: "Pasivo" },
    { key: "active", label: "Hunter" },
  ];
  return (
    <div
      role="switch"
      aria-checked={mode === "active"}
      onClick={onToggle}
      title="Cambiar entre Pasivo (consultoría) y Hunter (bug bounty)"
      style={{
        display: "inline-flex", padding: 3, gap: 2, cursor: "pointer",
        background: "var(--glass-bg-2)", border: "1px solid var(--glass-border)",
        borderRadius: "var(--radius-pill)",
      }}
    >
      {opts.map((o) => {
        const on = mode === o.key;
        return (
          <span key={o.key} style={{ position: "relative", display: "inline-flex" }}>
            {on && (
              <motion.span
                layoutId="ac-mode-pill"
                transition={reduce ? { duration: 0 } : { type: "spring", stiffness: 380, damping: 32 }}
                style={{
                  position: "absolute", inset: 0, borderRadius: "var(--radius-pill)",
                  background: "var(--accent)", boxShadow: "0 0 18px var(--accent-glow)",
                }}
              />
            )}
            <span style={{
              position: "relative", zIndex: 1, padding: "5px 14px", fontSize: 13, fontWeight: 600,
              color: on ? "var(--bg)" : "var(--text-dim)", transition: "color .25s",
            }}>
              {o.label}
            </span>
          </span>
        );
      })}
    </div>
  );
}

export function Navbar({ items, activeTo, onNavigate, mode, onToggleMode, right }: {
  items: NavItem[];
  activeTo: string;
  onNavigate: (to: string) => void;
  mode?: "passive" | "active";
  onToggleMode?: () => void;
  right?: ReactNode;
}) {
  const reduce = useReducedMotion();
  return (
    <div style={{
      position: "sticky", top: 0, zIndex: 50, padding: "16px 20px 4px",
      display: "flex", justifyContent: "center",
    }}>
      <nav className="ac-glass" style={{
        width: "min(1180px, 100%)", display: "flex", alignItems: "center", gap: 12,
        padding: "10px 14px", boxShadow: "var(--shadow-pop)",
      }}>
        {/* Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: 9, paddingRight: 6, flexShrink: 0 }}>
          <span style={{
            width: 26, height: 26, borderRadius: 8, display: "grid", placeItems: "center",
            background: "var(--accent)", boxShadow: "0 0 16px var(--accent-glow)", color: "var(--bg)",
            fontFamily: "var(--font-display)", fontWeight: 600, fontSize: 16,
          }}>M</span>
          <span className="ac-display" style={{ fontSize: 18, whiteSpace: "nowrap" }}>Midden</span>
        </div>

        {/* Navegación centro — absorbe el espacio; si los ítems no entran, BAJAN a una
            segunda fila centrada (wrap) en vez de recortarse a media palabra. Así el
            cluster derecho nunca se sale del pill y nunca se corta una etiqueta. */}
        <div className="ac-nav-center" style={{
          display: "flex", alignItems: "center", gap: 2, rowGap: 4,
          flex: "1 1 auto", minWidth: 0, flexWrap: "wrap", justifyContent: "center",
        }}>
          {items.map((it) => {
            const on = it.to === activeTo;
            return (
              <button
                key={it.to}
                onClick={() => onNavigate(it.to)}
                className="ac-navitem"
                style={{
                  position: "relative", display: "inline-flex", alignItems: "center", gap: 6,
                  padding: "6px 11px", border: 0, background: "transparent", cursor: "pointer",
                  font: "inherit", fontSize: 13, fontWeight: 500, whiteSpace: "nowrap",
                  color: on ? "var(--text)" : "var(--text-dim)",
                  transition: "color .2s",
                }}
              >
                {on && (
                  <motion.span
                    layoutId="ac-nav-active"
                    transition={reduce ? { duration: 0 } : { type: "spring", stiffness: 400, damping: 34 }}
                    style={{
                      position: "absolute", inset: 0, borderRadius: "var(--radius-sm)",
                      background: "var(--accent-soft)", border: "1px solid color-mix(in srgb, var(--accent) 35%, transparent)",
                    }}
                  />
                )}
                <span style={{ position: "relative", zIndex: 1, display: "inline-flex", alignItems: "center", gap: 6 }}>
                  {it.icon}
                  {it.label}
                </span>
              </button>
            );
          })}
        </div>

        {/* Acciones derecha — no encoge: queda siempre dentro del pill */}
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexShrink: 0 }}>
          {mode && onToggleMode && <ModeToggle mode={mode} onToggle={onToggleMode} />}
          {right}
        </div>
      </nav>
    </div>
  );
}
