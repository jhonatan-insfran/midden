// Midden — primitivas UI. Regla estricta anti-anidado: <Panel> es la ÚNICA
// superficie glass (nivel 1). Dentro de un Panel NO se anidan más paneles glass:
// el contenido se separa con espaciado, <Divider/> e <Inset/> (superficie plana).
import { useEffect, useRef, useState, type ReactNode, type CSSProperties } from "react";
import { Copy, Check } from "lucide-react";

type Sev = "critical" | "high" | "medium" | "low" | "info";

// Nivel de exposición canónico (mismo que el backend / RiskSummary).
export type RiskLevel = "critical" | "high" | "medium" | "low" | "minimal";
export const RISK_META: Record<RiskLevel, { label: string; c: string }> = {
  critical: { label: "Crítico", c: "var(--sev-critical)" },
  high: { label: "Alto", c: "var(--sev-high)" },
  medium: { label: "Medio", c: "var(--sev-medium)" },
  low: { label: "Bajo", c: "var(--sev-low)" },
  minimal: { label: "Mínimo", c: "var(--sev-info)" },
};

// Badge de exposición con color por nivel (consistente en toda la app).
export function SevPill({ level, score }: { level: RiskLevel; score?: number | null }) {
  const m = RISK_META[level] ?? RISK_META.minimal;
  return (
    <span className="ac-sevpill" style={{ ["--c" as string]: m.c } as CSSProperties}>
      <span className="ac-sevdot" />
      {m.label}
      {score != null && <span className="ac-mono" style={{ fontWeight: 700 }}>{score.toFixed(1)}</span>}
    </span>
  );
}

// Número que cuenta hacia arriba (microinteracción de los stats). Respeta reduced-motion.
export function CountUp({ to, decimals = 0, suffix = "" }: { to: number; decimals?: number; suffix?: string }) {
  const [n, setN] = useState(0);
  const raf = useRef(0);
  useEffect(() => {
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce) { setN(to); return; }
    const dur = 900; let start = 0;
    const tick = (t: number) => {
      if (!start) start = t;
      const p = Math.min((t - start) / dur, 1);
      setN((1 - Math.pow(1 - p, 3)) * to);
      if (p < 1) raf.current = requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf.current);
  }, [to]);
  return <>{n.toFixed(decimals)}{suffix}</>;
}

export function Panel({ children, className = "", style, ...rest }: {
  children: ReactNode; className?: string; style?: CSSProperties;
} & React.HTMLAttributes<HTMLDivElement>) {
  return <div className={`ac-glass ${className}`} style={style} {...rest}>{children}</div>;
}

// Superficie interna PLANA (no glass) para agrupar sin romper la regla de un solo nivel.
export function Inset({ children, className = "", style }: { children: ReactNode; className?: string; style?: CSSProperties }) {
  return <div className={`ac-inset ${className}`} style={style}>{children}</div>;
}

export function Divider({ style }: { style?: CSSProperties }) {
  return <hr className="ac-divider" style={style} />;
}

export function Chip({ children, active = false, onClick, title }: {
  children: ReactNode; active?: boolean; onClick?: () => void; title?: string;
}) {
  return (
    <button className="ac-chip" data-on={active} onClick={onClick} title={title} type="button">
      {children}
    </button>
  );
}

const SEV_META: Record<Sev, { label: string; var: string }> = {
  critical: { label: "Crítico", var: "--sev-critical" },
  high: { label: "Alto", var: "--sev-high" },
  medium: { label: "Medio", var: "--sev-medium" },
  low: { label: "Bajo", var: "--sev-low" },
  info: { label: "Info", var: "--sev-info" },
};

export function Badge({ children, tone = "neutral", sev }: {
  children?: ReactNode; tone?: "neutral" | "accent" | "sev"; sev?: Sev;
}) {
  const color = sev ? `var(${SEV_META[sev].var})` : tone === "accent" ? "var(--accent)" : "var(--text-dim)";
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 6,
      fontSize: 11.5, fontWeight: 600, letterSpacing: 0.3, textTransform: "uppercase",
      padding: "3px 9px", borderRadius: "var(--radius-pill)",
      color, border: `1px solid color-mix(in srgb, ${color} 40%, transparent)`,
      background: `color-mix(in srgb, ${color} 12%, transparent)`,
    }}>
      {sev && <span style={{ width: 6, height: 6, borderRadius: "50%", background: color }} />}
      {children ?? (sev ? SEV_META[sev].label : null)}
    </span>
  );
}

export function IconButton({ icon, label, onClick, done = false }: {
  icon: ReactNode; label: string; onClick?: () => void; done?: boolean;
}) {
  return (
    <button className="ac-iconbtn" data-done={done} onClick={onClick} title={label} aria-label={label} type="button">
      {icon}
    </button>
  );
}

// Bloque de comando mono + IconButton de copiar (ícono, NUNCA la palabra "copiar").
export function CommandBlock({ cmd, tool, note }: { cmd: string; tool?: string; note?: string }) {
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(cmd);
      setDone(true);
      window.setTimeout(() => setDone(false), 1400);
    } catch { /* clipboard no disponible */ }
  }
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        {tool && <span className="ac-mono" style={{ fontSize: 11.5, color: "var(--accent)", letterSpacing: 0.3 }}>{tool}</span>}
        <div style={{ marginLeft: "auto" }}>
          <IconButton
            icon={done ? <Check size={15} /> : <Copy size={15} />}
            label={done ? "Copiado" : "Copiar comando"}
            onClick={copy}
            done={done}
          />
        </div>
      </div>
      <div className="ac-cmd">{cmd}</div>
      {note && <span style={{ fontSize: 12, color: "var(--text-faint)" }}>{note}</span>}
    </div>
  );
}
