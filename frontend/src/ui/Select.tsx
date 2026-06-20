// Dropdown PERSONALIZADO (no el del sistema): popup glass oscuro con texto legible,
// acento cian en la opción activa. Reemplaza al <select> nativo (cuyo popup lo pinta
// el SO en blanco). API parecida al nativo: value + onChange(string) + options.
//
// El popup se renderiza en un PORTAL a document.body con position:fixed para que NO
// quede atrapado por el stacking context del panel contenedor (backdrop-filter) ni
// detrás de tablas/paneles hermanos. Se reposiciona en scroll/resize.
import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { ChevronDown, Check } from "lucide-react";

export interface SelectOption { value: string | number; label: ReactNode; text?: string; }

interface Pos { top: number; left: number; width: number; }

export function Select({
  value, options, onChange, placeholder = "Elegí…", ariaLabel, title,
  style, disabled = false, width,
}: {
  value: string | number | null | undefined;
  options: SelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  title?: string;
  style?: CSSProperties;
  disabled?: boolean;
  width?: number | string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [pos, setPos] = useState<Pos | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const popRef = useRef<HTMLDivElement>(null);
  const current = options.find((o) => String(o.value) === String(value));

  function place() {
    const r = btnRef.current?.getBoundingClientRect();
    if (r) setPos({ top: r.bottom + 6, left: r.left, width: r.width });
  }

  useLayoutEffect(() => { if (open) place(); }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      const t = e.target as Node;
      if (ref.current?.contains(t) || popRef.current?.contains(t)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setOpen(false); }
      else if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, options.length - 1)); }
      else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
      else if ((e.key === "Enter" || e.key === " ") && active >= 0) { e.preventDefault(); pick(options[active].value); }
    };
    const reposition = () => place();
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    window.addEventListener("scroll", reposition, true);
    window.addEventListener("resize", reposition);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", reposition, true);
      window.removeEventListener("resize", reposition);
    };
  }, [open, active, options]);

  function pick(v: string | number) { onChange(String(v)); setOpen(false); }

  const popup = open && pos ? createPortal(
    <div
      ref={popRef} className="ac-select-pop" role="listbox"
      style={{ top: pos.top, left: pos.left, width: pos.width }}
    >
      {options.map((o, i) => {
        const sel = String(o.value) === String(value);
        return (
          <div
            key={String(o.value)} role="option" aria-selected={sel}
            className="ac-select-opt" data-on={sel} data-active={i === active}
            onMouseEnter={() => setActive(i)} onClick={() => pick(o.value)}
          >
            <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{o.label}</span>
            {sel && <Check size={14} style={{ flexShrink: 0 }} />}
          </div>
        );
      })}
    </div>,
    document.body,
  ) : null;

  return (
    <div ref={ref} className="ac-select" style={{ position: "relative", width, ...style }}>
      <button
        ref={btnRef} type="button" className="ac-select-trigger" disabled={disabled} title={title}
        aria-haspopup="listbox" aria-expanded={open} aria-label={ariaLabel}
        onMouseDown={(e) => {
          // Toggle en mousedown + preventDefault: corta de raíz el click sintético que un
          // <label> contenedor re-dispara (que cerraría el dropdown recién abierto). El
          // listener de cierre por mousedown ya ignora los mousedown dentro del componente.
          e.preventDefault();
          if (disabled) return;
          setOpen((o) => !o);
          setActive(options.findIndex((o2) => String(o2.value) === String(value)));
        }}
      >
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {current ? current.label : <span style={{ color: "var(--text-faint)" }}>{placeholder}</span>}
        </span>
        <ChevronDown size={15} style={{ flexShrink: 0, transition: "transform .18s", transform: open ? "rotate(180deg)" : "none", color: "var(--text-faint)" }} />
      </button>
      {popup}
    </div>
  );
}
