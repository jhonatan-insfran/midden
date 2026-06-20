/**
 * Tarjeta de script copiable. El texto es editable (para completar placeholders
 * como [nombre] antes de copiar) y el botón copia el contenido actual al portapapeles.
 */
import { useEffect, useState } from "react";

export function ScriptCard({ label, text }: { label?: string; text: string }) {
  const [value, setValue] = useState(text);
  const [copied, setCopied] = useState(false);

  // Si cambia el texto base (ej. se cambia de cliente o de etapa), refrescar.
  useEffect(() => { setValue(text); }, [text]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Fallback simple si clipboard no está disponible
      const ta = document.createElement("textarea");
      ta.value = value; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch {}
      document.body.removeChild(ta);
    }
  }

  const rows = Math.min(9, Math.max(2, value.split("\n").length + Math.floor(value.length / 70)));

  return (
    <div className="script-card">
      <div className="script-head">
        {label ? <span className="script-label">{label}</span> : <span />}
        <button className="secondary script-copy" onClick={copy}>
          {copied ? "Copiado!" : "Copiar"}
        </button>
      </div>
      <textarea
        className="script-text"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        rows={rows}
        spellCheck={false}
      />
    </div>
  );
}
