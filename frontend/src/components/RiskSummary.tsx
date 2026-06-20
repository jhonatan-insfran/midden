/**
 * RiskSummary — Panel de análisis rápido generado por reglas locales.
 * No requiere IA: aplica heurísticas sobre los findings para producir
 * un nivel de exposición y bullets accionables en segundos.
 */
import { useMemo } from "react";
import type { Finding, Scan } from "../types";

// ── Tipos internos ──────────────────────────────────────────────────────────

type RiskLevel = "critical" | "high" | "medium" | "low" | "minimal";

interface Bullet {
  text: string;
  level: "critical" | "high" | "medium" | "low" | "ok";
}

interface RiskResult {
  level: RiskLevel;
  score: number; // 0–10
  bullets: Bullet[];
}

// ── Lógica de reglas ────────────────────────────────────────────────────────

// Pesos del puntaje (severidad-driven, rendimientos decrecientes). IDÉNTICOS a compute_exposure +
// confidence.py (Python). El score lo domina la severidad CONFIRMADA, PESADA POR CONFIANZA:
// posible casi no pesa (no infla); info=0; low techo bajo.
const HIGH_MAX = 7.5, HIGH_DECAY = 0.5, MED_MAX = 2.5, MED_DECAY = 0.75, LOW_EACH = 0.03, LOW_CAP = 0.5;
const W_HIGH = { confirmado: 1.0, probable: 0.5, posible: 0.15 } as const;
const W_MED = { confirmado: 1.0, probable: 1.0, posible: 0.3 } as const;
const CONFIRMED_SOURCES = new Set([
  "leak_check", "breach_check", "github_secrets", "default_creds", "subdomain_takeover", "hudsonrock_cavalier",
]);

type Conf = "confirmado" | "probable" | "posible";
// Confianza unificada — ESPEJO de app/core/confidence.py. Usa el campo del backend si vino; si no,
// la deriva igual (categoría/fuente/título) para no diverger del número canónico.
function confidenceOf(f: Finding): Conf {
  if (f.confidence === "confirmado" || f.confidence === "probable" || f.confidence === "posible") return f.confidence;
  const src = (f.source || "").toLowerCase();
  const fp = (f.fingerprint || "").toLowerCase();
  const sev = (f.severity || "").toLowerCase();
  const cat = (f.category || "").toLowerCase();
  const t = `${f.title || ""} ${f.evidence || ""}`.toLowerCase();
  if (cat === "archive" || fp.includes("wayback_sensitive_hist")) return t.includes("accesible hoy") ? "confirmado" : "posible";
  if (fp.includes("|kev|") || t.includes("cisa kev")) return t.includes("no confirmada") ? "posible" : "confirmado";
  if (fp.includes("cve_potential") || fp.startsWith("tech|cve|") || fp.startsWith("infra|cve|") || (t.includes("cve") && t.includes("potencial"))) return "posible";
  if (src === "internetdb" || src === "reverse_ip") return /no confirmada|hosting compartido|comparte ip/.test(t) ? "posible" : "probable";
  if (cat === "brand" || fp.startsWith("brand|")) return /armad|activ/.test(t) ? "probable" : "posible";
  if (src.includes("dork") && (fp.includes("manual") || /sin validar|revisi/.test(t))) return "posible";
  if (src === "reputation") return sev === "high" ? "confirmado" : sev === "medium" ? "probable" : "posible";
  if (CONFIRMED_SOURCES.has(src)) return "confirmado";
  return "probable";
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function computeRisk(findings: Finding[], _scan?: Scan): RiskResult {
  const bullets: Bullet[] = [];

  const byCategory = (cat: string) => findings.filter((f) => f.category === cat);
  const bySev = (sev: string) => findings.filter((f) => f.severity === sev);

  const highFindings = bySev("high");
  const confirmedHighs = highFindings.filter((f) => confidenceOf(f) === "confirmado");
  const potentialHighs = highFindings.filter((f) => confidenceOf(f) !== "confirmado");  // probable + posible
  const mediums = bySev("medium");
  const lows = bySev("low");
  const emailFindings = byCategory("email");
  const infraFindings = byCategory("infra");
  const subdomains = byCategory("subdomain");
  const archiveFindings = byCategory("archive");

  // ── Puntaje: severidad-driven, PESADO POR CONFIANZA, rendimientos decrecientes (info=0) ──
  const effHigh = highFindings.reduce((s, f) => s + W_HIGH[confidenceOf(f)], 0);
  const effMed = mediums.reduce((s, f) => s + W_MED[confidenceOf(f)], 0);
  const highScore = effHigh > 0 ? HIGH_MAX * (1 - Math.pow(HIGH_DECAY, effHigh)) : 0;
  const medScore = effMed > 0 ? MED_MAX * (1 - Math.pow(MED_DECAY, effMed)) : 0;
  const lowScore = Math.min(lows.length * LOW_EACH, LOW_CAP);
  const score = highScore + medScore + lowScore;

  // ── Bullets explicativos (cualitativos; NO mueven el score) ───────────────
  const dmarcMissing = emailFindings.some((f) => /dmarc/i.test(f.title) && /ausente/i.test(f.title) && f.severity === "high");
  const leakFindings = findings.filter((f) => f.source === "leak_check");
  if (confirmedHighs.length > 0)
    bullets.push({ text: `${confirmedHighs.length} hallazgo${confirmedHighs.length > 1 ? "s" : ""} de severidad ALTA confirmada (breach/KEV/credenciales/takeover)`, level: "critical" });
  if (potentialHighs.length > 0)
    bullets.push({ text: `${potentialHighs.length} hallazgo${potentialHighs.length > 1 ? "s" : ""} de severidad alta (probable/posible)`, level: "high" });
  if (leakFindings.some((f) => f.severity === "high"))
    bullets.push({ text: "Credenciales filtradas con contraseñas — riesgo de acceso no autorizado", level: "critical" });
  if (dmarcMissing)
    bullets.push({ text: "DMARC ausente — spoofing de correo posible", level: "high" });
  if (mediums.length > 0)
    bullets.push({ text: `${mediums.length} hallazgo${mediums.length > 1 ? "s" : ""} de severidad media`, level: "medium" });
  const sharedCerts = infraFindings.filter((f) => /shared.cert|comparte cert/i.test(f.title) || /pivote/i.test(f.description ?? ""));
  if (sharedCerts.length > 0)
    bullets.push({ text: `${sharedCerts.length} dominio${sharedCerts.length > 1 ? "s" : ""} comparte${sharedCerts.length === 1 ? "" : "n"} certificado — posible pivote`, level: "medium" });
  if (subdomains.length > 20)
    bullets.push({ text: `${subdomains.length} subdominios en el inventario (contexto, no eleva el riesgo)`, level: "low" });
  if (archiveFindings.length > 10)
    bullets.push({ text: `${archiveFindings.length} rutas históricas en Wayback (contexto)`, level: "low" });

  // ── Positivos ─────────────────────────────────────────────────────────────
  const hasSecurityTxt = findings.some((f) => /security\.txt/i.test(f.title));
  const hasRobots = findings.some((f) => /robots\.txt/i.test(f.title));
  if (hasSecurityTxt && hasRobots && !dmarcMissing) {
    bullets.push({text: "Archivos estándar (robots.txt, security.txt) presentes y política de correo configurada", level: "ok" });
  } else if (hasSecurityTxt || hasRobots) {
    bullets.push({text: "Archivos web estándar presentes (robots.txt / security.txt)", level: "ok" });
  }

  if (bullets.length === 0 && findings.length === 0) {
    bullets.push({text: "Sin hallazgos suficientes para generar análisis", level: "ok" });
  } else if (bullets.length === 0) {
    bullets.push({text: "Sin alertas críticas detectadas en este escaneo", level: "ok" });
  }

  // ── Nivel final ───────────────────────────────────────────────────────────
  const s = Math.min(score, 10);
  return { level: levelFromScore(s), score: Math.round(s * 10) / 10, bullets };
}

/**
 * Mapea un puntaje 0–10 a un nivel de exposición. Fuente UNICA de las bandas:
 * la usan tanto el panel detallado (computeRisk) como la estimacion del
 * dashboard (quickRiskLevel), para que la lista y el detalle nunca se contradigan.
 *
 * Severidad-driven: CRÍTICO solo con varios high confirmados; 1 high+higiene = MEDIO.
 * DEBE coincidir con los umbrales de config (exposure_thresholds) del backend.
 */
export function levelFromScore(score: number): RiskLevel {
  const s = Math.min(Math.max(score, 0), 10);
  if (s >= 9) return "critical";  // CRÍTICO (extremo)
  if (s >= 7) return "high";      // ALTO    (2+ high)
  if (s >= 4) return "medium";    // MEDIO   (1 high + higiene)
  if (s >= 2) return "low";       // BAJO
  return "minimal";               // MÍNIMO
}

// ── Presentación ─────────────────────────────────────────────────────────────

const LEVEL_META: Record<RiskLevel, { label: string; color: string; trackColor: string }> = {
  critical: { label: "CRÍTICO", color: "var(--high)", trackColor: "rgba(229,72,77,0.18)" },
  high:     { label: "ALTO",    color: "#e5484d",     trackColor: "rgba(229,72,77,0.12)" },
  medium:   { label: "MEDIO",   color: "var(--medium)", trackColor: "rgba(224,140,0,0.15)" },
  low:      { label: "BAJO",    color: "var(--low)",  trackColor: "rgba(212,177,6,0.12)" },
  minimal:  { label: "MÍNIMO",  color: "var(--new)",  trackColor: "rgba(47,143,78,0.12)" },
};

const BULLET_COLOR: Record<Bullet["level"], string> = {
  critical: "var(--high)",
  high: "#e5484d",
  medium: "var(--medium)",
  low: "var(--low)",
  ok: "var(--new)",
};

export function RiskSummary({ findings, scan }: { findings: Finding[]; scan: Scan }) {
  // Los bullets (el "por qué") se calculan local; el PUNTAJE y la ETIQUETA salen del valor
  // CANÓNICO guardado en el scan (única fuente de verdad). Fallback al cálculo local solo si
  // el scan aún no tiene puntaje guardado (legacy sin backfill / en curso).
  const risk = useMemo(() => computeRisk(findings, scan), [findings, scan]);
  const score = scan.exposure_score ?? risk.score;
  const level = (scan.exposure_level as RiskLevel | null) ?? risk.level;
  const meta = LEVEL_META[level];
  const pct = (score / 10) * 100;

  return (
    <div className="risk-panel" style={{ borderColor: meta.color, background: meta.trackColor }}>
      <div className="risk-header">
        <div>
          <span className="risk-label-sm">Nivel de exposición</span>
          <span className="risk-level-badge" style={{ color: meta.color }}>
            {meta.label}
          </span>
        </div>
        <div className="risk-score-block">
          <span className="risk-score-num" style={{ color: meta.color }}>{score.toFixed(1)}</span>
          <span className="risk-score-denom">/10</span>
        </div>
      </div>

      <div className="risk-bar-track">
        <div
          className="risk-bar-fill"
          style={{ width: `${pct}%`, background: meta.color }}
        />
      </div>

      <ul className="risk-bullets">
        {risk.bullets.map((b, i) => (
          <li key={i} style={{ color: BULLET_COLOR[b.level] }}>
            <span className="risk-bullet-dot" style={{ background: BULLET_COLOR[b.level] }} />
            <span className="risk-bullet-text">{b.text}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// NOTA: el puntaje de exposición CANÓNICO se calcula y guarda en el backend
// (app/core/exposure.py) y se expone como scan.exposure_score / exposure_level. Todas
// las vistas (resultado, fila de escaneo, tarjeta de cliente) leen ESE valor — única
// fuente de verdad. computeRisk() de arriba solo arma los bullets explicativos del panel
// (su puntaje no se muestra). Se eliminó la estimación liviana por stats (quickRisk*),
// que subvaluaba y contradecía al cálculo completo.

export type { RiskLevel };
