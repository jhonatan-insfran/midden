"""Clasificador de sector/tipo de sitio — reglas deterministas y explicables.

No usa red ni ML. Razona sobre senales que YA recolectamos para cada dominio:
  - titulo, meta description, OG y encabezados de la homepage (collector site_meta)
  - actividad economica del RUC (collector ruc_py) — la senal MAS confiable
  - tecnologias detectadas (tech_fingerprint / http_headers)
  - el propio nombre del dominio

Asigna el sector con mayor puntaje ponderado (el RUC pesa mas que una keyword en el
cuerpo). Devuelve tambien un score de confianza para revisar a mano los dudosos.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from bs4 import BeautifulSoup

# Señales léxicas de tienda online (acentos incluidos; se buscan en minúscula).
# Compartido con el collector site_meta para clasificar tipo de sitio.
ECOMMERCE_HINTS = (
    "carrito", "add to cart", "añadir al carrito", "agregar al carrito",
    "comprar ahora", "comprar online", "checkout", "finalizar compra", "mi cuenta",
    "woocommerce", "shopify", "vtex", "prestashop", "magento", "tiendanube",
    "tienda online", "carro de compras", "mercadopago", "medios de pago",
    "agregar al carro", "ver carrito", "catálogo de productos",
)

SECTORS = [
    "salud", "farmaceutica", "educacion", "financiero", "legal", "gobierno", "retail",
    "gastronomia", "industria", "tecnologia", "inmobiliaria", "turismo",
    "medios", "ong", "otro",
]

SITE_TYPES = ["institucional", "ecommerce", "blog", "portal", "landing", "desconocido"]

# Keywords por sector (sin acentos, en minuscula). Coinciden por substring.
SECTOR_KEYWORDS: dict[str, list[str]] = {
    "salud": [
        "clinica", "sanatorio", "salud", "medic", "odontolog", "dental",
        "laboratorio", "hospital", "prepaga", "consultorio", "pediatr",
        "cardiolog", "oftalmolog", "fisioterap", "kinesiolog", "diagnostic",
        "radiolog", "oncolog", "traumatolog", "urgencias", "emergencias medicas",
        "obra social", "seguro medico", "nutricion", "psicolog", "vacuna",
    ],
    # Adyacente a salud pero categoría propia (laboratorios, farmacias, droguerías,
    # distribuidoras de medicamentos). Prioriza el RUC (peso 6) cuando exista. "farmac"
    # salió de salud para que farmacias/droguerías caigan acá. "laboratorio" se comparte
    # con salud (labs clínicos): un lab FARMACÉUTICO suma además farmaceutic/farma/
    # medicament y gana; un lab de análisis clínico no, y queda en salud.
    "farmaceutica": [
        "farmacia", "farmaceutic", "drogueria", "botica", "laboratorio",
        "medicament", "distribuidora de medicamentos", "venta de medicamentos",
        "productos farmaceuticos", "industria farmaceutica", "farmacovigilancia",
        "principios activos", "vademecum", "droga", "perfumeria y farmacia", "farma",
    ],
    "educacion": [
        "colegio", "universidad", "instituto", "escuela", "educa", "academ",
        "facultad", "aprende", "curso", "capacitacion", "formacion", "posgrado",
        "bachillerato", "preescolar", "docente", "alumno", "estudiante", "campus",
    ],
    "financiero": [
        "banco", "financ", "credito", "prestamo", "cooperativa", "casa de cambio",
        "cambios", "inversion", "fintech", "billetera", "bursatil", "aseguradora",
        "seguros", "tarjeta de credito", "caja de ahorro", "microfinanzas",
    ],
    "legal": [
        "abogad", "estudio juridico", "juridic", "notari", "escriban", "derecho",
        "litig", "tributari", "propiedad intelectual", "bufete",
    ],
    "gobierno": [
        "municipalidad", "ministerio", "gobierno", "gobernacion", "secretaria de",
        "direccion nacional", "poder judicial", "congreso", "intendencia",
        "municipal", "estatal", "viceministerio", ".gov", ".gob",
    ],
    "retail": [
        "tienda", "shop", "ecommerce", "supermercado", "mayorista", "minorista",
        "distribuidora", "importadora", "electrodomestic", "ferreteria", "libreria",
        "boutique", "catalogo", "ofertas", "comercializadora", "casa comercial",
    ],
    "gastronomia": [
        "restaurant", "resto", "gastronom", "cafeteria", "pizzeria", "parrilla",
        "delivery", "menu", "heladeria", "panaderia", "confiteria", "catering",
        "comida", "bar y", "lomiteria", "hamburgues",
    ],
    "industria": [
        "industria", "fabrica", "manufactur", "metalurgic", "construccion",
        "constructora", "agropecuari", "ganaderia", "frigorific", "produccion",
        "ingenieria", "maquinaria", "logistica", "transporte de carga", "quimica",
        "agroindustria", "silos", "acopio",
    ],
    "tecnologia": [
        "software", "tecnologia", "sistemas", "desarrollo web", "soluciones digitales",
        "datacenter", "hosting", "cloud", "ciberseguridad", "informatica", "startup",
        "consultora tecnologica", "telecomunicaciones", "proveedor de internet",
        "desarrollo de aplicaciones",
    ],
    "inmobiliaria": [
        "inmobiliaria", "propiedades", "bienes raices", "alquiler de", "venta de casas",
        "terrenos", "loteamiento", "desarrollos inmobiliarios", "departamentos en venta",
    ],
    "turismo": [
        "hotel", "turismo", "agencia de viajes", "posada", "hospedaje", "resort",
        "cabañas", "excursion", "paquetes turisticos", "alojamiento",
    ],
    "medios": [
        "diario", "noticias", "radio", "television", "prensa", "periodico", "revista",
        "portal de noticias", "medio de comunicacion", "ultimo momento",
    ],
    "ong": [
        "fundacion", "ong", "asociacion civil", "sin fines de lucro",
        "organizacion social", "voluntariado", "donaciones",
    ],
}

# Pesos por fuente de la senal (el RUC es lo mas confiable)
_W = {"ruc": 6, "title": 3, "meta": 3, "og": 2, "headings": 2, "domain": 2, "body": 1}


@dataclass
class ClassificationResult:
    sector: str
    site_type: str
    confidence: float                 # 0..1 (proporcion del puntaje del ganador)
    scores: dict[str, int] = field(default_factory=dict)


def _norm(s: str | None) -> str:
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    return s.lower()


def _count_hits(text: str, kw: str) -> int:
    if not text or not kw:
        return 0
    return text.count(kw)


def classify_with_confidence(signals: dict) -> ClassificationResult:
    """Clasifica a partir de un dict de senales. Claves esperadas (todas opcionales):
    title, meta, og, headings, body, ruc_activity, domain, ecommerce(bool), tech(list)."""
    fields = {
        "ruc": _norm(signals.get("ruc_activity")),
        "title": _norm(signals.get("title")),
        "meta": _norm(signals.get("meta")) + " " + _norm(signals.get("keywords")),
        "og": _norm(signals.get("og")),
        "headings": _norm(signals.get("headings")),
        "domain": _norm(signals.get("domain")),
        "body": _norm(signals.get("body")),
    }

    scores: dict[str, int] = {sec: 0 for sec in SECTORS if sec != "otro"}
    for sector, kws in SECTOR_KEYWORDS.items():
        total = 0
        for kw in kws:
            kwn = _norm(kw)
            for fkey, weight in _W.items():
                total += weight * _count_hits(fields[fkey], kwn)
        scores[sector] = total

    best_sector = max(scores, key=lambda k: scores[k]) if scores else "otro"
    best_score = scores.get(best_sector, 0)
    total_score = sum(scores.values())
    if best_score <= 0:
        best_sector = "otro"
        confidence = 0.0
    else:
        confidence = round(best_score / total_score, 3) if total_score else 0.0

    site_type = _classify_site_type(signals, fields, best_sector)
    return ClassificationResult(sector=best_sector, site_type=site_type,
                                confidence=confidence, scores=scores)


def _classify_site_type(signals: dict, fields: dict, sector: str) -> str:
    title = fields["title"]
    domain = fields["domain"]
    body = fields["body"]
    blob = " ".join([title, fields["meta"], fields["headings"], body])

    has_any = bool(title or body or fields["meta"] or fields["og"])
    if not has_any and not signals.get("ruc_activity"):
        return "desconocido"

    if signals.get("ecommerce") is True:
        return "ecommerce"

    if "blog" in domain or "blog" in title or "/blog" in body:
        return "blog"

    if sector == "medios" or any(w in blob for w in ("portal de noticias", "ultimo momento", "iniciar sesion", "intranet", "portal del")):
        return "portal"

    # Pagina con muy poco contenido = landing
    if body and len(body) < 220:
        return "landing"

    if has_any:
        return "institucional"
    return "desconocido"


def classify_domain(signals: dict) -> tuple[str, str]:
    """Version simple: devuelve (sector, site_type)."""
    r = classify_with_confidence(signals)
    return r.sector, r.site_type


# ── Extraccion de senales desde HTML crudo (reusado por site_meta y discovery) ──

def extract_site_signals(html: str, domain: str) -> dict:
    """Parsea el HTML de una homepage y devuelve el dict de senales que consume
    classify_with_confidence: title, meta, keywords, og, headings, ecommerce, body, domain.
    Funcion pura (sin red): la usan el collector site_meta (en vivo) y el descubridor."""
    signals: dict = {"domain": domain, "tech": []}
    if not html:
        return signals

    soup = BeautifulSoup(html[:400_000], "lxml")

    title = soup.title.get_text(strip=True) if soup.title else ""

    meta_desc = ""
    m = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if m and m.get("content"):
        meta_desc = m["content"].strip()

    keywords_meta = ""
    mk = soup.find("meta", attrs={"name": re.compile(r"^keywords$", re.I)})
    if mk and mk.get("content"):
        keywords_meta = mk["content"].strip()

    og_vals: list[str] = []
    for t in soup.find_all("meta"):
        prop = (t.get("property") or t.get("name") or "").lower()
        if prop.startswith("og:") and t.get("content"):
            og_vals.append(t["content"].strip())
    og_text = " | ".join(og_vals[:8])

    headings = " | ".join(
        h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2"])[:10]
        if h.get_text(strip=True)
    )

    body_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))[:800]

    low = " ".join([title, meta_desc, keywords_meta, headings, body_text]).lower()
    ecommerce = any(h in low for h in ECOMMERCE_HINTS)

    signals.update({
        "title": title, "meta": meta_desc, "keywords": keywords_meta,
        "og": og_text, "headings": headings, "body": body_text, "ecommerce": ecommerce,
    })
    return signals


# ── Reconstruccion de senales desde los findings de un scan ───────────────────

def _parse_kv_evidence(evidence: str) -> dict:
    """Parsea la evidencia 'clave=valor' por linea del finding de site_meta."""
    out: dict[str, str] = {}
    for line in (evidence or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def signals_from_findings(domain: str, findings: list) -> dict:
    """Arma el dict de senales para el clasificador a partir de los findings de un
    scan (acepta objetos Finding ORM o FindingData: ambos tienen source/fingerprint/
    title/description/evidence)."""
    signals: dict = {"domain": domain, "tech": []}

    for f in findings:
        source = getattr(f, "source", "") or ""
        fp = getattr(f, "fingerprint", "") or ""
        title = getattr(f, "title", "") or ""
        desc = getattr(f, "description", "") or ""
        evidence = getattr(f, "evidence", "") or ""

        # site_meta: titulo / meta / og / headings / ecommerce / body
        if source == "site_meta" or "tech|site_meta|" in fp:
            kv = _parse_kv_evidence(evidence)
            signals["title"] = kv.get("title", "")
            signals["meta"] = kv.get("meta", "")
            signals["keywords"] = kv.get("keywords", "")
            signals["og"] = kv.get("og", "")
            signals["headings"] = kv.get("headings", "")
            signals["body"] = kv.get("body", "")
            signals["ecommerce"] = kv.get("ecommerce", "no").lower() == "si"

        # ruc_py: actividad declarada (senal mas confiable)
        elif source == "ruc_py":
            act = ""
            for line in desc.splitlines():
                if "actividad declarada" in line.lower():
                    act = line.split(":", 1)[-1].strip()
                    break
            # Tambien la razon social aporta contexto del rubro
            razon = title.split(":", 1)[-1].strip() if ":" in title else ""
            signals["ruc_activity"] = (act + " " + razon).strip()

        # tecnologias detectadas
        elif source == "tech_fingerprint" and title.lower().startswith("tecnología detectada"):
            signals["tech"].append(title.split(":", 1)[-1].strip())

    return signals
