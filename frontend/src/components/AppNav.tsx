// Navbar de la app (release público passive-only): navegación simple. Sin selector de
// workspace/engagement ni toggle Pasivo/Hunter (el modo activo se quitó).
import { useLocation, useNavigate } from "react-router-dom";
import { Home, Users, Layers, Share2, BookOpen } from "lucide-react";
import { Navbar, type NavItem } from "./Navbar";

const ITEMS: NavItem[] = [
  { to: "/", label: "Inicio", icon: <Home size={15} /> },
  { to: "/clients", label: "Clientes", icon: <Users size={15} /> },
  { to: "/exposicion", label: "Por tipo", icon: <Layers size={15} /> },
  { to: "/graph", label: "Grafo", icon: <Share2 size={15} /> },
  { to: "/glosario", label: "Glosario", icon: <BookOpen size={15} /> },
];

export function AppNav() {
  const location = useLocation();
  const navigate = useNavigate();

  // Ítem activo: "/" exacto; el resto por prefijo (cubre /clients/:id, /scans/:id…).
  const activeTo = (() => {
    const p = location.pathname;
    const match = ITEMS.find((it) => (it.to === "/" ? p === "/" : p === it.to || p.startsWith(it.to + "/")));
    if (match) return match.to;
    if (p.startsWith("/clients") || p.startsWith("/scans")) return "/clients";
    return "";
  })();

  return <Navbar items={ITEMS} activeTo={activeTo} onNavigate={navigate} />;
}
