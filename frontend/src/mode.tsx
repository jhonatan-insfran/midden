// Release público: PASSIVE-ONLY. El modo activo se quitó, así que el modo es siempre
// "passive" (no se deriva del engagement). Se mantiene el provider/hook para no romper
// los consumidores. // TODO PULIR: colapsar mode — ya no hay swap pasivo/activo.
import { createContext, useContext, useEffect, type ReactNode } from "react";

export type ScanMode = "passive";
const Ctx = createContext<ScanMode>("passive");

export function ModeProvider({ children }: { children: ReactNode }) {
  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute("data-mode", "passive");
    return () => { root.removeAttribute("data-mode"); };
  }, []);
  return <Ctx.Provider value="passive">{children}</Ctx.Provider>;
}

export function useMode(): ScanMode {
  return useContext(Ctx);
}
