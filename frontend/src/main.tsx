import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { AppNav } from "./components/AppNav";
import { Aurora } from "./components/Aurora";
import { Inicio } from "./pages/Inicio";
import { Home } from "./pages/Home";
import { ClientDetail } from "./pages/ClientDetail";
import { ScanView } from "./pages/ScanView";
import { Exposicion } from "./pages/Exposicion";
import { GlobalGraph } from "./pages/GlobalGraph";
import { Glosario } from "./pages/Glosario";
import { ModeProvider } from "./mode";
import "./styles.css";
import "./styles/theme.css";

function App() {
  return (
    <BrowserRouter>
      <ModeProvider>
        <div className="ac-shell">
          <Aurora />
          <AppNav />
          <main className="ac-main">
            <Routes>
                <Route path="/" element={<Inicio />} />
                <Route path="/clients" element={<Home />} />
                <Route path="/clients/:id" element={<ClientDetail />} />
                <Route path="/scans/:id" element={<ScanView />} />
                <Route path="/exposicion" element={<Exposicion />} />
                <Route path="/graph" element={<GlobalGraph />} />
                <Route path="/glosario" element={<Glosario />} />
            </Routes>
          </main>
        </div>
      </ModeProvider>
    </BrowserRouter>
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
