import { useEffect, useState } from "react";
import { api } from "../api";
import type { Client, Domain, Scan } from "../types";
import { EntityGraph } from "../components/EntityGraph";

export function GlobalGraph() {
  const [clients, setClients] = useState<Client[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [selectedClientId, setSelectedClientId] = useState<number | "">("");
  const [selectedDomainId, setSelectedDomainId] = useState<number | "">("");
  const [latestScan, setLatestScan] = useState<Scan | null>(null);
  
  const [loadingClients, setLoadingClients] = useState(true);
  const [loadingDomains, setLoadingDomains] = useState(false);
  const [loadingScan, setLoadingScan] = useState(false);
  const [error, setError] = useState("");

  // Cargar clientes iniciales
  useEffect(() => {
    async function loadClients() {
      try {
        setLoadingClients(true);
        const data = await api.listClients();
        setClients(data);
        if (data.length > 0) {
          // Seleccionar el primer cliente automáticamente
          setSelectedClientId(data[0].id);
        }
      } catch (err) {
        setError("Error al cargar clientes: " + String(err));
      } finally {
        setLoadingClients(false);
      }
    }
    loadClients();
  }, []);

  // Cargar dominios al cambiar de cliente
  useEffect(() => {
    if (selectedClientId === "") {
      setDomains([]);
      setSelectedDomainId("");
      return;
    }

    async function loadDomains() {
      try {
        setLoadingDomains(true);
        const data = await api.listDomains(Number(selectedClientId));
        setDomains(data);
        if (data.length > 0) {
          setSelectedDomainId(data[0].id);
        } else {
          setSelectedDomainId("");
          setLatestScan(null);
        }
      } catch (err) {
        setError("Error al cargar dominios: " + String(err));
      } finally {
        setLoadingDomains(false);
      }
    }
    loadDomains();
  }, [selectedClientId]);

  // Cargar el último escaneo completado para el dominio seleccionado
  useEffect(() => {
    if (selectedDomainId === "") {
      setLatestScan(null);
      return;
    }

    async function loadLatestScan() {
      try {
        setLoadingScan(true);
        const scans = await api.listDomainScans(Number(selectedDomainId));
        // Buscar el último scan con estado 'done' o de lo contrario el primero
        const completedScan = scans.find((s) => s.status === "done") ?? scans[0] ?? null;
        setLatestScan(completedScan);
      } catch (err) {
        setError("Error al cargar escaneo: " + String(err));
      } finally {
        setLoadingScan(false);
      }
    }
    loadLatestScan();
  }, [selectedDomainId]);

  if (loadingClients) {
    return <p className="spinner" style={{ padding: 24 }}>Cargando visor global de grafos...</p>;
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Cabecera */}
      <div>
        <h2 style={{ fontSize: "1.5rem", fontWeight: 700, margin: 0 }}>Grafo de Conexiones</h2>
        <p className="muted" style={{ margin: "4px 0 0 0" }}>
          Analiza y navega la superficie de ataque y relaciones de infraestructura de tus clientes.
        </p>
      </div>

      {error && (
        <div className="panel" style={{ borderColor: "var(--high)", padding: 12 }}>
          <p className="error" style={{ margin: 0 }}>{error}</p>
        </div>
      )}

      {/* Selector de Cliente y Dominio */}
      <div className="panel" style={{ padding: 16, marginBottom: 0 }}>
        <div className="row" style={{ gap: 16, alignItems: "center" }}>
          {/* Selector Clientes */}
          <div style={{ flex: 1 }}>
            <label style={{ margin: "0 0 6px 0", fontWeight: 600 }}>Seleccionar Cliente</label>
            <select
              value={selectedClientId}
              onChange={(e) => setSelectedClientId(e.target.value ? Number(e.target.value) : "")}
            >
              <option value="">-- Selecciona un cliente --</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>{c.name}</option>
              ))}
            </select>
          </div>

          {/* Selector Dominios */}
          <div style={{ flex: 1 }}>
            <label style={{ margin: "0 0 6px 0", fontWeight: 600 }}>Seleccionar Objetivo / Dominio</label>
            <select
              value={selectedDomainId}
              onChange={(e) => setSelectedDomainId(e.target.value ? Number(e.target.value) : "")}
              disabled={loadingDomains || domains.length === 0}
            >
              {loadingDomains ? (
                <option>Cargando objetivos...</option>
              ) : domains.length === 0 ? (
                <option value="">Sin dominios registrados</option>
              ) : (
                <>
                  <option value="">-- Selecciona un dominio --</option>
                  {domains.map((d) => (
                    <option key={d.id} value={d.id}>{d.domain}</option>
                  ))}
                </>
              )}
            </select>
          </div>
        </div>
      </div>

      {/* Visor de Grafo o Mensaje de Estado */}
      {selectedDomainId === "" ? (
        <div className="panel" style={{ padding: "80px 20px", textAlign: "center", borderStyle: "dashed" }}>
          <div style={{ color: "var(--muted)", fontSize: "0.95rem" }}>
            Selecciona un cliente y un dominio en los menús superiores para visualizar su grafo de relaciones pasivas.
          </div>
        </div>
      ) : loadingScan ? (
        <div className="panel" style={{ padding: 40, textAlign: "center" }}>
          <div className="spinner">Buscando datos de escaneo...</div>
        </div>
      ) : latestScan ? (
        latestScan.status === "done" ? (
          <div>
            <div style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 8,
              fontSize: "0.82rem",
              color: "var(--muted)",
              padding: "0 4px"
            }}>
              <span>
                Visualizando último escaneo completado (corrido el {new Date(latestScan.started_at).toLocaleString("es-ES")})
              </span>
              <span>
                Total hallazgos: {latestScan.total_findings}
              </span>
            </div>
            <EntityGraph scanId={latestScan.id} />
          </div>
        ) : (
          <div className="panel" style={{ padding: "80px 20px", textAlign: "center", borderStyle: "dashed" }}>
            <svg
              width="48"
              height="48"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--muted)"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              style={{ marginBottom: 12, display: "inline-block", opacity: 0.6 }}
            >
              <circle cx="12" cy="12" r="10" />
              <line x1="12" y1="8" x2="12" y2="12" />
              <line x1="12" y1="16" x2="12.01" y2="16" />
            </svg>
            <div style={{ fontWeight: 600, color: "var(--text)", marginBottom: 4 }}>
              Escaneo en estado: {latestScan.status === "running" ? "Ejecutándose" : "Fallo / Error"}
            </div>
            <p className="muted" style={{ margin: 0, fontSize: "0.88rem" }}>
              {latestScan.status === "running"
                ? "El escaneo aún está en ejecución. Espera a que termine para poder visualizar el grafo de topología."
                : `El último escaneo falló con el error: ${latestScan.error_summary || "Desconocido"}`}
            </p>
          </div>
        )
      ) : (
        <div className="panel" style={{ padding: "80px 20px", textAlign: "center", borderStyle: "dashed" }}>
          <svg
            width="48"
            height="48"
            viewBox="0 0 24 24"
            fill="none"
            stroke="var(--muted)"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            style={{ marginBottom: 12, display: "inline-block", opacity: 0.6 }}
          >
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
            <line x1="12" y1="9" x2="12" y2="13" />
            <line x1="12" y1="17" x2="12.01" y2="17" />
          </svg>
          <div style={{ fontWeight: 600, color: "var(--text)", marginBottom: 4 }}>Sin escaneos completados</div>
          <p className="muted" style={{ margin: 0, fontSize: "0.88rem" }}>
            Este dominio no cuenta con ningún escaneo. Ve a la sección del cliente para iniciar un escaneo pasivo sobre este dominio.
          </p>
        </div>
      )}
    </div>
  );
}
