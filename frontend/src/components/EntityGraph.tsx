import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { GraphEdge, GraphNode } from "../types";
import { Network } from "vis-network/standalone";

// Definición de colores según el tipo de nodo para una estética premium
const TYPE_CONFIGS: Record<
  string,
  { label: string; bg: string; border: string; text: string }
> = {
  domain: {
    label: "Dominio",
    bg: "#1e3a8a",
    border: "#3b82f6",
    text: "#ffffff",
  },
  subdomain: {
    label: "Subdominio",
    bg: "#155e75",
    border: "#06b6d4",
    text: "#ffffff",
  },
  ip: {
    label: "Dirección IP",
    bg: "#064e3b",
    border: "#10b981",
    text: "#ffffff",
  },
  asn: {
    label: "Proveedor/ASN",
    bg: "#0f766e",
    border: "#14b8a6",
    text: "#ffffff",
  },
  email: {
    label: "Servidor Correo",
    bg: "#78350f",
    border: "#d97706",
    text: "#ffffff",
  },
  certificate: {
    label: "Certificado SSL",
    bg: "#7c2d12",
    border: "#ea580c",
    text: "#ffffff",
  },
  technology: {
    label: "Tecnología Web",
    bg: "#581c87",
    border: "#9333ea",
    text: "#ffffff",
  },
  cve: {
    label: "Vulnerabilidad",
    bg: "#7f1d1d",
    border: "#ef4444",
    text: "#ffffff",
  },
  historic_url: {
    label: "URL Histórica",
    bg: "#292524",
    border: "#78716c",
    text: "#ffffff",
  },
};

export const RELATION_TRANSLATIONS: Record<string, string> = {
  child_of: "subdominio_de",
  has_mx: "correo_mx_de",
  belongs_to: "pertenece_a",
  resolves_to: "resuelve_a",
  has_cert: "usa_certificado",
  shares_with: "comparte_con",
  runs: "ejecuta",
  has_cve: "vulnerable_a",
  found_in: "encontrado_en",
  has_ns: "nameserver_de",
  links_to: "enlaza_a",
};

export const translateRelation = (label: string): string => {
  return RELATION_TRANSLATIONS[label] || label;
};

interface EntityGraphProps {
  scanId?: string;       // grafo de un escaneo
  clientId?: number;     // grafo combinado de todos los dominios de un cliente
}

export function EntityGraph({ scanId, clientId }: EntityGraphProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const networkRef = useRef<Network | null>(null);

  const [rawNodes, setRawNodes] = useState<GraphNode[]>([]);
  const [rawEdges, setRawEdges] = useState<GraphEdge[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  // Filtros y estados de UI
  const [searchQuery, setSearchQuery] = useState("");
  const [physicsEnabled, setPhysicsEnabled] = useState(true);
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const [visibleGroups, setVisibleGroups] = useState<Record<string, boolean>>({
    domain: true,
    subdomain: true,
    ip: true,
    asn: true,
    email: true,
    certificate: true,
    technology: true,
    cve: true,
    historic_url: true,
  });

  // Cargar datos del grafo
  useEffect(() => {
    async function loadGraph() {
      try {
        setLoading(true);
        const data = clientId != null
          ? await api.getClientGraph(clientId)
          : await api.getScanGraph(scanId!);
        setRawNodes(data.nodes);
        setRawEdges(data.edges);
        setError("");
      } catch (err) {
        setError("Error al cargar el grafo: " + String(err));
      } finally {
        setLoading(false);
      }
    }
    loadGraph();
  }, [scanId, clientId]);

  // Manejar creación y actualización del grafo de vis-network
  useEffect(() => {
    if (loading || error || !containerRef.current || rawNodes.length === 0) {
      return;
    }

    // 1. Filtrar nodos según los grupos visibles
    const filteredNodes = rawNodes.filter((node) => {
      // Filtrar por checkbox de tipo
      if (!visibleGroups[node.group]) return false;
      // Filtrar por consulta de búsqueda (insensible a mayúsculas/minúsculas)
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        const matchesLabel = node.label.toLowerCase().includes(query);
        const matchesType = (TYPE_CONFIGS[node.group]?.label || node.group)
          .toLowerCase()
          .includes(query);
        if (!matchesLabel && !matchesType) return false;
      }
      return true;
    });

    // Crear un set de los IDs de los nodos visibles para filtrar aristas rotas
    const visibleNodeIds = new Set(filteredNodes.map((n) => n.id));

    // 2. Filtrar aristas
    const filteredEdges = rawEdges.filter(
      (edge) => visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to)
    );

    // 3. Dar formato a los nodos según su tipo
    const formattedNodes = filteredNodes.map((node) => {
      const config = TYPE_CONFIGS[node.group] || {
        bg: "#181b22",
        border: "#2a2f3a",
        text: "#e6e8ec",
      };
      
      // Resaltar si coincide exactamente con una búsqueda
      const isSearched =
        searchQuery.trim() &&
        node.label.toLowerCase().includes(searchQuery.toLowerCase());

      return {
        id: node.id,
        label: (node.shared ? "★ " : "") + node.label,
        group: node.group,
        title: node.title,
        shape: "box",
        color: {
          background: config.bg,
          border: isSearched ? "#e08c00" : (node.shared ? "#facc15" : config.border),
          highlight: {
            background: config.border,
            border: "#ffffff",
          },
          hover: {
            background: config.border,
            border: "#ffffff",
          },
        },
        font: {
          color: config.text,
          face: "system-ui, -apple-system, sans-serif",
          size: node.shared ? 13 : 12,
        },
        margin: { top: 10, right: 10, bottom: 10, left: 10 },
        borderWidth: isSearched ? 3 : (node.shared ? 4 : 1.5),
        borderRadius: 6,
      };
    });

    // 4. Formatear aristas
    const formattedEdges = filteredEdges.map((edge) => {
      const translatedLabel = translateRelation(edge.label);
      return {
        id: `${edge.from}-${edge.to}-${edge.label}`,
        from: edge.from,
        to: edge.to,
        label: translatedLabel,
        arrows: {
          to: { enabled: true, scaleFactor: 0.6 },
        },
        smooth: {
          enabled: true,
          type: "cubicBezier",
          roundness: 0.4,
        },
        color: {
          color: "#2a2f3a",
          highlight: "#4f8cff",
          hover: "#4f8cff",
        },
        font: {
          color: "#8b929e",
          size: 9,
          face: "system-ui, -apple-system, sans-serif",
          strokeWidth: 0,
        },
      };
    });

    const options = {
      physics: {
        enabled: physicsEnabled,
        solver: "forceAtlas2Based",
        forceAtlas2Based: {
          gravitationalConstant: -120,
          centralGravity: 0.005,
          springLength: 220,
          springConstant: 0.04,
          damping: 0.4,
        },
        stabilization: {
          enabled: true,
          iterations: 120,
          updateInterval: 30,
        },
      },
      interaction: {
        hover: true,
        tooltipDelay: 150,
        zoomView: true,
        dragView: true,
        selectable: true,
        selectConnectedEdges: true,
      },
    };

    const network = new Network(
      containerRef.current,
      { nodes: formattedNodes as any, edges: formattedEdges as any },
      options
    );
    networkRef.current = network;

    // Manejar eventos de selección
    network.on("selectNode", (params) => {
      if (params.nodes.length > 0) {
        setSelectedNodeId(Number(params.nodes[0]));
      }
    });

    network.on("deselectNode", () => {
      setSelectedNodeId(null);
    });

    // Limpieza
    return () => {
      if (networkRef.current) {
        networkRef.current.destroy();
        networkRef.current = null;
      }
    };
  }, [loading, error, rawNodes, rawEdges, visibleGroups, searchQuery, physicsEnabled]);

  // Centrar grafo
  const handleFit = () => {
    if (networkRef.current) {
      networkRef.current.fit({
        animation: {
          duration: 400,
          easingFunction: "easeInOutQuad",
        },
      });
    }
  };

  // Cambiar visibilidad de grupo
  const toggleGroup = (group: string) => {
    setVisibleGroups((prev) => ({
      ...prev,
      [group]: !prev[group],
    }));
  };

  // Obtener detalles del nodo seleccionado para la barra lateral
  const getSelectedNodeDetails = () => {
    if (selectedNodeId === null) return null;
    const node = rawNodes.find((n) => n.id === selectedNodeId);
    if (!node) return null;

    // Relaciones donde este nodo es origen o destino
    const relations = rawEdges
      .filter((edge) => edge.from === selectedNodeId || edge.to === selectedNodeId)
      .map((edge) => {
        const isSource = edge.from === selectedNodeId;
        const connectedId = isSource ? edge.to : edge.from;
        const connectedNode = rawNodes.find((n) => n.id === connectedId);
        return {
          edge,
          isSource,
          connectedNode,
        };
      })
      .filter((r) => r.connectedNode !== undefined) as Array<{
      edge: GraphEdge;
      isSource: boolean;
      connectedNode: GraphNode;
    }>;

    return {
      node,
      relations,
    };
  };

  const selectedDetails = getSelectedNodeDetails();

  // Enfocar un nodo en el grafo al hacer clic en su relación
  const focusNode = (id: number) => {
    if (networkRef.current) {
      setSelectedNodeId(id);
      networkRef.current.selectNodes([id]);
      networkRef.current.focus(id, {
        scale: 1.2,
        animation: {
          duration: 400,
          easingFunction: "easeInOutQuad",
        },
      });
    }
  };

  if (loading) {
    return (
      <div className="panel" style={{ padding: "40px", textAlign: "center" }}>
        <div className="spinner">Cargando topología de conexiones...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="panel" style={{ borderColor: "var(--high)" }}>
        <p className="error">{error}</p>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Controles de Búsqueda y Leyenda */}
      <div className="panel" style={{ padding: 16, marginBottom: 0 }}>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 16,
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          {/* Barra de Búsqueda */}
          <div style={{ display: "flex", gap: 10, flex: "1 1 300px" }}>
            <input
              type="text"
              placeholder="Buscar por nombre o tipo (ej: WordPress, cve)..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{ flex: 1 }}
            />
            {searchQuery && (
              <button
                className="secondary"
                onClick={() => setSearchQuery("")}
                style={{ padding: "8px 12px" }}
              >
                Limpiar
              </button>
            )}
          </div>

          {/* Botones de control de cámara/física */}
          <div style={{ display: "flex", gap: 8 }}>
            <button className="secondary" onClick={handleFit}>
              Ajustar Vista
            </button>
            <button
              className={physicsEnabled ? "" : "secondary"}
              onClick={() => setPhysicsEnabled(!physicsEnabled)}
            >
              Física: {physicsEnabled ? "Activada" : "Pausada"}
            </button>
          </div>
        </div>

        {/* Leyenda interactiva */}
        <div
          style={{
            marginTop: 14,
            paddingTop: 14,
            borderTop: "1px solid var(--border)",
            display: "flex",
            flexWrap: "wrap",
            gap: 10,
          }}
        >
          {Object.entries(TYPE_CONFIGS).map(([key, config]) => {
            // Verificar si este tipo existe en el set de nodos cargados
            const count = rawNodes.filter((n) => n.group === key).length;
            if (count === 0) return null;

            const isVisible = visibleGroups[key];
            return (
              <div
                key={key}
                onClick={() => toggleGroup(key)}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "4px 10px",
                  borderRadius: 6,
                  background: isVisible ? "var(--panel-2)" : "transparent",
                  border: `1px solid ${isVisible ? config.border : "var(--border)"}`,
                  cursor: "pointer",
                  fontSize: "0.8rem",
                  userSelect: "none",
                  opacity: isVisible ? 1 : 0.45,
                  transition: "opacity 0.15s, border-color 0.15s",
                }}
              >
                <span
                  style={{
                    width: 10,
                    height: 10,
                    borderRadius: "2px",
                    background: config.bg,
                    border: `1px solid ${config.border}`,
                    display: "inline-block",
                  }}
                />
                <span style={{ fontWeight: 500, color: "var(--text)" }}>
                  {config.label}
                </span>
                <span
                  style={{
                    fontSize: "0.75rem",
                    color: "var(--muted)",
                    marginLeft: 2,
                  }}
                >
                  ({count})
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Contenedor del Grafo + Detalle */}
      <div
        style={{
          position: "relative",
          width: "100%",
          height: 850,
          border: "1px solid var(--border)",
          borderRadius: 8,
          background: "var(--panel)",
          overflow: "hidden",
        }}
      >
        {/* Visor de Red (Ocupa el 100% horizontal y vertical de la tarjeta) */}
        <div ref={containerRef} style={{ width: "100%", height: "100%" }} />

        {/* Instrucciones flotantes */}
        <div
          style={{
            position: "absolute",
            bottom: 10,
            left: 10,
            pointerEvents: "none",
            background: "rgba(15, 17, 21, 0.75)",
            border: "1px solid var(--border)",
            borderRadius: 4,
            padding: "4px 8px",
            fontSize: "0.75rem",
            color: "var(--muted)",
            zIndex: 5,
          }}
        >
          Arrastra para mover · Rueda para hacer zoom · Haz clic en un nodo
        </div>

        {/* Panel de Relaciones Detalladas (Desplegable flotante en el costado derecho) */}
        {selectedDetails && (
          <div
            className="panel"
            style={{
              position: "absolute",
              top: 16,
              right: 16,
              bottom: 16,
              width: 320,
              zIndex: 10,
              background: "rgba(30, 34, 42, 0.93)", // Glassmorphism oscuro premium
              backdropFilter: "blur(12px)",
              border: "1px solid var(--border)",
              boxShadow: "0 8px 32px rgba(0, 0, 0, 0.5)",
              margin: 0,
              display: "flex",
              flexDirection: "column",
              overflowY: "auto",
              maxHeight: "calc(100% - 32px)",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              {/* Cabecera del Panel con Botón de Cerrar (×) */}
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
                <div style={{ flex: 1 }}>
                  <span
                    style={{
                      fontSize: "0.7rem",
                      textTransform: "uppercase",
                      fontWeight: 700,
                      letterSpacing: 0.5,
                      padding: "2px 8px",
                      borderRadius: 4,
                      background: TYPE_CONFIGS[selectedDetails.node.group]?.bg || "var(--panel-2)",
                      border: `1px solid ${TYPE_CONFIGS[selectedDetails.node.group]?.border || "var(--border)"}`,
                      color: "#ffffff",
                      display: "inline-block",
                      marginBottom: 6,
                    }}
                  >
                    {TYPE_CONFIGS[selectedDetails.node.group]?.label || selectedDetails.node.group}
                  </span>
                  <h3
                    style={{
                      margin: 0,
                      fontSize: "1.1rem",
                      wordBreak: "break-all",
                      color: "var(--text)",
                      fontWeight: 700,
                    }}
                  >
                    {selectedDetails.node.label}
                  </h3>
                </div>
                <button
                  onClick={() => {
                    setSelectedNodeId(null);
                    if (networkRef.current) {
                      networkRef.current.unselectAll();
                    }
                  }}
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "var(--muted)",
                    fontSize: "1.4rem",
                    cursor: "pointer",
                    padding: "2px 6px",
                    lineHeight: 1,
                    marginTop: -4,
                    marginRight: -4,
                  }}
                  title="Cerrar detalles"
                  onMouseEnter={(e) => e.currentTarget.style.color = "var(--text)"}
                  onMouseLeave={(e) => e.currentTarget.style.color = "var(--muted)"}
                >
                  ×
                </button>
              </div>

              <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
                <h4
                  style={{
                    margin: "0 0 8px 0",
                    fontSize: "0.85rem",
                    color: "var(--muted)",
                    fontWeight: 600,
                    textTransform: "uppercase",
                    letterSpacing: 0.4,
                  }}
                >
                  Relaciones ({selectedDetails.relations.length})
                </h4>

                {selectedDetails.relations.length === 0 ? (
                  <p style={{ color: "var(--muted)", fontSize: "0.85rem", margin: 0 }}>
                    Este nodo no tiene conexiones activas visibles.
                  </p>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {selectedDetails.relations.map(({ edge, isSource, connectedNode }, index) => {
                      const cfg = TYPE_CONFIGS[connectedNode.group] || {
                        border: "var(--border)",
                      };
                      return (
                        <div
                          key={index}
                          onClick={() => focusNode(connectedNode.id)}
                          style={{
                            padding: "8px 10px",
                            background: "var(--panel-2)",
                            border: "1px solid var(--border)",
                            borderRadius: 6,
                            cursor: "pointer",
                            fontSize: "0.85rem",
                            transition: "border-color 0.15s, background 0.15s",
                            display: "flex",
                            flexDirection: "column",
                            gap: 3,
                          }}
                          onMouseEnter={(e) => {
                            e.currentTarget.style.borderColor = cfg.border;
                            e.currentTarget.style.background = "rgba(79, 140, 255, 0.05)";
                          }}
                          onMouseLeave={(e) => {
                            e.currentTarget.style.borderColor = "var(--border)";
                            e.currentTarget.style.background = "var(--panel-2)";
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <span style={{ fontSize: "0.75rem", color: "var(--muted)", fontWeight: 500 }}>
                              {isSource ? `➔ ${translateRelation(edge.label)}` : `⇠ ${translateRelation(edge.label)}`}
                            </span>
                            <span
                              style={{
                                fontSize: "0.68rem",
                                color: "var(--muted)",
                                border: "1px solid var(--border)",
                                padding: "1px 4px",
                                borderRadius: 3,
                              }}
                            >
                              {TYPE_CONFIGS[connectedNode.group]?.label || connectedNode.group}
                            </span>
                          </div>
                          <div
                            style={{
                              fontWeight: 600,
                              wordBreak: "break-all",
                              color: "var(--text)",
                            }}
                          >
                            {connectedNode.label}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
