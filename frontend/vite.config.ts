import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// En dev, las llamadas a /api se proxean al backend FastAPI en :8000.
// En prod, FastAPI sirve el build y /api es el mismo origen.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8000",
    },
  },
  build: {
    outDir: "dist",
  },
});
