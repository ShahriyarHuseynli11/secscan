import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the API runs on :8000; the proxy keeps requests same-origin (no CORS needed)
// and makes the "API docs" link in the header work from the dev server too.
const api = "http://127.0.0.1:8000";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": api, "/docs": api, "/redoc": api, "/openapi.json": api } },
  build: { sourcemap: false, chunkSizeWarningLimit: 900 },
});
