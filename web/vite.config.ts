/**
 * The SPA build: assets land inside the Python package
 * (../src/stegolinopy/web/static) so a pip install ships the UI without
 * Node. The dev server proxies /api and /ws to a locally running
 * stegolinopy-web, so `npm run dev` talks to the real backend.
 */
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../src/stegolinopy/web/static",
    emptyOutDir: true,
    assetsDir: "assets",
  },
  server: {
    proxy: {
      "/api": { target: "http://127.0.0.1:8765", changeOrigin: true },
      "/ws": { target: "ws://127.0.0.1:8765", ws: true },
    },
  },
});
