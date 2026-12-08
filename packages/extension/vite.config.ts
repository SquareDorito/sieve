import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

function copyChromeAssets(): Plugin {
  return {
    name: "sieve-copy-chrome-assets",
    closeBundle() {
      const rootDir = __dirname;
      const outDir = path.resolve(rootDir, "dist/chrome");
      fs.mkdirSync(outDir, { recursive: true });

      // Copy Chrome MV3 manifest
      fs.copyFileSync(
        path.resolve(rootDir, "manifest.chrome.json"),
        path.resolve(outDir, "manifest.json"),
      );

      // Copy compiled WASM binary so MV3 Service Worker can fetch via chrome.runtime.getURL
      const wasmSrc = path.resolve(rootDir, "src/wasm/sieve_engine_wasm_bg.wasm");
      if (fs.existsSync(wasmSrc)) {
        fs.copyFileSync(wasmSrc, path.resolve(outDir, "sieve_engine_wasm_bg.wasm"));
      }
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), copyChromeAssets()],
  publicDir: "public",
  build: {
    outDir: "dist/chrome",
    emptyOutDir: true,
    target: "es2022",
    rollupOptions: {
      input: {
        background: path.resolve(__dirname, "src/background/service-worker.ts"),
        popup: path.resolve(__dirname, "popup.html"),
        devtools: path.resolve(__dirname, "devtools.html"),
        "devtools-panel": path.resolve(__dirname, "devtools-panel.html"),
      },
      output: {
        entryFileNames: (chunk) =>
          chunk.name === "background" ? "background.js" : "assets/[name].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
});
