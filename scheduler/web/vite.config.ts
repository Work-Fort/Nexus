import { defineConfig } from "vite";
import solid from "@solidjs/vite-plugin";
import { federation } from "@module-federation/vite";
import { scopeStylesheet } from "./scope-css";

// The page is served by the daemon under /ui/ (standalone) and as a Module Federation remote
// at /ui/remoteEntry.js (Scope host). These are two builds into one directory: "vite build" and
// "vite build --mode remote". In one build the standalone page would load the federation's
// runtime and the whole of every shared library before its own first line. During development,
// "mise run scheduler:dev:web" runs Vite on :5173 and sends API calls to a daemon
// (NEXUS_SCHEDULER__URL, default the loopback one).
const daemon = process.env.NEXUS_SCHEDULER__URL ?? "http://127.0.0.1:8377";

export default defineConfig(({ mode }) => ({
  base: "./",
  plugins: [
    solid(),
    mode === "remote" && federation({
      name: "nexus",
      filename: "remoteEntry.js",
      dts: false,
      exposes: {
        "./index": "./src/remote.tsx",
      },
      // Solid is never shared: each remote bundles its own runtime, so the host's Solid
      // version cannot break this page (and this page's cannot break the host).
      shared: {
        "@voidable/ui": {
          singleton: true,
          requiredVersion: "^0.23.0",
        },
        "@workfort/auth": {
          singleton: true,
          import: false,
          requiredVersion: "^0.1.0",
        },
      },
    }),
  ],
  // In a host, app.css applies only inside the element Nexus is mounted into (see scope-css.ts).
  // The standalone page is the whole document, so its stylesheet stays as written.
  css: { postcss: { plugins: mode === "remote" ? [scopeStylesheet(/[\\/]src[\\/]app\.css$/)] : [] } },
  build: {
    target: "esnext",
    outDir: "dist",
    emptyOutDir: false,
    rolldownOptions: mode === "remote" ? { input: "src/remote.tsx" } : {},
  },
  server: { port: 5173, proxy: { "/v1": daemon } },
}));
