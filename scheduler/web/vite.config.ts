import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

// The page is served by the daemon under /ui/. During development, "mise run scheduler:dev:web" runs
// Vite on :5173 and sends API calls to a daemon (NEXUS_SCHEDULER__URL, default the loopback one).
const daemon = process.env.NEXUS_SCHEDULER__URL ?? "http://127.0.0.1:8377";

export default defineConfig({
  base: "/ui/",
  plugins: [solid()],
  build: { target: "esnext", outDir: "dist", emptyOutDir: false },
  server: { port: 5173, proxy: { "/v1": daemon } },
});
