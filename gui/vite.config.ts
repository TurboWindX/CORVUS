import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// `npm run dev` serves the GUI on :5173 and forwards API calls to the core.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8787" } },
});
