import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const target = env.VITE_API_BASE_URL;
  let proxy;
  if (env.VITE_USE_MOCK === "false" && target) {
    const url = new URL(target);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (target.replace(/\/$/, "") !== url.origin ||
        !(url.protocol === "https:" || (loopback && url.protocol === "http:")))
      throw Error("VITE_API_BASE_URL must be an HTTPS origin or an HTTP loopback origin.");
    proxy = {
      "^/verify-api/v1/(projects/[0-9a-fA-F-]+/runs|runs/[0-9a-fA-F-]+)(\\?|$)": {
        target: url.origin,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/verify-api/, ""),
      },
    };
  }
  return { plugins: [react()], server: { proxy } };
});
