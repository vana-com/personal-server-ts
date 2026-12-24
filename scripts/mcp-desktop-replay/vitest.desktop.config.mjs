// Vitest config for desktop-approve.replay.ts. It is run with the Vitest of a
// unity-surfaces checkout (DESKTOP_CHECKOUT) so Desktop modules resolve their
// `@/` alias, dependencies and `import.meta.env` the way the app builds them.
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const desktop = path.join(process.env.DESKTOP_CHECKOUT ?? "", "apps/desktop");

export default {
  root: here,
  cacheDir: path.join(os.tmpdir(), "mcp-desktop-replay-vite"),
  resolve: {
    alias: {
      "@": path.join(desktop, "src"),
      "@tauri-apps/plugin-http": path.join(here, "tauri-http-shim.mjs"),
      "replay:scope-readiness": path.join(
        desktop,
        "../../packages/app-runtime/src/mcp/scope-readiness.ts",
      ),
    },
  },
  define: { __COMMIT_HASH__: '"replay"', __PDPP_DEV_BUILD__: "false" },
  server: { fs: { allow: [here, desktop, path.join(desktop, "../..")] } },
  test: {
    environment: "node",
    globals: true,
    include: ["desktop-approve.replay.ts"],
    testTimeout: 120_000,
  },
};
