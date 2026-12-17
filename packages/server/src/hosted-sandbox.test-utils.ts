// The host's own start path for a sandbox, with only the Docker commands faked:
// the "container" is a server that runs in this process.
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { createDockerRuntime } from "../../enclave/src/sandbox/docker-runtime.js";
import { createSandboxRegistry } from "../../enclave/src/sandbox/registry.js";

/** Acquire the server as a host does. Rejects when the host gives up on it. */
export async function acquireInContainer(
  app: { readonly fetch: Parameters<typeof serve>[0]["fetch"] },
  env: Record<string, string>,
): Promise<{ readonly removed: boolean }> {
  const listening = serve({ fetch: app.fetch, hostname: "127.0.0.1", port: 0 });
  if (!listening.listening)
    await new Promise((resolve) => listening.once("listening", resolve));
  const hostPort = (listening.address() as AddressInfo).port;
  const commands: string[] = [];
  const runtime = createDockerRuntime({
    docker: {
      run: async (command, args) => {
        commands.push([command, ...args].join(" "));
        return command === "create" ? "container-id" : "";
      },
      inspect: async () => ({ running: true, hostPort }),
    },
    runtimeHost: "127.0.0.1",
    syncTimeoutMs: 8_000,
  });
  try {
    await createSandboxRegistry({ runtime }).acquire("owner", () => ({
      userPsId: `0x${"12".repeat(32)}`,
      epoch: 1,
      image: "example/personal-server@sha256:digest",
      env: { SYNC_ENABLED: "true", ...env } as never,
    }));
    return {
      removed: commands.some((command) => /^rm .*container-id/.test(command)),
    };
  } finally {
    await new Promise((resolve) => listening.close(resolve));
  }
}
