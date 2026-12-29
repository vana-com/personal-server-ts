import { Hono } from "hono";
import type {
  DataPortabilityGatewayConfig,
  GatewayClient,
} from "@opendatalabs/vana-sdk/node";
import type { RuntimeAvailabilityPort } from "@opendatalabs/personal-server-ts-core/ports";
import { reportedGateway } from "@opendatalabs/personal-server-ts-core/schemas";
import type { Logger } from "pino";

import type { IdentityInfo } from "../app.js";
import type { BuildIdentity } from "../build-identity.js";
import type { TunnelStatusInfo } from "../tunnel/index.js";
import type { DrkStatus } from "../drk/live-owner-keys.js";
import {
  arrivedOnLoopbackListener,
  isSameOriginLoopbackRequest,
} from "../middleware/local-listener.js";

export interface HealthDeps {
  version: string;
  /** Which build is running, read once at start-up; absent when unknown. */
  build?: BuildIdentity;
  startedAt: Date;
  serverOrigin?: string | (() => string);
  serverOwner?: `0x${string}`;
  localApprovalPort?: number;
  serverPort?: number;
  identity?: IdentityInfo;
  gateway?: GatewayClient;
  gatewayConfig?: DataPortabilityGatewayConfig & { url?: string };
  logger?: Logger;
  getTunnelStatus?: () => TunnelStatusInfo | null;
  runtimeAvailability?: RuntimeAvailabilityPort;
  /** The DRK this server holds (spec 4.9 status); null on the signature only. */
  drkStatus?: () => DrkStatus | null;
}

export function healthRoute(deps: HealthDeps): Hono {
  const app = new Hono();
  const gatewayConfig = reportedGateway(deps.gatewayConfig);

  app.get("/health", async (c) => {
    // The owner's address is the internal subject id, so only this computer's
    // own loopback callers get it. A tunneled request looks local by peer
    // address; the listener it arrived on is what tells them apart.
    const includeOwner =
      arrivedOnLoopbackListener(c, {
        localApprovalPort: deps.localApprovalPort,
        serverPort: deps.serverPort,
      }) && isSameOriginLoopbackRequest(c);
    const uptimeMs = Date.now() - deps.startedAt.getTime();
    let serverId = deps.identity?.serverId ?? null;

    if (deps.identity && deps.gateway) {
      try {
        const server = await deps.gateway.getServer(deps.identity.address);
        serverId = server?.id ?? null;
      } catch (err) {
        // Keep health endpoint available even if gateway is unreachable.
        serverId = null;
        deps.logger?.debug(
          { err, serverAddress: deps.identity.address },
          "Gateway lookup failed during health check",
        );
      }
    }

    const identity = deps.identity
      ? {
          address: deps.identity.address,
          publicKey: deps.identity.publicKey,
          serverId,
        }
      : null;

    const tunnelStatus = deps.getTunnelStatus?.() ?? null;
    const fallbackOrigin =
      typeof deps.serverOrigin === "function"
        ? deps.serverOrigin()
        : deps.serverOrigin;
    const tunnelPublicUrl = tunnelStatus?.publicUrl ?? null;
    const tunnelReady =
      tunnelStatus?.status === "connected" && tunnelStatus.routable !== false;
    const apiOrigin =
      tunnelReady && tunnelPublicUrl
        ? tunnelPublicUrl
        : (fallbackOrigin ?? null);
    const registrationUrl = tunnelPublicUrl ?? apiOrigin;
    const registration =
      deps.serverOwner && identity && registrationUrl
        ? {
            ...(includeOwner ? { ownerAddress: deps.serverOwner } : {}),
            serverAddress: identity.address,
            publicKey: identity.publicKey,
            serverUrl: registrationUrl,
            serverId,
            registered: Boolean(serverId),
          }
        : null;
    const tunnel =
      tunnelStatus && registration && tunnelStatus.publicUrl
        ? {
            ...tunnelStatus,
            routable:
              registration.registered && tunnelStatus.routable !== false,
            warning: registration.registered
              ? tunnelStatus.warning
              : "Server not registered with gateway",
          }
        : tunnelStatus;
    const runtimeAvailable =
      (await deps.runtimeAvailability?.isAvailable()) ?? true;

    return c.json({
      status: runtimeAvailable ? "healthy" : "unavailable",
      version: deps.version,
      ...(deps.build
        ? {
            build: {
              commit: deps.build.commit,
              dirty: deps.build.dirty,
              source: deps.build.source,
            },
          }
        : {}),
      uptime: Math.floor(uptimeMs / 1000),
      ...(includeOwner ? { owner: deps.serverOwner ?? null } : {}),
      apiOrigin,
      gatewayUrl: gatewayConfig?.url ?? null,
      gatewayConfig,
      identity,
      registration,
      tunnel,
      runtime: {
        kind: "ps-node",
        available: runtimeAvailable,
      },
      drk: deps.drkStatus?.() ?? null,
    });
  });

  return app;
}
