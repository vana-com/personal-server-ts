// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Lifecycle fixtures use a launcher-owned test process, not the main target.
//
// Two suite members open a disposable deployment whose clock the suite drives:
//
//   - `lifecycleDeployment.open(time)` opens it at 2026-07-01T00:00Z and then moves it forward by hours and days.
//   - `tokens.openOwnerLifecycle()` opens one with a controllable test clock and the owner's history read back
//     through the suite's own JSON projection.
//
// The launcher advertises a second boot file only when the assessed Personal Server has a code-only clock.
// The routes the server does serve for these operations are bound where a case can reach them without a clock:
// the revocation endpoints in the tokens family and the owner routes in the selection fixture. The owner routes
// (`/pdpp/v1/grants`, `/owner/grants/affected`, `/owner/grants/end`, `/owner/grants/erasure`,
// `/owner/decommission`, `/owner/lifecycle/*`) answer in the product's own wire shape; the suite's
// `ownerHistory` is a different JSON projection and the contract forbids rebuilding it from another reply.

import type { LifecycleDeployment, OwnerLifecycleFixture } from "@pdpp/conformance-suite";
import { pdppRequest, stop } from "@pdpp/conformance-suite";
import { VanaPsAdapter, type VanaPsConfig } from "./vana-ps-adapter.ts";
import { launchVanaClockProcess, type VanaClockProcess } from "./vana-ps-clock-process.ts";

const CLOCK =
  "A separate, launcher-built Personal Server with a code-only clock. The current launch did not supply the disposable clock boot.";

/** The fixed-clock fixture is never borrowed from the main server. */
export function vanaLifecycleDeployment(open?: LifecycleDeployment["open"]): LifecycleDeployment {
  return {
    adapterId: "vana-personal-server",
    operationSurfaces: [
      "POST /pdpp/v1/grant-lifecycle",
      "POST /pdpp/v1/token/revoke",
      "POST /pdpp/v1/revoke",
      "POST /pdpp/v1/owner/grants/end",
      "POST /pdpp/v1/owner/grants/erasure",
      "POST /pdpp/v1/owner/lifecycle/disable-tokens",
      "POST /pdpp/v1/owner/lifecycle/reestablish",
    ],
    storageSurfaces: [],
    failureDomains: ["Personal Server process", "authorization history store (pdpp-auth.db)"],
    open: open ?? (() => {
      throw stop.control("lifecycleDeployment.open.advanceTo", CLOCK);
    }),
  };
}

/** `tokens.openOwnerLifecycle`: refuses with the missing member named. */
export function openVanaOwnerLifecycle(): never {
  throw stop.control(
    "tokens.openOwnerLifecycle.ownerHistory",
    `${CLOCK} It also serves no owner-history readback in the suite's projection: its owner routes answer in the product's own wire shape, and it has no route for a security ending or for the stored instruction history.`
  );
}

function object(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? value as Record<string, unknown> : {};
}

/** No caller-supplied origin, primary credentials or main-server state enters the fixture. */
function fixtureFor(process: VanaClockProcess, config: VanaPsConfig): OwnerLifecycleFixture {
  const stream = config.streams[0];
  if (!stream) throw stop.fixture("disposable-lifecycle-source", "A declared synthetic stream for the separate Personal Server");
  const adapter = new VanaPsAdapter({
    baseUrl: process.baseUrl,
    clientId: process.clientId,
    ownerBootstrapToken: process.ownerBootstrapToken,
    redirectUri: process.redirectUri,
    sourceId: process.sourceId,
    capabilities: config.capabilities,
    roles: config.roles,
    streams: [stream],
    targetId: config.targetId,
    targetVersion: config.targetVersion,
    ...(config.purposeCode && { purposeCode: config.purposeCode }),
  });

  const ownerPost = async (path: string, body: Readonly<Record<string, unknown>>) => {
    const owner = await adapter.ownerToken();
    if (!owner) throw stop.fixture("disposable-lifecycle-owner", "An owner token for the synthetic source of the separate server");
    return await pdppRequest(process.baseUrl, path, {
      method: "POST",
      token: owner,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  };

  return {
    metadataUrl: `${process.baseUrl}/.well-known/oauth-authorization-server/pdpp/v1`,
    registeredRedirectUri: process.redirectUri,
    now: process.now,
    advanceTo: process.advanceTo,
    close: process.close,
    issue: async (options) => {
      if (
        (options.client !== undefined && options.client !== process.clientId) ||
        options.clientAuthentication === "confidential" ||
        options.ownerId !== undefined
      ) throw stop.control("lifecycleDeployment.issue.identity", "A separately provisioned owner or client in this fixture");
      if (options.expiresAt !== undefined || options.tokenExpiresAt !== undefined)
        throw stop.control("lifecycleDeployment.issue.lifetimes", "Independent grant and token lifetime controls; the disposable clock does not change issuance policy");
      if (options.refresh === false && options.accessMode !== "single_use")
        throw stop.control("lifecycleDeployment.issue.refresh", "A continuous client configuration that does not issue refresh tokens");

      const issued = await adapter.issueGrant({
        streams: [{ name: stream.name, fields: options.fields ?? stream.fields }],
        ...(options.accessMode && { accessMode: options.accessMode }),
        ...(options.retentionDays !== undefined && {
          retention: { maxDuration: `P${options.retentionDays}D`, onExpiry: "delete" },
        }),
      });
      if (!issued) return null;

      const token = object(issued.tokenResponseBody);
      const details: unknown[] = Array.isArray(token.authorization_details) ? token.authorization_details : [];
      const approval = object(details[0]).grant;
      const grant = object(approval);
      const expires = grant.expires_at;
      const streams: unknown[] = Array.isArray(grant.streams) ? grant.streams : [];
      const fields = object(streams.find((entry) => object(entry).name === stream.name)).fields;
      const inspection = object((await adapter.coLocatedIntrospect(issued.accessToken))?.json);
      if (typeof expires !== "string" || !Number.isFinite(Date.parse(expires)) ||
        inspection.active !== true || typeof inspection.exp !== "number" || !Number.isFinite(inspection.exp))
        throw stop.fixture("disposable-lifecycle-expiry", "Independently observed grant and token expiry on the clocked server");
      if (options.refresh === true && typeof token.refresh_token !== "string")
        throw stop.fixture("disposable-lifecycle-refresh", "The observed response did not issue a refresh token for this fixture");

      return {
        accessToken: issued.accessToken,
        clientId: process.clientId,
        expiresAt: Date.parse(expires),
        grantId: issued.grantId,
        issuedGrant: approval,
        tokenExpiresAt: inspection.exp * 1000,
        tokenResponseBody: issued.tokenResponseBody,
        ...(issued.tokenRequest && { tokenRequest: issued.tokenRequest }),
        ...(Array.isArray(fields) && fields.every((field) => typeof field === "string") && { fields }),
        ...(typeof token.refresh_token === "string" && { refreshToken: token.refresh_token }),
      };
    },
    introspect: async (token) => (await adapter.coLocatedIntrospect(token))?.json,
    ownerEnd: async (grants, dispositions) => {
      const result = await ownerPost("/pdpp/v1/owner/grants/end", {
        action: "revoke", grant_ids: grants, dispositions,
      });
      return { acknowledged: result.status === 200 && object(object(result.json).result).complete === true, status: result.status };
    },
    ownerErase: async (grantId, timing) => {
      const result = await ownerPost("/pdpp/v1/owner/grants/erasure", {
        grant_id: grantId, advance: timing === "at-end",
      });
      return { acknowledged: result.status === 200 && object(object(result.json).result).complete === true };
    },
    // No ownerHistory projection: the product history endpoint reports currency and pending
    // actions, not an independent per-grant instruction ledger or a security-ending view.
  };
}

export function vanaClockFixtures(
  bootPath: string,
  config: VanaPsConfig,
  launch: typeof launchVanaClockProcess = launchVanaClockProcess,
) {
  const active = new Set<Promise<VanaClockProcess>>();
  let closed = false;
  const open = async (time: number): Promise<OwnerLifecycleFixture> => {
    if (closed) throw new Error("The Vana lifecycle fixture launcher is closed");
    const starting = launch(bootPath, time);
    active.add(starting);
    try {
      const process = await starting;
      const fixture = fixtureFor(process, config);
      return {
        ...fixture,
        close: async () => {
          await process.close();
          active.delete(starting);
        },
      };
    } catch (error) {
      try {
        const process = await starting.catch(() => undefined);
        await process?.close();
      } finally {
        active.delete(starting);
      }
      throw error;
    }
  };
  return {
    open,
    openOwner: () => open(Date.UTC(2026, 6, 1)),
    close: async () => {
      closed = true;
      await Promise.all([...active].map(async (proc) => (await proc.catch(() => undefined))?.close()));
      active.clear();
    },
  };
}
