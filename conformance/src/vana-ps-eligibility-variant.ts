// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// `controls.setEligibility("temporal-capability")` for the authorization family: the owner's privately accepted
// declaration lacks the consent-time field of the date-time stream (AS-27c, AS-27d).
//
// No owner route changes an accepted declaration, so the state is made the way an operator would make it: by booting
// the server with another configuration. The launcher starts a second throwaway server (src/vana-ps-clock-process.ts,
// variant "no-consent-time") whose selection declaration is the fixture's own without that one field
// (src/vana-ps-variant.ts), and seeds the selection fixture in it through the ordinary routes. It is a boot with other
// input, not a hook in the product, so it carries no test-hook label.
//
// Binding (review fixes): the variant is usable only after `verifyVariant` shows, from the variant's own answers, that
// it publishes the same discovery document as the main server (same build and configuration, origin aside) and that its
// owner stream metadata for the date-time stream has no consent-time field (the intended declaration). A request is
// re-addressed only when its path is one the variant's own discovery document names. The variant lives for one case:
// the next case boots its own. Members resolve the active instance when they are called, not when they are read.
//
// Scope: the family is switched to that server only between `setEligibility("temporal-capability")` and the next
// `setEligibility` of any other value, or the start of the next case, or teardown. While it is switched, every member
// the case reads from the family (request, review, introspect, controls, ...) is the variant family's own, built from
// the variant server's origin, client, owner token and source, and a request addressed to the main server's origin is
// sent to the variant's origin instead (the client's endpoints were read from the main server's metadata before the
// switch). Nothing is mutated in the main family or in its configuration; other cases see exactly what they saw before.

import type { AuthorizationControls, AuthorizationFamily } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";
import { SELECTION_FIXTURE } from "@pdpp/conformance-suite";
import { launchVanaClockProcess, type VanaClockProcess } from "./vana-ps-clock-process.ts";
import { vanaFamiliesWithSetup } from "./vana-ps-families.ts";
import { mintOwnerToken } from "./vana-ps-owner.ts";

type Fetch = typeof fetch;
type SetEligibility = NonNullable<AuthorizationControls["setEligibility"]>;

export interface NoConsentTimeVariantOptions {
  /** The launcher's clock boot file, validated by the caller. */
  readonly bootPath: string;
  /** The main server's origin base: requests addressed to it are sent to the variant while it is switched in. */
  readonly baseUrl: string;
  readonly purposeCode: string;
  readonly stream: { readonly name: string; readonly fields: readonly string[] };
  readonly http?: Fetch;
  readonly launch?: typeof launchVanaClockProcess;
  /** The family for the second server. Defaults to the ordinary authorization family on that server, selection seeded. */
  readonly build?: (process: VanaClockProcess) => Promise<AuthorizationFamily>;
  /**
   * Show that the booted server is the assessed build with the intended declaration, from its own answers. Returns the
   * request paths its discovery document publishes. Throws when that cannot be shown; the cases then stay not run.
   */
  readonly verifyVariant?: (process: VanaClockProcess) => Promise<readonly string[]>;
}

interface Booted {
  readonly process: VanaClockProcess;
  readonly family: AuthorizationFamily;
  /** Paths the variant's own discovery document names. Only these are re-addressed to it. */
  readonly paths: ReadonlySet<string>;
}

type Json = Record<string, unknown>;

const stable = (value: unknown): unknown =>
  Array.isArray(value)
    ? value.map(stable)
    : value && typeof value === "object"
      ? Object.fromEntries(Object.entries(value as Json).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, stable(v)]))
      : value;

function urlPaths(value: unknown, origin: string, into: Set<string>): void {
  if (typeof value === "string") {
    try {
      const url = new URL(value);
      if (url.origin === origin) into.add(url.pathname);
    } catch {
      // not a URL
    }
  } else if (Array.isArray(value)) {
    for (const item of value) urlPaths(item, origin, into);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value as Json)) urlPaths(item, origin, into);
  }
}

async function json(response: Response): Promise<Json | undefined> {
  if (response.status !== 200) return undefined;
  const body = (await response.json().catch(() => undefined)) as unknown;
  return body && typeof body === "object" && !Array.isArray(body) ? (body as Json) : undefined;
}

/**
 * The default evidence that the booted server is the assessed build with the intended declaration:
 * 1. its own discovery document equals the main server's with only the origin differing (same build, same
 *    configuration), and every URL in it is on its own origin;
 * 2. its owner stream metadata for the date-time stream reports no consent-time field (the declaration it runs on).
 * The launcher publishes no commit on a route, so build identity is the discovery document's equality, not a label.
 */
export function defaultVerifyVariant(
  mainMetadataUrl: string,
  mainOrigin: string,
  sourceStream: string,
  http: Fetch
): (process: VanaClockProcess) => Promise<readonly string[]> {
  return async (process) => {
    const variantOrigin = new URL(process.baseUrl).origin;
    const path = new URL(mainMetadataUrl).pathname;
    const main = await json(await http(`${mainOrigin}${path}`));
    const own = await json(await http(`${variantOrigin}${path}`));
    if (!main || !own) throw new Error("The discovery document of the main or variant server could not be read");
    const shape = (doc: Json, origin: string) => JSON.stringify(stable(doc)).split(origin).join("<origin>");
    if (shape(main, mainOrigin) !== shape(own, variantOrigin)) {
      throw new Error("The variant's discovery document differs from the main server's beyond its origin");
    }
    if (JSON.stringify(own).includes(mainOrigin)) throw new Error("The variant's discovery document names the main origin");
    const paths = new Set<string>([path]);
    urlPaths(own, variantOrigin, paths);
    if (paths.size < 2) throw new Error("The variant's discovery document names no endpoint on its own origin");
    const token = await mintOwnerToken(variantOrigin, process.ownerBootstrapToken, process.sourceId, http);
    if (!token) throw new Error("The variant did not issue an owner token");
    const stream = await json(
      await http(`${variantOrigin}/v1/streams/${encodeURIComponent(sourceStream)}`, { headers: { authorization: `Bearer ${token}` } })
    );
    if (!stream || stream.object !== "stream_metadata" || stream.name !== sourceStream || stream.consent_time_field !== null) {
      throw new Error("The variant's owner stream metadata does not show a declaration lacking the consent-time field");
    }
    return [...paths];
  };
}

const NOT_SERVED = ["limits"] as const;
const isServed = (property: string | symbol) => !NOT_SERVED.includes(property as (typeof NOT_SERVED)[number]);

export function withNoConsentTimeVariant(base: AuthorizationFamily, options: NoConsentTimeVariantOptions) {
  const http = options.http ?? fetch;
  const launch = options.launch ?? launchVanaClockProcess;
  const mainOrigin = new URL(options.baseUrl).origin;
  let booted: Promise<Booted> | undefined;
  let active: Booted | undefined;

  const ordinary = async (process: VanaClockProcess): Promise<AuthorizationFamily> => {
    const built = vanaFamiliesWithSetup(
      {
        baseUrl: process.baseUrl,
        clientId: process.clientId,
        ownerBootstrapToken: process.ownerBootstrapToken,
        purposeCode: options.purposeCode,
        redirectUri: process.redirectUri,
        sourceId: process.sourceId,
        stream: options.stream,
      },
      http
    );
    await built.prepareSelection();
    const family = built.families.authorization;
    if (!family) {
      throw new Error("The variant server supplied no authorization family");
    }
    return family;
  };

  const verify =
    options.verifyVariant ?? defaultVerifyVariant(base.metadataUrl, mainOrigin, SELECTION_FIXTURE.dateTime, http);

  const boot = async (): Promise<Booted> => {
    const process = await launch(options.bootPath, Date.now(), undefined, { variant: "no-consent-time" });
    try {
      const paths = new Set(await verify(process));
      return { process, family: await (options.build ?? ordinary)(process), paths };
    } catch (error) {
      await process.close();
      throw error;
    }
  };

  const activate = async (): Promise<void> => {
    try {
      booted ??= boot();
      const ready = await booted;
      // The variant's clock follows the wall clock the main server runs on, as at its launch.
      await ready.process.advanceTo(Date.now());
      active = ready;
    } catch (error) {
      // A variant that is not shown usable is never kept, and its process is closed here, not left to teardown.
      active = undefined;
      const pending = booted;
      booted = undefined;
      await (await pending?.catch(() => undefined))?.process.close().catch(() => undefined);
      throw stop.adapterError("The server booted with a declaration lacking the consent-time field could not be made ready.", error);
    }
  };

  /** Switch back to the main server. The variant stays up until the case ends, so a second use is not a second boot. */
  const deactivate = (): void => {
    active = undefined;
  };

  const close = async (): Promise<void> => {
    deactivate();
    const pending = booted;
    booted = undefined;
    await (await pending?.catch(() => undefined))?.process.close();
  };

  const toVariant = async (request: Request, variant: Booted): Promise<Request> => {
    const url = new URL(request.url);
    if (url.origin !== mainOrigin) {
      return request;
    }
    if (!variant.paths.has(url.pathname)) {
      throw stop.adapterError(
        "A request to the main server was not one of the endpoints the variant's own discovery document names.",
        new Error(url.pathname)
      );
    }
    const target = new URL(`${url.pathname}${url.search}`, variant.process.baseUrl);
    const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.clone().arrayBuffer();
    return new Request(target, {
      method: request.method,
      headers: request.headers,
      redirect: request.redirect,
      ...(body === undefined ? {} : { body }),
    });
  };

  const setEligibility: SetEligibility = async (value) => {
    if (value === "temporal-capability") {
      await activate();
      return;
    }
    deactivate();
    const inner = base.controls?.setEligibility;
    if (!inner) {
      throw stop.control("controls.setEligibility", `The owner eligibility state ${value}`);
    }
    await inner(value);
  };

  /** The instance a call is made on is chosen when it is called, so a kept reference cannot reach a stale instance. */
  const current = (): AuthorizationFamily => active?.family ?? base;

  const controls = new Proxy({} as NonNullable<AuthorizationFamily["controls"]>, {
    get(_target, property) {
      if (property === "setEligibility") return setEligibility;
      const present = Reflect.get(current().controls ?? {}, property);
      if (typeof present !== "function") return present;
      return (...args: unknown[]) => {
        const fn = Reflect.get(current().controls ?? {}, property);
        if (typeof fn !== "function") throw stop.control(`controls.${String(property)}`, "A control the serving instance does not offer");
        return fn.apply(current().controls, args);
      };
    },
    has: (_target, property) => property === "setEligibility" || Reflect.has(current().controls ?? {}, property),
  });

  /** Close the variant and drop it: its state is one case's, so the next case boots its own. */
  const resetCase = async (): Promise<void> => {
    deactivate();
    const pending = booted;
    booted = undefined;
    await (await pending?.catch(() => undefined))?.process.close();
  };

  const family = new Proxy(base, {
    get(target, property) {
      if (property === "beforeCase") {
        return async () => {
          await resetCase();
          await (target as { beforeCase?: () => Promise<void> }).beforeCase?.();
        };
      }
      if (property === "controls") return controls;
      const present = Reflect.get(active && isServed(property) ? active.family : target, property);
      if (typeof present !== "function") return present;
      if (property === "request") {
        return async (request: Request) => {
          const variant = active;
          return variant
            ? await variant.family.request(await toVariant(request, variant))
            : await target.request(request);
        };
      }
      return (...args: unknown[]) => {
        const source = active && isServed(property) ? active.family : target;
        const fn = Reflect.get(source, property);
        if (typeof fn !== "function") throw stop.control(String(property), "A member the serving instance does not offer");
        return fn.apply(source, args);
      };
    },
    has: (target, property) => property === "beforeCase" || Reflect.has(target, property),
  });

  return { family, close };
}
