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
// Scope: the family is switched to that server only between `setEligibility("temporal-capability")` and the next
// `setEligibility` of any other value, or the start of the next case, or teardown. While it is switched, every member
// the case reads from the family (request, review, introspect, controls, ...) is the variant family's own, built from
// the variant server's origin, client, owner token and source, and a request addressed to the main server's origin is
// sent to the variant's origin instead (the client's endpoints were read from the main server's metadata before the
// switch). Nothing is mutated in the main family or in its configuration; other cases see exactly what they saw before.

import type { AuthorizationControls, AuthorizationFamily } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";
import { launchVanaClockProcess, type VanaClockProcess } from "./vana-ps-clock-process.ts";
import { vanaFamiliesWithSetup } from "./vana-ps-families.ts";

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
}

interface Booted {
  readonly process: VanaClockProcess;
  readonly family: AuthorizationFamily;
}

const NOT_SERVED = ["limits"] as const;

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

  const boot = async (): Promise<Booted> => {
    const process = await launch(options.bootPath, Date.now(), undefined, { variant: "no-consent-time" });
    try {
      return { process, family: await (options.build ?? ordinary)(process) };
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
      booted = undefined;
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

  const controlsOf = (source: AuthorizationFamily): AuthorizationFamily["controls"] =>
    ({ ...source.controls, setEligibility }) as AuthorizationFamily["controls"];

  const family = new Proxy(base, {
    get(target, property) {
      if (property === "beforeCase") {
        return async () => {
          deactivate();
          await (target as { beforeCase?: () => Promise<void> }).beforeCase?.();
        };
      }
      if (property === "controls") {
        return controlsOf(active?.family ?? target);
      }
      const variant = active;
      if (!variant || NOT_SERVED.includes(property as (typeof NOT_SERVED)[number])) {
        return Reflect.get(target, property);
      }
      if (property === "request") {
        return async (request: Request) => await variant.family.request(await toVariant(request, variant));
      }
      return Reflect.get(variant.family, property);
    },
    has: (target, property) => property === "beforeCase" || Reflect.has(target, property),
  });

  return { family, close };
}
