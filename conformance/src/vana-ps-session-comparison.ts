// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

type Actor = "client-grant" | "owner-session";

interface Leg {
  readonly scopeFingerprint: string;
  readonly visibleRows: number;
  readonly equalitySignalled: boolean;
  readonly orderingSignalled: boolean;
}

interface Pair {
  readonly unchanged: Leg;
  readonly hiddenChange: Leg;
  readonly hiddenChangeOutsideScope: boolean;
  readonly sameVisibleProjection: boolean;
}

interface SessionComparisonReceipt {
  readonly provenance: "independent-authorized-capture";
  readonly actor: Actor;
  readonly effectiveScopeFingerprint: string;
  readonly populated: Pair;
  readonly empty: Pair;
}

interface SessionComparisonContext {
  readonly sessionComparisonReceipts?: readonly unknown[];
}

type ComparisonReceipts = Readonly<Record<Actor, SessionComparisonReceipt>>;
type Data = Record<string, unknown>;

const SCOPE_DIGEST = /^[a-f0-9]{64}$/u;

function ownData(value: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor?.enumerable === true && Object.hasOwn(descriptor, "value") ? descriptor.value as unknown : undefined;
}

function record(value: unknown): value is Data {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactFields(value: unknown, keys: readonly string[]): value is Data {
  return record(value) && Reflect.ownKeys(value).length === keys.length &&
    keys.every((key) => ownData(value, key) !== undefined);
}

function leg(value: unknown, scope: string, empty: boolean): Leg | undefined {
  if (!exactFields(value, ["scopeFingerprint", "visibleRows", "equalitySignalled", "orderingSignalled"])) {
    return undefined;
  }
  const { scopeFingerprint, visibleRows, equalitySignalled, orderingSignalled } = value;
  if (scopeFingerprint !== scope || typeof visibleRows !== "number" || !Number.isSafeInteger(visibleRows) ||
      (empty ? visibleRows !== 0 : visibleRows <= 0) ||
      typeof equalitySignalled !== "boolean" || typeof orderingSignalled !== "boolean") {
    return undefined;
  }
  return { scopeFingerprint, visibleRows, equalitySignalled, orderingSignalled };
}

function pair(value: unknown, scope: string, empty: boolean): Pair | undefined {
  if (!exactFields(value, ["unchanged", "hiddenChange", "hiddenChangeOutsideScope", "sameVisibleProjection"]) ||
      value.hiddenChangeOutsideScope !== true || value.sameVisibleProjection !== true) {
    return undefined;
  }
  const unchanged = leg(value.unchanged, scope, empty);
  const hiddenChange = leg(value.hiddenChange, scope, empty);
  if (!unchanged || !hiddenChange || unchanged.visibleRows !== hiddenChange.visibleRows) return undefined;
  return {
    unchanged, hiddenChange,
    hiddenChangeOutsideScope: value.hiddenChangeOutsideScope,
    sameVisibleProjection: value.sameVisibleProjection,
  };
}

function receipt(candidates: readonly unknown[], actor: Actor): SessionComparisonReceipt | undefined {
  // Other report categories do not contribute. More than one candidate naming this actor is ambiguous,
  // even if exactly one of those candidates is otherwise well shaped.
  const matches = candidates.filter((item) => record(item) && ownData(item, "actor") === actor);
  if (matches.length !== 1) return undefined;
  const value: unknown = matches[0];
  if (!exactFields(value, ["provenance", "actor", "effectiveScopeFingerprint", "populated", "empty"]) ||
      value.provenance !== "independent-authorized-capture" || value.actor !== actor ||
      typeof value.effectiveScopeFingerprint !== "string" || !SCOPE_DIGEST.test(value.effectiveScopeFingerprint)) {
    return undefined;
  }
  const scope = value.effectiveScopeFingerprint;
  const populated = pair(value.populated, scope, false);
  const empty = pair(value.empty, scope, true);
  if (!populated || !empty) return undefined;
  return { provenance: value.provenance, actor, effectiveScopeFingerprint: scope, populated, empty };
}

/**
 * Project only previously supplied redacted observations. The caller must already independently establish
 * actual provenance and the capture's authorized scope; this helper does not authenticate that provenance.
 * No product access is performed. Missing, ambiguous or malformed receipts yield no comparison, and any
 * supplied differences between complete legs remain intact for the suite to judge.
 */
export function captureSessionComparison(ctx: SessionComparisonContext): ComparisonReceipts | undefined {
  const candidates = ctx.sessionComparisonReceipts;
  if (!Array.isArray(candidates)) return undefined;
  const client = receipt(candidates, "client-grant");
  const owner = receipt(candidates, "owner-session");
  return client && owner ? { "client-grant": client, "owner-session": owner } : undefined;
}
