import { isDelegatedDataScope, isSystemScope } from "./reserved-scopes.js";
import type {
  Builder,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/browser";
import { scopeCoveredByGrant } from "@opendatalabs/vana-sdk/browser";
import {
  GrantExpiredError,
  GrantOwnerMismatchError,
  GrantRequiredError,
  GrantRevokedError,
  InvalidSignatureError,
  ProtocolError,
  PsUnavailableError,
  ScopeMismatchError,
  ServerNotConfiguredError,
  UnregisteredBuilderError,
} from "../errors/catalog.js";
import {
  type AuthSessionVerifierPort,
  type GrantListerPort,
  type GrantVerifierPort,
  type RuntimeAvailabilityPort,
} from "../ports/index.js";
import { verifyPdppGrantBinding } from "../grants/pdpp-binding.js";
import {
  assertGatewayGrantShape,
  gatewayGrantLiveness,
} from "../grants/gateway-grant.js";
import type { PdppGrantBindingStore } from "../grants/pdpp-binding-store.js";
import type { GrantAuthenticityPort } from "../grants/owner-signed-grant.js";

export interface DataReadPolicyInput {
  signer: `0x${string}`;
  grantId?: string;
  requestedScope: string;
  // fileId is retained on the input shape for backwards-compat with callers
  // that pass it; the canary policy no longer enforces fileId pinning.
  fileId?: string;
  /**
   * This server's owner address. The grant's grantor MUST equal it — a grant
   * issued by a different owner is rejected. Required (not optional) so that
   * TypeScript flags any caller that fails to bind the read to the server
   * owner; the check also fails closed at runtime for untyped/JS callers.
   */
  serverOwner: `0x${string}`;
  /**
   * The PDPP grant id the caller is reading under, when the read is authorized
   * through a PDPP grant rather than a bare chain grant (§6).
   *
   * Optional because the chain-grant read path predates PDPP and still works
   * on its own. When present — and only then — the PDPP↔chain binding is
   * enforced in addition to every existing check, never instead of one.
   */
  pdppGrantId?: string;
}

export interface DataReadPolicyPorts {
  authSessionVerifier: AuthSessionVerifierPort;
  grantVerifier: GrantVerifierPort;
  /**
   * Checks the owner's EIP-712 signature on the gateway row and this
   * server's local version floor (spec/grant-read/). Required: without it a
   * gateway or database row alone would decide who may read. A caller that
   * omits it at runtime (untyped JS) is refused, never waved through.
   */
  grantAuthenticity: GrantAuthenticityPort;
  /**
   * Retained PDPP↔chain grant bindings. Required only to serve reads that
   * present a `pdppGrantId`; a PS with no PDPP surface omits it.
   */
  pdppGrantBindings?: PdppGrantBindingStore;
  /**
   * The chain deployment this PS is configured against. Required alongside
   * `pdppGrantBindings` so a binding recorded on one network cannot authorize
   * a read on another.
   */
  chainDeployment?: { chainId: number; contractAddress: `0x${string}` };
  // feeVerifier is gone — payment is enforced by the X402 layer on
  // GET /v1/data/:scope, which forwards the builder's signed payment to
  // gateway.payForOperation. The policy no longer gates reads on
  // grant.paymentStatus.
  runtimeAvailability?: RuntimeAvailabilityPort;
}

export function assertPolicyGrantLive(
  grant: GatewayGrantResponse,
  requestedScope?: string,
): void {
  const result = gatewayGrantLiveness(grant, Date.now());
  if (result.status === "revoked")
    throw new GrantRevokedError({ grantId: grant.id });
  if (result.status === "expired") {
    throw new GrantExpiredError(
      result.expiryMs === undefined
        ? { grantId: grant.id }
        : { expiresAt: Math.floor(result.expiryMs / 1000) },
    );
  }
  if (result.status !== "live") {
    throw new ScopeMismatchError({
      requestedScope,
      reason: "Grant expiry is invalid",
    });
  }
}

/** Auth-result sentinels; see the reserved-grantId check below. */
export const SENTINEL_GRANT_IDS = new Set(["owner", "policy-bypass"]);

export async function verifyDataReadPolicy(
  input: DataReadPolicyInput,
  ports: DataReadPolicyPorts,
): Promise<GatewayGrantResponse> {
  if (!isDelegatedDataScope(input.requestedScope)) {
    throw new ScopeMismatchError({
      requestedScope: input.requestedScope,
      reason: "A concrete non-system scope is required",
    });
  }

  const available = await ports.runtimeAvailability?.isAvailable();
  if (available === false) {
    throw new PsUnavailableError();
  }

  const builder = await ports.authSessionVerifier.getBuilder(input.signer);
  if (!builder) {
    throw new UnregisteredBuilderError();
  }
  await assertBuilderAuthentic(builder, input.signer, ports);

  if (!input.grantId) {
    throw new GrantRequiredError({
      reason: "No grantId in authorization payload",
    });
  }

  // "owner" / "policy-bypass" are server-internal auth-result sentinels that
  // confer the unredacted owner view and the x402 payment exemption. Neither
  // caller input nor a gateway-supplied grant id may ever occupy them.
  if (SENTINEL_GRANT_IDS.has(input.grantId)) {
    throw new GrantRequiredError({
      reason: "Reserved grantId",
      grantId: input.grantId,
    });
  }

  const grant = await ports.grantVerifier.getGrant(input.grantId);
  if (!grant) {
    throw new GrantRequiredError({
      reason: "Grant not found",
      grantId: input.grantId,
    });
  }

  await assertGrantAuthentic(grant, input, ports);
  assertGrantAuthorizesBuilder(grant, builder, input);

  // §6 — PDPP↔chain binding. Runs last, so it strengthens the chain-grant
  // checks above rather than substituting for them: a read presenting a PDPP
  // grant must satisfy BOTH authorities.
  if (input.pdppGrantId !== undefined) {
    // Fail closed. A PS that cannot check the binding must not serve the read
    // as if there were nothing to check — that would make the binding
    // bypassable by simply omitting the store.
    //
    // The client is told only that no binding authorizes the read. Reporting
    // "this server is misconfigured" would disclose the operator's deployment
    // state to an unauthorized caller, and the distinction is useless to a
    // client either way: both mean "not authorized here". `misconfigured` is
    // carried in the details for the operator's logs.
    if (!ports.pdppGrantBindings || !ports.chainDeployment) {
      throw new GrantRequiredError({
        reason: "No binding authorizes this PDPP grant",
        pdppGrantId: input.pdppGrantId,
        misconfigured: true,
      });
    }

    const binding = ports.pdppGrantBindings.getByPdppGrantId(input.pdppGrantId);
    if (!binding) {
      throw new GrantRequiredError({
        reason: "No retained binding for this PDPP grant",
        pdppGrantId: input.pdppGrantId,
      });
    }

    // The binding must point at the very chain grant we just validated;
    // otherwise a caller could pair a valid PDPP grant with an unrelated
    // chain grant that happens to pass on its own.
    if (binding.permission.permissionId !== grant.id) {
      throw new ScopeMismatchError({
        requestedScope: input.requestedScope,
        reason: "PDPP binding does not reference the presented chain grant",
        expected: binding.permission.permissionId,
        actual: grant.id,
      });
    }

    verifyPdppGrantBinding({
      binding,
      pdppGrantId: input.pdppGrantId,
      serverOwner: input.serverOwner,
      requestSigner: input.signer,
      chainGrant: grant,
      deployment: ports.chainDeployment,
    });
  }

  return grant;
}

/**
 * The gateway's builder row is untrusted too: without this check the gateway
 * alone would decide that the request signer IS the grantee, and could pair
 * any key with a genuine owner-signed grant.
 */
async function assertBuilderAuthentic(
  builder: Builder,
  signer: string,
  ports: Pick<DataReadPolicyPorts, "grantAuthenticity">,
): Promise<void> {
  if (!ports.grantAuthenticity) {
    throw new ServerNotConfiguredError({
      reason:
        "grantAuthenticity is required to verify the builder registration",
    });
  }
  await ports.grantAuthenticity.assertBuilderSigned(builder, signer);
}

/**
 * The gateway row is untrusted. Before any field of it is believed, the
 * owner's signature over it must check, and its version must not be older
 * than what this server has already seen. Runs before the liveness check so
 * that a revoked row still teaches the server its revocation version.
 */
async function assertGrantAuthentic(
  grant: GatewayGrantResponse,
  input: { grantId?: string; serverOwner: `0x${string}` },
  ports: Pick<DataReadPolicyPorts, "grantAuthenticity">,
): Promise<void> {
  assertGatewayGrantShape(grant);
  if (!input.serverOwner) {
    throw new ServerNotConfiguredError({
      reason: "serverOwner is required to verify grant ownership",
    });
  }
  if (!ports.grantAuthenticity) {
    throw new ServerNotConfiguredError({
      reason:
        "grantAuthenticity is required to verify the owner's grant signature",
    });
  }
  await ports.grantAuthenticity.assertOwnerSigned(grant, input.serverOwner);
}

/**
 * Every check a resolved grant must pass before it authorizes `builder`:
 * live (not revoked, not expired), issued by this server's owner, to this
 * builder, and — when `requestedScope` is given — covering that scope. Throws
 * the same errors the read policy always has.
 */
function assertGrantAuthorizesBuilder(
  grant: GatewayGrantResponse,
  builder: Builder,
  input: {
    signer: `0x${string}`;
    grantId?: string;
    requestedScope?: string;
    serverOwner: `0x${string}`;
  },
): void {
  assertGatewayGrantShape(grant);
  if (SENTINEL_GRANT_IDS.has(grant.id)) {
    throw new GrantRequiredError({
      reason: "Grant resolved to a reserved id",
      grantId: input.grantId,
    });
  }

  assertPolicyGrantLive(grant, input.requestedScope);

  // Canary GatewayGrantResponse is flat — scopes is a top-level string[]
  // and expiresAt is a decimal-string uint256 (`null` = perpetual). The
  // legacy signed `grant` JSON blob and `fileIds` pinning are gone.
  if (!grant.scopes || grant.scopes.length === 0) {
    throw new ScopeMismatchError({
      requestedScope: input.requestedScope,
      reason: "Grant has no scopes",
    });
  }

  if (
    input.requestedScope !== undefined &&
    !scopeCoveredByGrant(input.requestedScope, grant.scopes)
  ) {
    throw new ScopeMismatchError({
      requestedScope: input.requestedScope,
      grantedScopes: grant.scopes,
    });
  }

  if (builder.id.toLowerCase() !== grant.granteeId.toLowerCase()) {
    throw new InvalidSignatureError({
      reason: "Request signer is not the grant builder",
      expected: grant.granteeId,
      actual: input.signer,
    });
  }

  // Ownership binding — the grant MUST have been issued by THIS server's owner.
  // Otherwise any PS holding the requested scope's data would serve it under a
  // grant issued by a *different* owner (the happy-path binding is the app
  // resolving the grantor's own PS via serverAddress — a convention, not an
  // enforcement). Fail CLOSED: a missing serverOwner (server misconfig) or a
  // grant with no grantor (gateway responses are untrusted runtime data,
  // despite their type) must reject, never skip the check.
  if (!input.serverOwner) {
    throw new ServerNotConfiguredError({
      reason: "serverOwner is required to verify grant ownership",
    });
  }
  if (
    !grant.grantorAddress ||
    grant.grantorAddress.toLowerCase() !== input.serverOwner.toLowerCase()
  ) {
    throw new GrantOwnerMismatchError({
      grantId: grant.id,
      expected: input.serverOwner,
      actual: grant.grantorAddress ?? null,
    });
  }
}

export interface DataListPolicyInput {
  signer: `0x${string}`;
  /** The grant the caller presented, exactly as a read takes it. */
  grantId?: string;
  serverOwner: `0x${string}`;
}

export interface DataListPolicyPorts extends DataReadPolicyPorts {
  /**
   * Resolves grants when the caller presents none. Absent = a caller without
   * a grantId is covered by nothing.
   */
  grantLister?: GrantListerPort;
}

/**
 * The scope patterns a non-owner builder may see in a data listing
 * (`GET /v1/data`, `GET /v1/data/:scope/versions`). A presented grantId must
 * pass every read-policy check except scope coverage, and its failures throw
 * exactly as a read's would. Without one, the owner's grants to this builder
 * are looked up and each is held to the same checks; those that fail (and
 * malformed rows) are skipped, so a builder with no live grant gets `[]`, not
 * an error. A failed lookup (gateway outage) throws: the listing fails closed,
 * surfacing like a read whose grant lookup failed.
 *
 * Throws `UnregisteredBuilderError` itself, so callers need no separate
 * registration check (that would be a second gateway round-trip).
 */
export async function resolveDataListGrantScopes(
  input: DataListPolicyInput,
  ports: DataListPolicyPorts,
): Promise<string[]> {
  const available = await ports.runtimeAvailability?.isAvailable();
  if (available === false) {
    throw new PsUnavailableError();
  }
  if (!input.serverOwner) {
    throw new ServerNotConfiguredError({
      reason: "serverOwner is required to verify grant ownership",
    });
  }

  // A misconfigured server must fail loudly here, not by silently skipping
  // every row in the loop below.
  if (!ports.grantAuthenticity) {
    throw new ServerNotConfiguredError({
      reason:
        "grantAuthenticity is required to verify the owner's grant signature",
    });
  }

  const builder = await ports.authSessionVerifier.getBuilder(input.signer);
  if (!builder) {
    throw new UnregisteredBuilderError();
  }
  await assertBuilderAuthentic(builder, input.signer, ports);

  if (input.grantId) {
    if (SENTINEL_GRANT_IDS.has(input.grantId)) {
      throw new GrantRequiredError({
        reason: "Reserved grantId",
        grantId: input.grantId,
      });
    }
    const grant = await ports.grantVerifier.getGrant(input.grantId);
    if (!grant) {
      throw new GrantRequiredError({
        reason: "Grant not found",
        grantId: input.grantId,
      });
    }
    await assertGrantAuthentic(grant, input, ports);
    assertGrantAuthorizesBuilder(grant, builder, input);
    return grant.scopes.filter((scope) => !isSystemScope(scope));
  }

  if (!ports.grantLister) return [];
  // A lookup failure (gateway outage, malformed envelope) propagates: the
  // listing fails closed rather than silently coming back empty.
  const grants = await ports.grantLister.listGrantsByUser(input.serverOwner);
  if (!Array.isArray(grants)) {
    throw new ProtocolError(
      502,
      "BAD_GATEWAY",
      "Grant lookup returned an invalid response",
    );
  }
  const scopes = new Set<string>();
  for (const grant of grants) {
    // Rows for other grantees can never authorize this builder; skip them
    // before the signature check (one ecrecover and one floor update each).
    if (
      typeof (grant as { granteeId?: unknown })?.granteeId === "string" &&
      grant.granteeId.toLowerCase() !== builder.id.toLowerCase()
    ) {
      continue;
    }
    // Gateway rows are untrusted runtime data. One that lacks the fields the
    // checks below read can't authorize anything, so it is skipped like any
    // other non-matching grant instead of aborting the whole listing.
    try {
      await assertGrantAuthentic(grant, input, ports);
      assertGrantAuthorizesBuilder(grant, builder, input);
    } catch (err) {
      if (err instanceof ProtocolError) continue;
      throw err;
    }
    for (const scope of grant.scopes) {
      if (!isSystemScope(scope)) scopes.add(scope);
    }
  }
  return [...scopes];
}
