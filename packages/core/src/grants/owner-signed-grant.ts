/**
 * The Personal Server checks the user's own signature on every gateway grant
 * it serves a read under, instead of trusting the gateway's database row.
 *
 * Model and invariants: `spec/grant-read/` (TLA+, checked with TLC). The
 * decision implemented here is the model's `sigFloor` design:
 *
 *   serve only if
 *     - the row's (grantor, grantee, scopes, grantVersion, expiresAt) is an
 *       EIP-712 GrantRegistration signed, for THIS deployment's domain, by
 *       the server owner or an accepted delegate key            (NoForgedGrant)
 *     - the row is not revoked, and the signed expiry is in the future
 *     - grantVersion  >  every verified revocation version this server has
 *       seen for (owner, grantee), and
 *       grantVersion  >= every verified registration version it has seen
 *                                                               (NoRollback)
 *
 * The floors are kept in a durable store so a restart does not reset them
 * (model config 05 shows the rollback an in-memory floor allows).
 *
 * What this does NOT stop (model configs 06 and 07, stated in the README):
 *   - a gateway that withholds a revocation this server has never been shown
 *     (freeze attack). Closing it needs a second source: the chain, or the
 *     owner pushing the revocation to this server.
 *   - a stolen delegate key: its signatures are owner power until the owner
 *     deregisters it.
 *
 * Every refusal is a ProtocolError, so the listing path can skip a bad row
 * the way it skips any other non-matching grant.
 */
import {
  getAddress,
  isAddress,
  recoverTypedDataAddress,
  type Address,
} from "viem";
import type {
  DataPortabilityGatewayConfig,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/browser";
import {
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  grantRegistrationDomain,
  grantRevocationDomain,
} from "@opendatalabs/vana-sdk/browser";
import {
  GrantExpiredError,
  GrantOwnerMismatchError,
  GrantRevokedError,
  InvalidSignatureError,
} from "../errors/catalog.js";
import { parseGatewayGrantDeadline } from "./gateway-grant.js";

const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
const SIGNATURE_65 = /^0x[0-9a-fA-F]{130}$/;
const UINT = /^(0|[1-9][0-9]{0,77})$/;
const MAX_UINT256 = 2n ** 256n - 1n;

export interface GrantFloor {
  /** Highest grantVersion of a revocation this server verified. */
  revokedVersion: bigint;
  /** Highest grantVersion of a registration this server verified. */
  registeredVersion: bigint;
}

/**
 * Durable, monotonic per-(owner, grantee) version floors. `raise` must never
 * lower a stored value; implementations take the max.
 */
export interface GrantFloorStore {
  get(owner: string, granteeId: string): Promise<GrantFloor | null>;
  raise(
    owner: string,
    granteeId: string,
    floor: Partial<GrantFloor>,
  ): Promise<void>;
}

export interface VerifiedGrantRegistration {
  grantorAddress: Address;
  granteeId: `0x${string}`;
  scopes: string[];
  grantVersion: bigint;
  /** Signed unix seconds; 0n = no expiry. */
  expiresAt: bigint;
  /** Recovered signer: the owner or an accepted delegate. */
  signer: Address;
}

export interface GrantAuthenticityPort {
  /**
   * Throws a ProtocolError unless `grant` is a live registration signed by
   * `serverOwner` (or an accepted delegate) and not older than this server's
   * floor for (owner, grantee). Learns from what it sees: a verified
   * revocation or registration raises the floor.
   */
  assertOwnerSigned(
    grant: GatewayGrantResponse,
    serverOwner: string,
  ): Promise<VerifiedGrantRegistration>;
}

export interface GrantAuthenticityOptions {
  /** Chain id + DataPortabilityPermissions address: the EIP-712 domain. */
  gatewayConfig: DataPortabilityGatewayConfig;
  /**
   * Keys besides the owner whose grant signatures this server accepts. In
   * practice: this server's own signer, which signs grants it creates for
   * MCP and API approvals (`contracts/grants.ts` createGrantContract).
   */
  delegates: readonly string[];
  floors: GrantFloorStore;
  nowMs?: () => number;
}

function invalid(reason: string, details: Record<string, unknown> = {}) {
  return new InvalidSignatureError({ reason, ...details });
}

function parseUint(value: unknown): bigint | null {
  if (typeof value !== "string" || !UINT.test(value)) return null;
  const n = BigInt(value);
  return n <= MAX_UINT256 ? n : null;
}

/**
 * The signed expiry in whole seconds. The gateway stores
 * `new Date(seconds * 1000)`, so a genuine row is a whole second. A row with
 * a sub-second part is not something the gateway writes; refuse it rather
 * than guess which second was signed.
 */
function signedExpirySeconds(grant: GatewayGrantResponse): bigint | null {
  const deadline = parseGatewayGrantDeadline(grant.expiresAt);
  if (deadline === undefined) return null;
  if (deadline === null) return 0n;
  if (deadline.expiryMs !== Number(deadline.unixSeconds) * 1000) return null;
  return deadline.unixSeconds;
}

export function createGrantAuthenticity(
  options: GrantAuthenticityOptions,
): GrantAuthenticityPort {
  const nowMs = options.nowMs ?? (() => Date.now());
  const delegates = new Set(
    options.delegates.filter((d) => isAddress(d)).map((d) => d.toLowerCase()),
  );
  const regDomain = grantRegistrationDomain(options.gatewayConfig);
  const revDomain = grantRevocationDomain(options.gatewayConfig);

  function acceptedSigner(signer: string, owner: string): boolean {
    const s = signer.toLowerCase();
    return s === owner.toLowerCase() || delegates.has(s);
  }

  async function recover(
    kind: "registration" | "revocation",
    message: Record<string, unknown>,
    signature: string,
  ): Promise<Address | null> {
    try {
      if (kind === "registration") {
        return await recoverTypedDataAddress({
          domain: regDomain,
          types: GRANT_REGISTRATION_TYPES,
          primaryType: "GrantRegistration",
          message: message as never,
          signature: signature as `0x${string}`,
        });
      }
      return await recoverTypedDataAddress({
        domain: revDomain,
        types: GRANT_REVOCATION_TYPES,
        primaryType: "GrantRevocation",
        message: message as never,
        signature: signature as `0x${string}`,
      });
    } catch {
      return null;
    }
  }

  return {
    async assertOwnerSigned(grant, serverOwner) {
      if (!serverOwner || !isAddress(serverOwner)) {
        throw new GrantOwnerMismatchError({
          grantId: grant?.id,
          expected: serverOwner ?? null,
          actual: grant?.grantorAddress ?? null,
        });
      }
      if (
        typeof grant.grantorAddress !== "string" ||
        grant.grantorAddress.toLowerCase() !== serverOwner.toLowerCase()
      ) {
        throw new GrantOwnerMismatchError({
          grantId: grant.id,
          expected: serverOwner,
          actual: grant.grantorAddress ?? null,
        });
      }
      const owner = getAddress(serverOwner);
      const granteeId = grant.granteeId;
      if (typeof granteeId !== "string" || !BYTES32.test(granteeId)) {
        throw invalid("Grant has no valid granteeId", { grantId: grant.id });
      }
      const grantVersion = parseUint(grant.grantVersion);
      if (grantVersion === null || grantVersion < 1n) {
        throw invalid("Grant has no valid grantVersion", { grantId: grant.id });
      }

      // --- Revoked row: learn from it if we can verify it, then refuse. ---
      // A gateway can always make a grant look revoked (that only denies
      // service, which it can do anyway). It cannot raise the floor without
      // a revocation the owner or a delegate really signed.
      if (grant.revokedAt !== null) {
        const revSig = grant.revocationSignature;
        if (
          typeof revSig === "string" &&
          SIGNATURE_65.test(revSig) &&
          typeof grant.id === "string" &&
          BYTES32.test(grant.id)
        ) {
          const revSigner = await recover(
            "revocation",
            { grantorAddress: owner, grantId: grant.id, grantVersion },
            revSig,
          );
          if (revSigner && acceptedSigner(revSigner, owner)) {
            await options.floors.raise(owner, granteeId, {
              revokedVersion: grantVersion,
            });
          }
        }
        throw new GrantRevokedError({ grantId: grant.id });
      }

      // --- Live row: the registration signature must check. ---
      const signature = (grant as unknown as { signature?: unknown }).signature;
      if (typeof signature !== "string" || !SIGNATURE_65.test(signature)) {
        throw invalid("Grant carries no owner signature", {
          grantId: grant.id,
        });
      }
      if (
        !Array.isArray(grant.scopes) ||
        grant.scopes.length === 0 ||
        !grant.scopes.every((s) => typeof s === "string")
      ) {
        throw invalid("Grant has no valid scopes", { grantId: grant.id });
      }
      const expiresAt = signedExpirySeconds(grant);
      if (expiresAt === null) {
        throw invalid("Grant has no valid signed expiry", {
          grantId: grant.id,
        });
      }
      const message = {
        grantorAddress: owner,
        granteeId: granteeId as `0x${string}`,
        scopes: [...grant.scopes],
        grantVersion,
        expiresAt,
      };
      const signer = await recover("registration", message, signature);
      if (!signer || !acceptedSigner(signer, owner)) {
        throw invalid(
          "Grant is not signed by the owner or an accepted delegate",
          {
            grantId: grant.id,
            recovered: signer,
          },
        );
      }

      // --- Freshness against what this server has already seen. ---
      const floor = await options.floors.get(owner, granteeId);
      if (
        floor &&
        (grantVersion <= floor.revokedVersion ||
          grantVersion < floor.registeredVersion)
      ) {
        throw new GrantRevokedError({
          grantId: grant.id,
          reason:
            "The gateway returned an older grant version than this server has already seen",
          grantVersion: grantVersion.toString(),
          revokedVersion: floor.revokedVersion.toString(),
          registeredVersion: floor.registeredVersion.toString(),
        });
      }
      await options.floors.raise(owner, granteeId, {
        registeredVersion: grantVersion,
      });

      // Expiry by the SIGNED whole seconds on this server's clock.
      if (expiresAt !== 0n && Number(expiresAt) * 1000 <= nowMs()) {
        throw new GrantExpiredError({ expiresAt: Number(expiresAt) });
      }

      return { ...message, signer: getAddress(signer) };
    },
  };
}

function floorKey(owner: string, granteeId: string): string {
  return `${owner.toLowerCase()}:${granteeId.toLowerCase()}`;
}

function maxFloor(
  prev: GrantFloor | null,
  next: Partial<GrantFloor>,
): GrantFloor {
  const cur = prev ?? { revokedVersion: 0n, registeredVersion: 0n };
  return {
    revokedVersion:
      next.revokedVersion !== undefined &&
      next.revokedVersion > cur.revokedVersion
        ? next.revokedVersion
        : cur.revokedVersion,
    registeredVersion:
      next.registeredVersion !== undefined &&
      next.registeredVersion > cur.registeredVersion
        ? next.registeredVersion
        : cur.registeredVersion,
  };
}

/**
 * Process-memory floors. Tests, and runtimes with no durable store. A
 * restart forgets them: model config 05 is the rollback this allows.
 */
export function createInMemoryGrantFloorStore(): GrantFloorStore {
  const map = new Map<string, GrantFloor>();
  return {
    async get(owner, granteeId) {
      return map.get(floorKey(owner, granteeId)) ?? null;
    },
    async raise(owner, granteeId, floor) {
      const key = floorKey(owner, granteeId);
      map.set(key, maxFloor(map.get(key) ?? null, floor));
    },
  };
}

/** Minimal synchronous key-value surface a durable floor store needs. */
export interface GrantFloorKv {
  get(key: string): string | null | undefined;
  set(key: string, value: string): void;
}

/**
 * Floors over any durable string KV (SQLite table, IndexedDB-backed map).
 * Values are stored as "revoked:registered" decimal strings.
 */
export function createKvGrantFloorStore(kv: GrantFloorKv): GrantFloorStore {
  function read(key: string): GrantFloor | null {
    const raw = kv.get(key);
    if (typeof raw !== "string") return null;
    const [rev, reg] = raw.split(":");
    const r = parseUint(rev);
    const g = parseUint(reg);
    if (r === null || g === null) return null;
    return { revokedVersion: r, registeredVersion: g };
  }
  return {
    async get(owner, granteeId) {
      return read(floorKey(owner, granteeId));
    },
    async raise(owner, granteeId, floor) {
      const key = floorKey(owner, granteeId);
      const next = maxFloor(read(key), floor);
      kv.set(key, `${next.revokedVersion}:${next.registeredVersion}`);
    },
  };
}
