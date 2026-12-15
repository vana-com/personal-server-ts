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
 *     - at that registration version, the same message it served first
 *                                                           (NoEquivocation)
 *
 *   and, before any of that, the builder row the gateway returned for the
 *   request signer is a BuilderRegistration its owner signed for that key,
 *   with the builder id derived from the signed fields (assertBuilderSigned).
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
  encodeAbiParameters,
  getAddress,
  hashDomain,
  hashTypedData,
  isAddress,
  isAddressEqual,
  keccak256,
  recoverTypedDataAddress,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { publicKeyToAddress } from "viem/accounts";
import type {
  Builder,
  DataPortabilityGatewayConfig,
  GatewayGrantResponse,
} from "@opendatalabs/vana-sdk/browser";
import {
  BUILDER_REGISTRATION_TYPES,
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  builderRegistrationDomain,
  grantRegistrationDomain,
  grantRevocationDomain,
} from "@opendatalabs/vana-sdk/browser";
import {
  GrantExpiredError,
  GrantOwnerMismatchError,
  GrantRevokedError,
  InvalidSignatureError,
  ProtocolError,
  UnregisteredBuilderError,
} from "../errors/catalog.js";
import { parseGatewayGrantDeadline } from "./gateway-grant.js";
import { deriveBuilderId } from "../policy/signed-artifacts.js";

const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
const SIGNATURE_65 = /^0x[0-9a-fA-F]{130}$/;
const UINT = /^(0|[1-9][0-9]{0,77})$/;
const MAX_UINT256 = 2n ** 256n - 1n;

export interface GrantFloor {
  /** Highest grantVersion of a revocation this server verified. */
  revokedVersion: bigint;
  /** Highest grantVersion of a registration this server verified. */
  registeredVersion: bigint;
  /**
   * EIP-712 digest of the first registration this server verified AT
   * `registeredVersion`. A different owner-signed message at that same
   * version is refused (NoEquivocation, model config 12). First seen wins:
   * the PS cannot tell the gateway's accepted message from a refused
   * second-device signature, so a gateway that shows the refused one first
   * locks the pair until the owner signs a higher version (config 13).
   */
  registeredDigest?: string;
}

/**
 * Durable, monotonic per-(owner, grantee) version floors. `raise` must never
 * lower a stored value; implementations take the max. `raise` is atomic per
 * key and returns the floor as stored after the merge: the read decision is
 * made on that value, so two concurrent reads cannot both win one version.
 */
export interface GrantFloorStore {
  get(owner: string, granteeId: string): Promise<GrantFloor | null>;
  raise(
    owner: string,
    granteeId: string,
    floor: Partial<GrantFloor>,
  ): Promise<GrantFloor>;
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

/** The gateway's builder row plus its owner's registration signature. */
export type SignedBuilderRow = Builder & { signature?: unknown };

export interface GrantAuthenticityPort {
  /**
   * Throws a ProtocolError unless `builder` is a BuilderRegistration its
   * owner signed, whose public key is `requestSigner`, and whose id is the one
   * derived from those signed fields. Without this the gateway alone would
   * decide which request signer IS the grantee.
   */
  assertBuilderSigned(
    builder: SignedBuilderRow,
    requestSigner: string,
  ): Promise<void>;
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

const DATA_PORTABILITY_DOMAIN_TYPEHASH = keccak256(
  toHex("DataPortabilityDomain(uint256 chainId,address verifyingContract)"),
);

/**
 * The grant ids the gateway can have computed for (owner, granteeId):
 * keccak256(abi.encode(domainSeparator, owner, granteeId)), where the
 * gateway reads `domainSeparator()` from the permissions contract. That is
 * either the legacy custom DataPortabilityDomain hash or the standard EIP-712
 * domain hash (which must equal the grant-signing domain for the contract to
 * verify those signatures). Data-gateway lib/grants.ts computeGrantId.
 */
export function candidateGrantIds(
  config: DataPortabilityGatewayConfig,
  owner: Address,
  granteeId: Hex,
): Hex[] {
  const contract = getAddress(
    config.contracts.dataPortabilityPermissions as string,
  );
  const custom = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }],
      [DATA_PORTABILITY_DOMAIN_TYPEHASH, BigInt(config.chainId), contract],
    ),
  );
  const d = grantRegistrationDomain(config);
  const standard = hashDomain({
    domain: {
      name: d.name as string,
      version: d.version as string,
      chainId: BigInt(d.chainId as number | bigint),
      verifyingContract: d.verifyingContract as Address,
    },
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
    },
  });
  return [custom, standard].map((sep) =>
    keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "address" }, { type: "bytes32" }],
        [sep, owner, granteeId],
      ),
    ),
  );
}

function sameAddress(a: unknown, b: unknown): boolean {
  try {
    return (
      typeof a === "string" &&
      typeof b === "string" &&
      isAddressEqual(a as Address, b as Address)
    );
  } catch {
    return false;
  }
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
    async assertBuilderSigned(builder, requestSigner) {
      const sig = builder?.signature;
      if (
        !builder ||
        typeof sig !== "string" ||
        !SIGNATURE_65.test(sig) ||
        typeof builder.id !== "string" ||
        typeof builder.ownerAddress !== "string" ||
        typeof builder.granteeAddress !== "string" ||
        typeof builder.publicKey !== "string" ||
        typeof builder.appUrl !== "string"
      ) {
        throw new UnregisteredBuilderError({
          reason: "Builder row carries no owner signature",
        });
      }
      let registrar: Address;
      let keyAddress: Address;
      let derivedId: Hex;
      try {
        registrar = await recoverTypedDataAddress({
          domain: builderRegistrationDomain(options.gatewayConfig),
          types: BUILDER_REGISTRATION_TYPES,
          primaryType: "BuilderRegistration",
          message: {
            ownerAddress: builder.ownerAddress as Address,
            granteeAddress: builder.granteeAddress as Address,
            publicKey: builder.publicKey,
            appUrl: builder.appUrl,
          },
          signature: sig as `0x${string}`,
        });
        keyAddress = publicKeyToAddress(builder.publicKey as `0x${string}`);
        derivedId = deriveBuilderId(builder, options.gatewayConfig);
      } catch {
        throw new UnregisteredBuilderError({
          reason: "Builder registration does not verify",
        });
      }
      if (
        !sameAddress(registrar, builder.ownerAddress) ||
        !sameAddress(keyAddress, builder.granteeAddress) ||
        !sameAddress(builder.granteeAddress, requestSigner) ||
        derivedId.toLowerCase() !== builder.id.toLowerCase()
      ) {
        throw new UnregisteredBuilderError({
          reason:
            "Builder registration does not bind this request signer to this builder id",
        });
      }
    },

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
      // service, which it can do anyway). It cannot raise the floor of a
      // (owner, grantee) pair without a revocation really signed for THAT
      // pair: the signature binds the grant id, and the grant id must be the
      // one derived from (owner, granteeId).
      if (grant.revokedAt !== null) {
        const revSig = grant.revocationSignature;
        if (
          typeof revSig === "string" &&
          SIGNATURE_65.test(revSig) &&
          typeof grant.id === "string" &&
          BYTES32.test(grant.id) &&
          candidateGrantIds(
            options.gatewayConfig,
            owner,
            granteeId as Hex,
          ).some((id) => id.toLowerCase() === grant.id.toLowerCase())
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
      const digest = hashTypedData({
        domain: regDomain,
        types: GRANT_REGISTRATION_TYPES,
        primaryType: "GrantRegistration",
        message,
      });

      // --- Freshness against what this server has already seen. ---
      // One atomic step: offer this registration to the floor, then decide
      // on the floor as stored after the merge. Deciding on an earlier read
      // would let two concurrent reads both win one version (re-review
      // P2-1). The merge raises the registration floor only above the
      // revocation floor, and keeps the first digest at a version, so:
      //   served  <=>  version > revocation floor (NoRollback, withdrawals)
      //            and the floor now sits AT this version (NoRollback)
      //            with THIS message's digest (NoEquivocation).
      const merged = await options.floors.raise(owner, granteeId, {
        registeredVersion: grantVersion,
        registeredDigest: digest,
      });
      if (
        grantVersion <= merged.revokedVersion ||
        merged.registeredVersion !== grantVersion ||
        merged.registeredDigest !== digest
      ) {
        throw new GrantRevokedError({
          grantId: grant.id,
          reason:
            "The gateway returned a grant version other than the newest this server has seen",
          grantVersion: grantVersion.toString(),
          revokedVersion: merged.revokedVersion.toString(),
          registeredVersion: merged.registeredVersion.toString(),
        });
      }

      // Expiry by the SIGNED whole seconds on this server's clock.
      if (expiresAt !== 0n && Number(expiresAt) * 1000 <= nowMs()) {
        throw new GrantExpiredError({ expiresAt: Number(expiresAt) });
      }

      return { ...message, signer: getAddress(signer) };
    },
  };
}

/** A stored floor that cannot be read refuses; it never resets to zero. */
export class GrantFloorCorruptError extends ProtocolError {
  constructor(details?: Record<string, unknown>) {
    super(
      500,
      "GRANT_FLOOR_CORRUPT",
      "This server's grant version record is unreadable",
      details,
    );
  }
}

function floorKey(owner: string, granteeId: string): string {
  return `${owner.toLowerCase()}:${granteeId.toLowerCase()}`;
}

/** Monotonic merge. Exported for the durable stores. */
export function maxFloor(
  prev: GrantFloor | null,
  next: Partial<GrantFloor>,
): GrantFloor {
  const cur = prev ?? { revokedVersion: 0n, registeredVersion: 0n };
  const revokedVersion =
    next.revokedVersion !== undefined &&
    next.revokedVersion > cur.revokedVersion
      ? next.revokedVersion
      : cur.revokedVersion;
  let registeredVersion = cur.registeredVersion;
  let registeredDigest = cur.registeredDigest;
  // A registration at or below a verified revocation never moves the
  // registration floor (GrantRead.tla Read: regFloor' needs row.v > revFloor).
  if (
    next.registeredVersion !== undefined &&
    next.registeredVersion > revokedVersion
  ) {
    if (next.registeredVersion > cur.registeredVersion) {
      registeredVersion = next.registeredVersion;
      registeredDigest = next.registeredDigest;
    } else if (
      next.registeredVersion === cur.registeredVersion &&
      registeredDigest === undefined
    ) {
      registeredDigest = next.registeredDigest;
    }
  }
  return registeredDigest === undefined
    ? { revokedVersion, registeredVersion }
    : { revokedVersion, registeredVersion, registeredDigest };
}

const DIGEST = /^0x[0-9a-f]{64}$/;

/** "rev:reg" or "rev:reg:digest". Anything else is corrupt (throws). */
export function decodeFloor(raw: string): GrantFloor {
  const [rev, reg, digest, ...rest] = raw.split(":");
  const r = parseUint(rev);
  const g = parseUint(reg);
  if (
    r === null ||
    g === null ||
    rest.length > 0 ||
    (digest !== undefined && !DIGEST.test(digest))
  ) {
    throw new GrantFloorCorruptError();
  }
  return digest === undefined
    ? { revokedVersion: r, registeredVersion: g }
    : { revokedVersion: r, registeredVersion: g, registeredDigest: digest };
}

export function encodeFloor(f: GrantFloor): string {
  return f.registeredDigest === undefined
    ? `${f.revokedVersion}:${f.registeredVersion}`
    : `${f.revokedVersion}:${f.registeredVersion}:${f.registeredDigest.toLowerCase()}`;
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
      const merged = maxFloor(map.get(key) ?? null, floor);
      map.set(key, merged);
      return merged;
    },
  };
}

/** Minimal synchronous key-value surface a durable floor store needs. */
export interface GrantFloorKv {
  get(key: string): string | null | undefined;
  set(key: string, value: string): void;
}

/**
 * Floors over a synchronous durable string KV (a SQLite table). The
 * read-merge-write runs without an await, so it is atomic within one
 * process. Values are encodeFloor() strings.
 */
export function createKvGrantFloorStore(kv: GrantFloorKv): GrantFloorStore {
  function read(key: string): GrantFloor | null {
    const raw = kv.get(key);
    if (raw === null || raw === undefined) return null;
    if (typeof raw !== "string") throw new GrantFloorCorruptError();
    return decodeFloor(raw);
  }
  return {
    async get(owner, granteeId) {
      return read(floorKey(owner, granteeId));
    },
    async raise(owner, granteeId, floor) {
      const key = floorKey(owner, granteeId);
      const cur = read(key);
      const merged = maxFloor(cur, floor);
      const encoded = encodeFloor(merged);
      if (!cur || encodeFloor(cur) !== encoded) kv.set(key, encoded);
      return merged;
    },
  };
}
