import { z } from "zod";
import { MAX_GRANT_LIFETIME_SECONDS } from "../pdpp/grant-end.js";

/**
 * `gateway.url` when nobody set one. The name can never resolve (RFC 2606), so
 * a call to it fails at once and reaches no one.
 */
export const UNSET_GATEWAY_URL = "https://gateway.invalid";

/** Why a registration is refused then: it is signed for one network. */
export const GATEWAY_REQUIRED_MESSAGE =
  "No Vana Gateway is set. Set gateway.url and gateway.chainId in the server config before registering this server.";

/** The Gateway a server may report: null when none is set. */
export function reportedGateway<T extends { url?: string }>(
  gateway: T | undefined,
): T | null {
  return gateway && gateway.url !== UNSET_GATEWAY_URL ? gateway : null;
}

/** The old default. It is deleted, and saved configs still name it. */
const RETIRED_GATEWAY_URL =
  "https://data-gateway-env-dev-opendatalabs.vercel.app";

export const DEFAULTS = {
  server: {
    port: 8080,
    origin: "http://localhost:8080",
  },
  logging: {
    level: "info" as const,
    pretty: false,
  },
  storage: {
    backend: "local" as const,
    config: {
      vana: {
        apiUrl: "https://storage.vana.org",
      },
    },
  },
  gateway: {
    url: UNSET_GATEWAY_URL,
    chainId: 14800,
    contracts: {
      // DataRegistryV2 — addData, recordDataAccess
      dataRegistry: "0x8f1eFCdff3d0d5BB535e32620721c7EBed151867",
      // DataPortabilityPermissionsV2 — grant register/revoke
      dataPortabilityPermissions: "0x4d3FA76064D88e0454cFc4CaD7e5FeC3e3124011",
      // DataPortabilityServersV2 — server registration / trust check
      dataPortabilityServer: "0xCae2CE0e9caa6643ed28186cF57bd40Bd9E17Eab",
      // DataPortabilityGrantees (v1 retained)
      dataPortabilityGrantees: "0x8325C0A0948483EdA023A1A2Fd895e62C5131234",
      // DataPortabilityEscrow — verifyingContract for the EIP-712 domain
      // backing /v1/escrow/pay (X402 payment validation).
      dataPortabilityEscrow: "0x07d7769081adc3a3DBe91f5E4B98E9A5a6B292e3",
      // FeeRegistry — declared for SDK-type compatibility. The personal
      // server doesn't call FeeRegistry directly; fees are read off
      // gateway.getGrant().fee, which the gateway re-resolves per request.
      feeRegistry: "0xb4FA18443E0FA6cdC0280D20b8cCDB2377D13Bf2",
      // Schema registration (POST /v1/schemas) is signed against the Data
    },
  },
  devUi: {
    enabled: true,
  },
  payment: {
    // Off by default. When true, data reads are gated on the grant's
    // payment status from DP RPC (BUI-398).
    enabled: false,
  },
  sync: {
    enabled: false,
    lastProcessedTimestamp: null,
  },
  streamSync: {
    // There is no write or read key: whether this server writes and reads
    // through stream sync is the account-mode authority's answer (see
    // `sync/account-mode`), not a setting. A saved config that still names
    // either key parses and the key is dropped.
    // Off by default. When true, the old legacy files, a one-time seed, are
    // removed after this server's own import of them finishes, for a switched
    // owner. When false the same step only reads them back and reports.
    // REPAIR BEFORE THIS SETTING IS TURNED ON: `retireLegacyCopies` also erases
    // the files of a source whose import or read-back failed, so the last copy
    // of those records can be gone. The design says a failed read-back does not
    // stop the removal: confirm that, or keep the files of such a source.
    retireLegacy: false,
    // Period of the registry change probe, in milliseconds: one cheap read of
    // "did anything change?" that starts a sync cycle early. 0 turns it off.
    // See DEFAULT_CHANGE_PROBE_MS for why 5000.
    changeProbeMs: 5_000,
    // The gateway tells this server when the registry changed (a held request
    // answered on a write), so a save on another device is pulled at once.
    // The probe above stays as the fallback and rests while that push is
    // healthy and its answers carry a position. false: probe only.
    changePush: true,
    // Off by default. When true, an owner read of a stream that has no complete
    // head yet serves the parts applied so far, marked partial, and a reader
    // fills in as parts apply. When false, a stream is readable only when its
    // head is complete, as before.
    // REPAIR BEFORE THIS SETTING IS TURNED ON: a first load that stops halfway
    // refuses the new records of every source (`bootstrap_busy`) until it
    // finishes. A load without progress must be given up.
    progressiveFirstLoad: false,
  },
  replication: {
    // Off by default. When false, no replica code runs and no replica
    // schema is created. When true, the record store is built with the
    // replica port and applies the replica schema on open.
    enabled: false,
  },
  tunnel: {
    enabled: true,
    serverAddr: "frpc.server.vana.org",
    serverPort: 7000,
  },
  inference: {
    // OpenAI-compatible chat completions endpoint the derivative compute
    // layer calls. Point it at the Vana inference relay (which holds the
    // provider key) or straight at a provider for local development.
    baseUrl: "https://inference.phala.com/v1",
    model: "z-ai/glm-5.3-flash",
    // End to end encryption of prompt and answer to the Phala gateway
    // (E2EE v2): the relay only sees ciphertext. Set false only for local
    // development against a provider without ACI attestation.
    e2ee: true,
    // Newest-first items kept per source scope when a prompt is assembled.
    maxSourceItems: 50,
    // Quiet period after a source scope changes before a recompute starts.
    recomputeDebounceMs: 5_000,
  },
  pdpp: {
    // The PDPP Authorization Server is opt-in. Off by default so an existing
    // deployment gains no new authorization surface on upgrade.
    enabled: false,
    protocolProfile: "current" as "current" | "candidate-0.1.0",
    // One token per authorized client-grant read, across record and blob
    // endpoints. Owner reads are exempt. A missing override keeps this default.
    recordReadRate: {
      enabled: true,
      burstRequests: 1000,
      requestsPerSecond: 100,
    },
    // Absolute file paths of retained SourceDeclaration documents. There is
    // deliberately no trust-all option and no default: an AS that accepts any
    // declaration it can reach will issue grants over data it was never meant
    // to speak for. Empty means this server retains none and issues nothing.
    // An entry may pin the file's sha256 (hex, over the exact bytes); a file
    // whose bytes no longer match is refused. The installer that verified
    // the signed artifact writes that digest.
    declarationPaths: [] as Array<string | { path: string; sha256: string }>,
    // At most one acquisition method may write each retained source. The
    // declaration path ties an artifact method id to the source it produces.
    //
    // A method may also pin the connector's signed manifest document
    // (`manifest_path` plus the sha256 of its exact bytes). The stream-sync
    // run intake resolves a run's artifact digest only to a manifest pinned
    // this way, and takes the connector key from the manifest's own
    // `connector_key`, which must equal `method_id` (the signed pin id).
    methods: [] as Array<{
      method_id: string;
      declaration_path: string;
      manifest_path?: string;
      manifest_sha256?: string;
    }>,
    optInMethods: [] as string[],
    // Per-source connection methods are independent of canonical record
    // declarations. They let Desktop manage account handles while canonical
    // writers remain disabled for sources absent from declarationPaths.
    connectionMethods: [] as Array<{ source_id: string; method_id: string }>,
    // Require PKCE (RFC 7636, S256) on the authorization-code flow. PDPP
    // clients are public clients; without a verifier an intercepted code is
    // redeemable by whoever intercepted it.
    requirePkce: true,
    // How long an issued client access token stays valid, in seconds.
    // Operator policy: a deployment that wants shorter-lived tokens (the
    // refresh path renews continuous grants) sets this; the default matches
    // the token service's own default, so an unset value changes nothing.
    accessTokenTtlSeconds: 60 * 60,
    // How long a newly approved grant stays active, in seconds counted from
    // the moment the app asks to be authorized (the end is fixed then, and
    // renewed only if the owner opens the review after it has passed), for every client that has no `grantLifetimeSeconds` of its own. This is
    // a fallback, not a maximum: a client's own `grantLifetimeSeconds` is kept
    // even when it is longer. Null means no AS-imposed expiry for those
    // clients. Applies only to grants approved after it is set; a stored grant
    // keeps the expiry it was issued with.
    defaultGrantLifetimeSeconds: (180 * 24 * 60 * 60) as number | null,
    // Registered clients. `redirect_uri` is validated by EXACT match against
    // this list (RFC 6749 §3.1.2.2), because the authorization code is
    // delivered through that redirect: an unvalidated target is code
    // exfiltration, and PKCE does not help when the attacker chose the
    // challenge. Empty means no client may start an authorization flow.
    clients: [] as Array<{
      clientId: string;
      redirectUris: string[];
      client_name?: string;
      client_uri?: string;
      logo_uri?: string;
      app_approved?: boolean;
      // Optional operator policy: how long a grant issued to this client
      // stays active, in seconds. It wins over the deployment default even
      // when it is longer. Unset means the deployment default
      // (`defaultGrantLifetimeSeconds`) applies. This is deployment policy,
      // not something a client can request — there is deliberately no
      // client-supplied expiry field.
      grantLifetimeSeconds?: number;
      // Optional confidential-client secret. When set, the token endpoint
      // requires this secret (HTTP Basic or `client_secret`) before issuing
      // or refreshing tokens for this client; unset keeps the public-client
      // PKCE-only behavior.
      clientSecret?: string;
      // Design 2: the app's grantee wallet (its Context Gateway builder
      // address). Required for this client when `chainGrants.enabled`.
      granteeAddress?: string;
    }>,
    // Design 2 (Vana-6.1 / 6.2): register every issued PDPP grant as a
    // salted entry in the owner's PermissionsV2 slot for the app, and refuse
    // client reads unless that entry is live on chain. Off by default: it
    // needs a gateway with the design-2 routes, a registered server key and a
    // grantee address for every client.
    // `allowDisableWithRegistrations`: boot with chain grants off even
    // though grants are still registered on chain (their entries then stay
    // there; see docs/pdpp-identifiers-and-chain-grants.md).
    chainGrants: { enabled: false, allowDisableWithRegistrations: false },
    // Hosts this deployment allows to resolve URL-hosted (§6) client
    // identities. Empty means no client_id is ever fetched: registration in
    // `clients` above stays the only way a client is admitted, and this
    // server performs no outbound request for an unregistered one.
    urlHostedClientHosts: [] as string[],
  },
};

export const StorageBackend = z.enum([
  "local",
  "vana",
  "ipfs",
  "gdrive",
  "dropbox",
]);

export const VanaStorageConfigSchema = z.object({
  apiUrl: z.url().default(DEFAULTS.storage.config.vana.apiUrl),
});

export const GdriveStorageConfigSchema = z.object({
  folderId: z.string().min(1).max(256),
  folderName: z.string().min(1).max(128).default("Vana"),
  /** Optional Drive API base URL override for local/CI loopback E2E tests. */
  apiBaseUrl: z.url().optional(),
});

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * The Account origin: a bare origin (no credentials, path, query or fragment)
 * that is HTTPS, or `http` on a loopback host. Whether `http` is allowed is
 * decided by `allowLoopbackAccountUrl` below, never by this shape alone.
 */
const accountOrigin = z.url().refine((value) => {
  const u = new URL(value);
  const secure =
    u.protocol === "https:" ||
    (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname));
  return (
    secure &&
    !u.username &&
    !u.password &&
    u.pathname === "/" &&
    !u.search &&
    !u.hash
  );
}, "must be a bare HTTPS origin (http only for a loopback host)");

// These links are published on consent screens, not fetched during registration.
const pdppClientMetadataUrl = z.string().refine((value) => {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password;
  } catch {
    return false;
  }
}, "Expected an HTTPS URL without credentials");

export const ServerConfigSchema = z
  .object({
    /**
     * Where clients are served for authorization: the Account app's origin.
     * Optional; when set, the PDPP authorization-server metadata names Account's
     * authorize page and pushed-request endpoint. It must be HTTPS unless
     * `allowLoopbackAccountUrl` is set.
     */
    accountUrl: accountOrigin.optional(),
    /**
     * Development and test only, off by default: lets `accountUrl` be a plain
     * `http` origin on a loopback host (127.0.0.1, localhost, [::1]) for an
     * Account run on the same machine. A production config leaves it unset and
     * keeps a plain-http Account URL refused.
     */
    allowLoopbackAccountUrl: z.boolean().default(false),
    server: z
      .object({
        port: z.number().int().min(1).max(65535).default(DEFAULTS.server.port),
        origin: z.url().default(DEFAULTS.server.origin),
      })
      .default(DEFAULTS.server),
    logging: z
      .object({
        level: z
          .enum(["fatal", "error", "warn", "info", "debug"])
          .default(DEFAULTS.logging.level),
        pretty: z.boolean().default(DEFAULTS.logging.pretty),
      })
      .default(DEFAULTS.logging),
    storage: z
      .object({
        backend: StorageBackend.default(DEFAULTS.storage.backend),
        config: z
          .object({
            vana: VanaStorageConfigSchema.optional(),
            gdrive: GdriveStorageConfigSchema.optional(),
          })
          .default({}),
      })
      .default(DEFAULTS.storage),
    gateway: z
      .object({
        url: z
          .url()
          .default(DEFAULTS.gateway.url)
          .transform((url) =>
            url.replace(/\/+$/, "") === RETIRED_GATEWAY_URL
              ? UNSET_GATEWAY_URL
              : url,
          ),
        chainId: z.number().int().positive().default(DEFAULTS.gateway.chainId),
        contracts: z
          .object({
            dataRegistry: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.dataRegistry),
            dataPortabilityPermissions: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.dataPortabilityPermissions),
            dataPortabilityServer: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.dataPortabilityServer),
            dataPortabilityGrantees: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.dataPortabilityGrantees),
            dataPortabilityEscrow: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.dataPortabilityEscrow),
            feeRegistry: z
              .string()
              .startsWith("0x")
              .default(DEFAULTS.gateway.contracts.feeRegistry),
          })
          .default(DEFAULTS.gateway.contracts),
      })
      .default(DEFAULTS.gateway),
    devUi: z
      .object({
        enabled: z.boolean().default(DEFAULTS.devUi.enabled),
      })
      .default(DEFAULTS.devUi),
    payment: z
      .object({
        enabled: z.boolean().default(DEFAULTS.payment.enabled),
        ownAppAccountUrl: z.url().optional(),
      })
      .default(DEFAULTS.payment),
    sync: z
      .object({
        enabled: z.boolean().default(DEFAULTS.sync.enabled),
        lastProcessedTimestamp: z
          .string()
          .datetime()
          .nullable()
          .default(DEFAULTS.sync.lastProcessedTimestamp),
      })
      .default(DEFAULTS.sync),
    streamSync: z
      .object({
        retireLegacy: z.boolean().default(DEFAULTS.streamSync.retireLegacy),
        changeProbeMs: z
          .number()
          .int()
          .min(0)
          .default(DEFAULTS.streamSync.changeProbeMs),
        changePush: z.boolean().default(DEFAULTS.streamSync.changePush),
        progressiveFirstLoad: z
          .boolean()
          .default(DEFAULTS.streamSync.progressiveFirstLoad),
      })
      .default(DEFAULTS.streamSync),
    replication: z
      .object({
        enabled: z.boolean().default(DEFAULTS.replication.enabled),
      })
      .default(DEFAULTS.replication),
    tunnel: z
      .object({
        enabled: z.boolean().default(DEFAULTS.tunnel.enabled),
        serverAddr: z.string().default(DEFAULTS.tunnel.serverAddr),
        serverPort: z
          .number()
          .int()
          .min(1)
          .max(65535)
          .default(DEFAULTS.tunnel.serverPort),
        /**
         * A preinstalled frpc executable to run instead of downloading one
         * into the storage root. A host that ships inside a signed, notarized
         * bundle (the Desktop app) sets this so the tunnel client carries the
         * same signature as everything else it runs; an ad-hoc binary fetched
         * into the user's home directory is what endpoint security flags.
         * Absent = download and manage the binary as before.
         */
        binaryPath: z.string().min(1).optional(),
      })
      .default(DEFAULTS.tunnel),
    inference: z
      .object({
        baseUrl: z.url().default(DEFAULTS.inference.baseUrl),
        model: z.string().min(1).default(DEFAULTS.inference.model),
        e2ee: z.boolean().default(DEFAULTS.inference.e2ee),
        maxSourceItems: z
          .number()
          .int()
          .min(1)
          .max(10_000)
          .default(DEFAULTS.inference.maxSourceItems),
        recomputeDebounceMs: z
          .number()
          .int()
          .min(0)
          .max(3_600_000)
          .default(DEFAULTS.inference.recomputeDebounceMs),
      })
      .default(DEFAULTS.inference),
    pdpp: z
      .object({
        enabled: z.boolean().default(DEFAULTS.pdpp.enabled),
        protocolProfile: z
          .enum(["current", "candidate-0.1.0"])
          .default(DEFAULTS.pdpp.protocolProfile),
        recordReadRate: z
          .object({
            // false turns the per-grant read budget off.
            enabled: z.boolean().default(DEFAULTS.pdpp.recordReadRate.enabled),
            burstRequests: z
              .number()
              .int()
              .min(1)
              .max(1_000_000)
              .default(DEFAULTS.pdpp.recordReadRate.burstRequests),
            requestsPerSecond: z
              .number()
              .int()
              .min(1)
              .max(1_000_000)
              .default(DEFAULTS.pdpp.recordReadRate.requestsPerSecond),
          })
          .optional(),
        // No trust-all switch by design. A declaration is trusted because an
        // operator retained this exact document, not because it was reachable.
        declarationPaths: z
          .array(
            z.union([
              z.string().min(1),
              z.object({
                path: z.string().min(1),
                sha256: z
                  .string()
                  .regex(/^[0-9a-f]{64}$/, "lowercase hex sha256"),
              }),
            ]),
          )
          .default(DEFAULTS.pdpp.declarationPaths),
        methods: z
          .array(
            z.object({
              method_id: z.string().min(1),
              declaration_path: z.string().min(1),
              manifest_path: z.string().min(1).optional(),
              manifest_sha256: z
                .string()
                .regex(/^[0-9a-f]{64}$/, "lowercase hex sha256")
                .optional(),
            }),
          )
          .default(DEFAULTS.pdpp.methods),
        // Methods the host runs only at the owner's explicit opt-in, beside
        // the source's legacy collector: they do not take a legacy scope over
        // from the owner's legacy file (see `LegacyScopeView`). A boot policy
        // of its own: it applies whether or not a listed method is configured
        // or PDPP is enabled, so rows a method already wrote stay gated.
        optInMethods: z
          .array(z.string().min(1))
          .default(DEFAULTS.pdpp.optInMethods),
        connectionMethods: z
          .array(
            z.object({
              source_id: z.string().url(),
              method_id: z.string().min(1),
            }),
          )
          .default(DEFAULTS.pdpp.connectionMethods),
        requirePkce: z.boolean().default(DEFAULTS.pdpp.requirePkce),
        // Keep a meaningful minimum and cap a single token at one day.
        // The issuer separately clamps it to an earlier grant expiry.
        accessTokenTtlSeconds: z
          .number()
          .int("Access token lifetime must be a whole number of seconds")
          .min(60, "Access token lifetime must be at least 60 seconds")
          .max(86_400, "Access token lifetime must be at most 86400 seconds")
          .default(DEFAULTS.pdpp.accessTokenTtlSeconds),
        // Fallback lifetime for clients with no `grantLifetimeSeconds` of
        // their own; not a maximum (an own lifetime is kept even when longer).
        // Same bound as `clients[].grantLifetimeSeconds` below, so the sum
        // with `Date.now()` stays a valid instant. Null opts out of expiry.
        defaultGrantLifetimeSeconds: z
          .number()
          .int()
          .positive()
          .max(MAX_GRANT_LIFETIME_SECONDS)
          .nullable()
          .default(DEFAULTS.pdpp.defaultGrantLifetimeSeconds),
        clients: z
          .array(
            z.object({
              clientId: z.string().min(1),
              // Absolute URIs only; the AS additionally enforces https (or
              // loopback http) and exact matching at request time.
              redirectUris: z.array(z.string().min(1)).min(1),
              // RFC 7591 display metadata recorded by the operator, never by a request.
              client_name: z.string().trim().min(1).optional(),
              client_uri: pdppClientMetadataUrl.optional(),
              logo_uri: pdppClientMetadataUrl.optional(),
              app_approved: z.boolean().optional(),
              // Bounded well under the Date range limit (~±8.64e15ms, itself
              // below Number.MAX_SAFE_INTEGER) so
              // `Date.now() + grantLifetimeSeconds * 1000` can never overflow
              // into an invalid or wrapped instant. 100 years is generous for
              // an operator policy and nowhere near that limit.
              grantLifetimeSeconds: z
                .number()
                .int()
                .positive()
                .max(MAX_GRANT_LIFETIME_SECONDS)
                .optional(),
              clientSecret: z.string().min(1).optional(),
              granteeAddress: z
                .string()
                .regex(/^0x[0-9a-fA-F]{40}$/)
                .optional(),
            }),
          )
          .default(DEFAULTS.pdpp.clients),
        chainGrants: z
          .object({
            enabled: z.boolean().default(false),
            allowDisableWithRegistrations: z.boolean().default(false),
          })
          .default(DEFAULTS.pdpp.chainGrants),
        // Local admission policy for URL-hosted clients (AS item 50). Empty
        // (the default) admits any valid client ID metadata document served
        // over HTTPS from a public address. Non-empty admits only these hosts;
        // others are denied by policy (`unauthorized_client`) without a fetch.
        // A static registration in `clients` remains first choice and is always
        // checked before this path runs.
        urlHostedClientHosts: z
          .array(z.string().min(1))
          .default(DEFAULTS.pdpp.urlHostedClientHosts),
      })
      .default(DEFAULTS.pdpp),
  })
  .superRefine((config, ctx) => {
    if (
      config.accountUrl !== undefined &&
      new URL(config.accountUrl).protocol === "http:" &&
      !config.allowLoopbackAccountUrl
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["accountUrl"],
        message:
          "must be a bare HTTPS origin (a loopback http origin needs allowLoopbackAccountUrl)",
      });
    }
  });

export type ServerConfig = z.infer<typeof ServerConfigSchema>;
export type LoggingConfig = ServerConfig["logging"];

/** Chain + contract config needed for EIP-712 signing. */
export type GatewayConfig = {
  chainId: number;
  contracts: {
    dataRegistry: string;
    dataPortabilityPermissions: string;
    dataPortabilityServer: string;
    dataPortabilityGrantees: string;
    // verifyingContract for the EIP-712 domain backing /v1/escrow/pay.
    dataPortabilityEscrow: string;
    // Required by the SDK's DataPortabilityContracts type for structural
    // compatibility; not invoked directly from the personal server.
    feeRegistry: string;
  };
};

/**
 * Model ids that shipped as {@link DEFAULTS}`.inference.model` before the
 * current one.
 *
 * A persisted config that still names one of these was never a choice anyone
 * made. Both persistence paths materialize schema defaults into the stored
 * config on first boot — `loadConfig` writes the parsed config back to
 * `server.json`, PS Lite stores the parsed config under its config key — so
 * every install pins whatever default it first ran, and Desktop then hands
 * that pinned value back as an explicit `configDefaults` entry. Without a
 * forward step a default bump reaches new installs only.
 *
 * Anything outside this list is left alone: it can only have come from an
 * operator editing the config or a host choosing a model, and that choice
 * outranks ours.
 */
export const SUPERSEDED_INFERENCE_MODELS: readonly string[] = ["z-ai/glm-5.2"];

/**
 * Move a superseded default model forward to the current one.
 *
 * Returns the same object when there is nothing to move, so a caller can
 * persist on identity change alone:
 *
 * ```ts
 * const next = withCurrentInferenceModel(stored);
 * if (next !== stored) await save(next);
 * ```
 */
export function withCurrentInferenceModel(config: ServerConfig): ServerConfig {
  const model = config.inference.model;
  if (
    model === DEFAULTS.inference.model ||
    !SUPERSEDED_INFERENCE_MODELS.includes(model)
  ) {
    return config;
  }
  return {
    ...config,
    inference: { ...config.inference, model: DEFAULTS.inference.model },
  };
}
