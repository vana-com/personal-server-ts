/**
 * Model-to-code link for spec/grant-read/GrantRead.tla.
 *
 * Random traces built from the TLA+ model's actions run against the REAL
 * `verifyDataReadPolicy` with REAL EIP-712 signatures. On every read:
 *   1. conformance: the implementation serves exactly when the model's
 *      `Serve` (design "sigFloor") serves, and
 *   2. the model's invariants hold on the implementation's own decision:
 *      NoForgedGrant, NoRollback, NoEquivocation, ServedToGrantee, and
 *      HonestCompleteness while the gateway has never lied (cfg 08; after a
 *      lie, cfg 13 shows the PS may refuse until the owner re-approves).
 *
 * If the TypeScript drifts from the model, (1) fails with the trace. If both
 * drift together in a way that breaks safety, (2) fails.
 *
 * Seeds are fixed so CI is deterministic. GRANT_MODEL_SEEDS=<n> runs n extra
 * random seeds locally; GRANT_MODEL_SEED=<s> replays one.
 */
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import {
  GRANT_REGISTRATION_TYPES,
  GRANT_REVOCATION_TYPES,
  grantRegistrationDomain,
  grantRevocationDomain,
} from "@opendatalabs/vana-sdk/browser";
import { verifyDataReadPolicy } from "./data-read.js";
import {
  candidateGrantIds,
  createGrantAuthenticity,
  createInMemoryGrantFloorStore,
  type GrantFloorStore,
} from "../grants/owner-signed-grant.js";
import { signTestBuilderRow } from "../test-utils/signed-grant-fixtures.js";
import { ProtocolError } from "../errors/catalog.js";

// ---------------------------------------------------------------- fixtures
const OWNER = privateKeyToAccount(`0x${"11".repeat(32)}`);
const SERVER = privateKeyToAccount(`0x${"22".repeat(32)}`); // accepted delegate
const APP_KEY = privateKeyToAccount(`0x${"55".repeat(32)}`);
const STRANGER = privateKeyToAccount(`0x${"66".repeat(32)}`);
const MINE = {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x8f1eFCdff3d0d5BB535e32620721c7EBed151867",
    dataPortabilityPermissions: "0x4d3FA76064D88e0454cFc4CaD7e5FeC3e3124011",
    dataPortabilityServer: "0xCae2CE0e9caa6643ed28186cF57bd40Bd9E17Eab",
    dataPortabilityGrantees: "0x8325C0A0948483EdA023A1A2Fd895e62C5131234",
  },
};
const OTHER = { ...MINE, chainId: 1480 }; // same wallet, another deployment
// The builder row the gateway returns for ANY address (it may lie about who
// a request signer is); the PS must bind it to the request signer itself.
const BUILDER_ROW = await signTestBuilderRow({
  builderOwner: privateKeyToAccount(`0x${"77".repeat(32)}`),
  appKey: APP_KEY,
  config: MINE,
});
const GRANTEE = BUILDER_ROW.id;
// The id the permissions contract derives for (OWNER, GRANTEE).
const GRANT_ID = candidateGrantIds(MINE as never, OWNER.address, GRANTEE)[1]!;

// Model constants (cfg/04-sigfloor-safe.cfg, with MaxV=4 as in cfg/14 so two
// revocations fit in one trace): Scopes={a,b}, MaxT=2, Exps={0,2}. One
// clock unit = 1000 s from an epoch ten years ahead of the real clock, so
// the policy's own wall-clock liveness check never decides (one clock).
const SCOPES = ["chatgpt.conversations", "gmail.messages"] as const;
const SCOPE_SETS: string[][] = [
  [SCOPES[0]],
  [SCOPES[1]],
  [SCOPES[0], SCOPES[1]],
];
const MAX_V = 4;
const MAX_T = 2;
const EPOCH_S = Math.floor(Date.now() / 1000) + 10 * 365 * 86_400;
const UNIT_S = 1000;
const EXPS = [0, 2]; // model units; 0 = never
const expSeconds = (e: number) => (e === 0 ? 0n : BigInt(EPOCH_S + e * UNIT_S));

// ---------------------------------------------------------------- PRNG
function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------- model
type Domain = "mine" | "other";
interface Msg {
  d: Domain;
  v: number;
  sc: string[];
  e: number;
}
const sameMsg = (a: Msg, b: Msg) =>
  a.d === b.d &&
  a.v === b.v &&
  a.e === b.e &&
  a.sc.join("|") === b.sc.join("|");

interface SignedReg {
  msg: Msg;
  sig: `0x${string}`;
}
interface Row {
  v: number;
  sc: string[];
  e: number;
  revoked: boolean;
}

async function signRegistration(
  signer: typeof OWNER,
  m: Msg,
): Promise<`0x${string}`> {
  return signer.signTypedData({
    domain: grantRegistrationDomain((m.d === "mine" ? MINE : OTHER) as never),
    types: GRANT_REGISTRATION_TYPES,
    primaryType: "GrantRegistration",
    message: {
      grantorAddress: OWNER.address,
      granteeId: GRANTEE,
      scopes: m.sc,
      grantVersion: BigInt(m.v),
      expiresAt: expSeconds(m.e),
    },
  });
}

async function signRevocation(v: number): Promise<`0x${string}`> {
  return OWNER.signTypedData({
    domain: grantRevocationDomain(MINE as never),
    types: GRANT_REVOCATION_TYPES,
    primaryType: "GrantRevocation",
    message: {
      grantorAddress: OWNER.address,
      grantId: GRANT_ID,
      grantVersion: BigInt(v),
    },
  });
}

class ModelState {
  regSigned: SignedReg[] = [];
  revSigned = new Map<number, `0x${string}`>();
  ownerVer = 0;
  truth:
    | { kind: "none" }
    | { kind: "reg" | "rev"; v: number; sc: string[]; e: number } = {
    kind: "none",
  };
  now = 0;
  revFloor = 0;
  regFloor = 0;
  regMsg: Msg | null = null;
  ghostRev = 0;
  ghostReg = 0;
  ghostRegMsg: Msg | null = null;

  unexpired(e: number) {
    return e === 0 || this.now < e;
  }
  regSigValid(row: Row) {
    return this.regSigned.some((s) =>
      sameMsg(s.msg, { d: "mine", v: row.v, sc: row.sc, e: row.e }),
    );
  }
  revSigValid(row: Row) {
    return row.revoked && this.revSigned.has(row.v);
  }
  truthAllows(s: string) {
    return (
      this.truth.kind === "reg" &&
      this.truth.sc.includes(s) &&
      this.unexpired(this.truth.e)
    );
  }
  honestRow(): Row | null {
    if (this.truth.kind === "none") return null;
    return {
      v: this.truth.v,
      sc: this.truth.sc,
      e: this.truth.e,
      revoked: this.truth.kind === "rev",
    };
  }
  /**
   * GrantRead.tla `Serve` with Design = "sigFloor", plus the requester
   * binding the model leaves out (the signed builder row must name the key
   * that signed the request).
   */
  serve(row: Row | null, s: string, requesterIsGrantee = true): boolean {
    return (
      requesterIsGrantee &&
      row !== null &&
      !row.revoked &&
      row.sc.includes(s) &&
      this.unexpired(row.e) &&
      this.regSigValid(row) &&
      row.v > this.revFloor &&
      row.v >= this.regFloor &&
      (row.v !== this.regFloor || sameMsg(this.msgOf(row), this.regMsg!))
    );
  }
  msgOf(row: Row): Msg {
    return { d: "mine", v: row.v, sc: row.sc, e: row.e };
  }
  /** GrantRead.tla `Read` floor and ghost updates. */
  observe(row: Row | null) {
    if (row === null) return;
    const seesRev = this.revSigValid(row);
    const seesReg = !row.revoked && this.regSigValid(row);
    if (seesRev) {
      this.ghostRev = Math.max(this.ghostRev, row.v);
      this.revFloor = Math.max(this.revFloor, row.v);
    }
    if (seesReg) {
      if (row.v > this.ghostReg) this.ghostRegMsg = this.msgOf(row);
      this.ghostReg = Math.max(this.ghostReg, row.v);
      if (row.v > this.revFloor && row.v > this.regFloor) {
        this.regFloor = row.v;
        this.regMsg = this.msgOf(row);
      }
    }
  }
}

// --------------------------------------------- the implementation under test
function toGatewayRow(
  row: Row,
  model: ModelState,
  rand: () => number,
): GatewayGrantResponse {
  // The strongest gateway attaches a signature that checks whenever one
  // exists; otherwise the closest thing it has (another deployment's
  // signature over the same fields, or any real owner signature).
  const exact = model.regSigned.find((s) =>
    sameMsg(s.msg, { d: "mine", v: row.v, sc: row.sc, e: row.e }),
  );
  const replay = model.regSigned.find((s) =>
    sameMsg(s.msg, { d: "other", v: row.v, sc: row.sc, e: row.e }),
  );
  const anySig =
    model.regSigned.length > 0
      ? model.regSigned[Math.floor(rand() * model.regSigned.length)]!.sig
      : undefined;
  const signature = exact?.sig ?? replay?.sig ?? anySig;
  const expS = expSeconds(row.e);
  return {
    id: GRANT_ID,
    grantorAddress: OWNER.address,
    granteeId: GRANTEE,
    scopes: [...row.sc],
    status: "confirmed",
    addedAt: new Date(EPOCH_S * 1000).toISOString(),
    expiresAt: expS === 0n ? null : new Date(Number(expS) * 1000).toISOString(),
    expired: false,
    revokedAt: row.revoked ? new Date(EPOCH_S * 1000).toISOString() : null,
    revocationSignature: row.revoked
      ? (model.revSigned.get(row.v) ?? null)
      : null,
    paymentStatus: "paid",
    paidAt: null,
    paidBy: null,
    grantVersion: String(row.v),
    settleTxHash: null,
    settleSubmittedAt: null,
    revocationTxHash: null,
    revocationSubmittedAt: null,
    fee: {
      asset: "0x0",
      registrationFee: "0",
      dataAccessFee: "0",
      totalDue: "0",
    },
    ...(signature ? { signature } : {}),
  } as unknown as GatewayGrantResponse;
}

async function implServes(
  row: GatewayGrantResponse | null,
  scope: string,
  floors: GrantFloorStore,
  nowS: number,
  requester: `0x${string}`,
): Promise<boolean> {
  try {
    await verifyDataReadPolicy(
      {
        signer: requester,
        grantId: GRANT_ID,
        requestedScope: scope,
        serverOwner: OWNER.address,
      },
      {
        authSessionVerifier: { getBuilder: async () => BUILDER_ROW as never },
        grantVerifier: { getGrant: async () => row },
        // A fresh port per read = a "restart" each time; the floor store is
        // the only state carried, exactly like the model's PersistFloor.
        grantAuthenticity: createGrantAuthenticity({
          gatewayConfig: MINE as never,
          delegates: [SERVER.address],
          floors,
          nowMs: () => nowS * 1000,
        }),
      },
    );
    return true;
  } catch (err) {
    if (err instanceof ProtocolError) return false;
    throw err; // a crash is never an acceptable refusal
  }
}

// ---------------------------------------------------------------- traces
const pick = <T>(rand: () => number, xs: readonly T[]): T =>
  xs[Math.floor(rand() * xs.length)]!;

interface TraceStats {
  reads: number;
  served: number;
  forgeriesTried: number;
  rollbacksTried: number;
  equivocationsTried: number;
  strangerReads: number;
}

async function runTrace(
  seed: number,
  steps: number,
  stats: TraceStats,
): Promise<void> {
  const rand = mulberry32(seed);
  const m = new ModelState();
  const floors = createInMemoryGrantFloorStore();
  const log: string[] = [];
  let lied = false; // has the gateway ever shown a row other than the true one?

  for (let i = 0; i < steps; i++) {
    const r = rand();
    if (r < 0.14 && m.ownerVer < MAX_V) {
      const sc = pick(rand, SCOPE_SETS);
      const e = pick(rand, EXPS);
      const v = ++m.ownerVer;
      const msg: Msg = { d: "mine", v, sc, e };
      m.regSigned.push({
        msg,
        sig: await signRegistration(rand() < 0.8 ? OWNER : SERVER, msg),
      });
      m.truth = { kind: "reg", v, sc, e };
      log.push(`OwnerRegister v=${v} sc=${sc} e=${e}`);
    } else if (r < 0.22 && m.truth.kind === "reg" && m.ownerVer < MAX_V) {
      const v = ++m.ownerVer;
      m.revSigned.set(v, await signRevocation(v));
      m.truth = { ...m.truth, kind: "rev", v };
      log.push(`OwnerRevoke v=${v}`);
    } else if (r < 0.25 && m.ownerVer + 1 <= MAX_V) {
      // A revocation the gateway refused after receiving it.
      const v = 1 + Math.floor(rand() * (m.ownerVer + 1));
      if (!m.revSigned.has(v)) m.revSigned.set(v, await signRevocation(v));
      log.push(`OwnerSignsLosingRevocation v=${v}`);
    } else if (r < 0.3 && m.ownerVer + 1 <= MAX_V) {
      const msg: Msg = {
        d: "mine",
        v: 1 + Math.floor(rand() * (m.ownerVer + 1)),
        sc: pick(rand, SCOPE_SETS),
        e: pick(rand, EXPS),
      };
      m.regSigned.push({ msg, sig: await signRegistration(OWNER, msg) });
      log.push(`OwnerSignsLosingRace v=${msg.v} sc=${msg.sc} e=${msg.e}`);
    } else if (r < 0.34) {
      const msg: Msg = {
        d: "other",
        v: 1 + Math.floor(rand() * MAX_V),
        sc: pick(rand, SCOPE_SETS),
        e: pick(rand, EXPS),
      };
      m.regSigned.push({ msg, sig: await signRegistration(OWNER, msg) });
      log.push(`OwnerSignsElsewhere v=${msg.v} sc=${msg.sc} e=${msg.e}`);
    } else if (r < 0.39 && m.now < MAX_T) {
      m.now++;
      log.push(`Tick now=${m.now}`);
    } else {
      // Read: honest row, an adversarial row, or 404.
      const s = pick(rand, SCOPES);
      const k = rand();
      let row: Row | null;
      if (k < 0.35) row = m.honestRow();
      else if (k < 0.4) row = null;
      else {
        row = {
          v: 1 + Math.floor(rand() * MAX_V),
          sc: pick(rand, SCOPE_SETS),
          e: pick(rand, EXPS),
          revoked: rand() < 0.25,
        };
        if (!m.regSigValid(row)) stats.forgeriesTried++;
        if (row.v <= m.ghostRev || row.v < m.ghostReg) stats.rollbacksTried++;
        if (
          row.v === m.ghostReg &&
          m.ghostRegMsg &&
          !sameMsg(m.msgOf(row), m.ghostRegMsg)
        )
          stats.equivocationsTried++;
      }
      const honest = JSON.stringify(row) === JSON.stringify(m.honestRow());
      if (!honest) lied = true;
      const fromStranger = rand() < 0.1;
      if (fromStranger) stats.strangerReads++;
      const modelServes = m.serve(row, s, !fromStranger);
      const allowed = m.truthAllows(s);
      const ghostRevBefore = m.ghostRev;
      const ghostRegBefore = m.ghostReg;
      const ghostRegMsgBefore = m.ghostRegMsg;
      const gw = row === null ? null : toGatewayRow(row, m, rand);
      const served = await implServes(
        gw,
        s,
        floors,
        EPOCH_S + m.now * UNIT_S,
        fromStranger ? STRANGER.address : APP_KEY.address,
      );
      // The PS learns from the row even when it refuses the requester? No:
      // a stranger's request stops at the builder check, before the grant is
      // read, so nothing is learned. Mirror that.
      if (!fromStranger) m.observe(row);
      log.push(
        `Read s=${s} row=${JSON.stringify(row)}${fromStranger ? " BY STRANGER" : ""} model=${modelServes} impl=${served}`,
      );
      stats.reads++;
      if (served) stats.served++;

      const where = `seed=${seed} step=${i}\n  ${log.join("\n  ")}`;
      // (1) conformance with the model
      expect(served, `impl and model disagree\n${where}`).toBe(modelServes);
      // (2) invariants on the implementation's own decision
      if (served && row) {
        expect(m.regSigValid(row), `NoForgedGrant\n${where}`).toBe(true);
        expect(
          row.sc.includes(s) && m.unexpired(row.e),
          `NoForgedGrant\n${where}`,
        ).toBe(true);
        expect(
          row.v > ghostRevBefore && row.v >= ghostRegBefore,
          `NoRollback\n${where}`,
        ).toBe(true);
        expect(
          row.v !== ghostRegBefore || sameMsg(m.msgOf(row), ghostRegMsgBefore!),
          `NoEquivocation\n${where}`,
        ).toBe(true);
        expect(fromStranger, `ServedToGrantee\n${where}`).toBe(false);
      }
      if (honest && !lied && !fromStranger) {
        expect(served, `HonestCompleteness\n${where}`).toBe(allowed);
      }
    }
  }
}

const FIXED_SEEDS = Array.from({ length: 60 }, (_, i) => 0x5eed0000 + i);

describe("verifyDataReadPolicy conforms to spec/grant-read/GrantRead.tla (sigFloor)", () => {
  it("matches the model and keeps its invariants on fixed seeds", async () => {
    const stats: TraceStats = {
      reads: 0,
      served: 0,
      forgeriesTried: 0,
      rollbacksTried: 0,
      equivocationsTried: 0,
      strangerReads: 0,
    };
    const one = process.env.GRANT_MODEL_SEED;
    const extra = Number(process.env.GRANT_MODEL_SEEDS ?? 0);
    const seeds = one
      ? [Number(one)]
      : [
          ...FIXED_SEEDS,
          ...Array.from({ length: extra }, () =>
            Math.floor(Math.random() * 2 ** 31),
          ),
        ];
    for (const seed of seeds) await runTrace(seed, 40, stats);
    // The traces must actually exercise the attacks, or the test proves nothing.
    expect(stats.reads).toBeGreaterThan(500);
    expect(stats.served).toBeGreaterThan(20);
    expect(stats.forgeriesTried).toBeGreaterThan(100);
    expect(stats.rollbacksTried).toBeGreaterThan(20);
    expect(stats.equivocationsTried).toBeGreaterThan(5);
    expect(stats.strangerReads).toBeGreaterThan(30);
    process.stderr.write(
      `[grant-model] trace stats ${JSON.stringify(stats)}\n`,
    );
  }, 120_000);
});
