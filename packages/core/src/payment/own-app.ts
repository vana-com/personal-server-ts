import {
  AdditionsBudget,
  AdditionsBudgetExceeded,
  readBoundedJson,
} from "../additions/budget.js";

const OWN_APP_EVIDENCE_BUDGET = 32 * 1024;

/** Fee evidence only: callers must first authorize the app's live data grant. */
export async function isOwnAppRead(input: {
  accountUrl: string;
  appAddress: string;
  dataOwner: string;
  chainId: number;
}): Promise<boolean> {
  const network =
    input.chainId === 1480
      ? "mainnet"
      : input.chainId === 14800
        ? "moksha"
        : null;
  if (!network) throw new Error("Unsupported own-app network");
  const origin = new URL(input.accountUrl);
  if (
    origin.protocol !== "https:" ||
    origin.username ||
    origin.password ||
    origin.pathname !== "/" ||
    origin.search ||
    origin.hash
  ) {
    throw new Error("Own-app Account must be an HTTPS origin");
  }
  const url = new URL("/api/v1/apps/own-data-read-eligibility", origin);
  const appAddress = input.appAddress.toLowerCase();
  const dataOwner = input.dataOwner.toLowerCase();
  url.search = new URLSearchParams({
    appAddress,
    dataOwner,
    network,
  }).toString();
  const signal = AbortSignal.timeout(6000);
  const response = await fetch(url, {
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    void response.body?.cancel().catch(() => undefined);
    throw new Error("Account own-app evidence unavailable");
  }
  let body: unknown;
  try {
    body = await readBoundedJson(
      response,
      new AdditionsBudget(OWN_APP_EVIDENCE_BUDGET, undefined, signal),
    );
  } catch (error) {
    if (error instanceof AdditionsBudgetExceeded) {
      throw new Error("Account own-app evidence is too large");
    }
    // Malformed response contents are not a useful payment diagnostic.
    if (error instanceof SyntaxError)
      throw new Error("Invalid own-app evidence");
    throw error;
  }
  if (!body || typeof body !== "object")
    throw new Error("Invalid own-app evidence");
  const evidence = body as Record<string, unknown>;
  if (
    evidence.object !== "own_app_read_eligibility" ||
    evidence.appAddress !== appAddress ||
    evidence.dataOwner !== dataOwner ||
    evidence.network !== network ||
    (evidence.eligibility !== "eligible" &&
      evidence.eligibility !== "not_eligible")
  ) {
    throw new Error("Mismatched own-app evidence");
  }
  return evidence.eligibility === "eligible";
}
