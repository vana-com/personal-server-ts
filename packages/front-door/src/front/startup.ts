import type { FrontKeeper } from "../contracts/index.js";
import { openDynamo } from "../state/dynamo.js";
import { bounded, pause, systemClock } from "./clock.js";
import { createReport } from "./report.js";
import type { FrontPorts, FrontSettings } from "./service.js";

export function trustedKeeper(
  status: Awaited<ReturnType<FrontKeeper["status"]>>,
) {
  return (
    status.role === "front" &&
    status.seed !== "refused" &&
    status.refusal === undefined &&
    Math.abs(status.clockDriftMs) <= 5000
  );
}

export async function openState(
  { region, tableName, current, next }: NonNullable<FrontSettings["dynamo"]>,
  keeper: FrontKeeper,
  connect = openDynamo,
) {
  if (
    !current ||
    typeof current !== "string" ||
    (next !== undefined && (!next || typeof next !== "string"))
  )
    throw new Error("Missing sealed DynamoDB credentials");
  // Never retry a write under a second key. A bad rollout fails before serving.
  const credentials = await keeper.openDynamo({
    region,
    tableName,
    blob: next ?? current,
  });
  return connect(region, tableName, credentials);
}

export async function waitForSeed(
  {
    keeper,
    clock = systemClock,
    report = createReport(),
  }: Pick<FrontPorts, "keeper" | "clock" | "report">,
  signal: AbortSignal,
): Promise<void> {
  for (;;) {
    const status = await bounded(clock, keeper.status(), { ms: 5000, signal });
    if (!trustedKeeper(status)) {
      report("seed-refused");
      throw new Error("Keeper unavailable");
    }
    if (status.seed === "ready") return;
    report("seed-waiting");
    await pause(clock, 1000, signal);
  }
}
