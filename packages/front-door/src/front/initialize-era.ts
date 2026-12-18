import {
  ConditionFailed,
  createRecordCodec,
  deriveStateKey,
  initializeSignInEra,
} from "../state/index.js";
import { openState, waitForSeed } from "./startup.js";
import type { FrontPorts, FrontSettings } from "./service.js";

/** A separate measured guest command. Never opens HTTPS or starts the pool. */
export async function initializeFrontEra(
  { dynamo, minimumEra }: Pick<FrontSettings, "dynamo" | "minimumEra">,
  ports: Pick<
    FrontPorts,
    "host" | "keeper" | "openDynamo" | "report" | "clock"
  >,
): Promise<void> {
  if (!dynamo) throw new Error("Era initialization requires DynamoDB");
  await waitForSeed(ports, AbortSignal.timeout(60_000));
  const state = await openState(dynamo, ports.keeper, ports.openDynamo);
  let key: Uint8Array | undefined;
  try {
    key = await deriveStateKey(ports.keeper);
    const codec = createRecordCodec({ key, table: dynamo.tableName });
    await initializeSignInEra({ table: state.table, codec }, minimumEra);
  } catch (error) {
    if (error instanceof ConditionFailed)
      await ports.host.metrics({ era_exists: 1 });
    throw error;
  } finally {
    key?.fill(0);
    state.close();
  }
  await ports.host.metrics({ era_initialized: 1 });
}
