import { createMemoryStateTable } from "./memory-state-table.js";
import { describeSignInRaces } from "./sign-in-races.test-utils.js";

describeSignInRaces("memory", async () => createMemoryStateTable());
