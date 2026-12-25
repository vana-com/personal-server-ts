import { createMemoryStateTable } from "../state/memory-state-table.js";
import { describeTwoDoors } from "./two-doors.test-utils.js";
describeTwoDoors("memory", async () => createMemoryStateTable());
