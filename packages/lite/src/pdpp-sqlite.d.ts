import type { Database } from "sql.js";

export function openDatabase(snapshot?: Uint8Array): Promise<Database>;
