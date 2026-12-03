import { createHash, randomBytes } from "node:crypto";
import { lstat, rename } from "node:fs/promises";
import type { Keyring } from "@opendatalabs/vana-sdk/node";
import type { Logger } from "../logger/index.js";
import { openMcpDurableState, type McpDurableState } from "./durable-state.js";

const KEY_LABEL = "vana.mcp.local-state.v1";

/**
 * MCP connections and OAuth authorizations for a standard (non-enclave) Node
 * Personal Server, sealed to disk so a restart keeps every approved MCP client
 * (such as a claude.ai connector) signed in. Without it they lived in memory
 * and every client had to reconnect after the server restarted.
 *
 * The file is encrypted with a key derived from the owner's root key, so
 * only this owner's server can read it: the legacy signature when the keyring
 * holds one (from the signature or a migrated owner's capsule, so the key is
 * the same as before the migration), else the DRK, with the same label
 * (DRK Minimum spec 7). A file that no longer decrypts (the
 * owner changed, or it was damaged) is moved aside and the server starts with
 * no connections instead of failing to boot.
 */
export async function openLocalMcpState(options: {
  path: string;
  keyring: Keyring;
  logger?: Pick<Logger, "warn">;
}): Promise<McpDurableState> {
  const root = options.keyring.legacyMasterSig ?? options.keyring.drk;
  if (!root) throw new Error("MCP state needs an owner key");
  const key = createHash("sha256").update(KEY_LABEL).update(root).digest();
  try {
    return await openMcpDurableState({ path: options.path, key });
  } catch (error) {
    // A read error that does not come back is not corruption: try once more
    // before moving a state file aside.
    try {
      return await openMcpDurableState({ path: options.path, key });
    } catch {
      // the same file fails again: it is unreadable, move it aside below
    }
    const aside = await moveUnreadableStateAside(options.path);
    options.logger?.warn(
      { err: error, movedTo: aside },
      "MCP state could not be read; starting with no MCP connections",
    );
    return openMcpDurableState({ path: options.path, key });
  }
}

async function moveUnreadableStateAside(path: string): Promise<string> {
  for (;;) {
    const aside = `${path}.unreadable-${Date.now()}-${randomBytes(6).toString("hex")}`;
    try {
      await lstat(path);
      try {
        await lstat(aside);
        continue;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      // Move exactly the entry at path at this instant, without a gap between
      // creating the backup and removing the original name.
      await rename(path, aside);
      return aside;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") continue;
      throw error;
    }
  }
}
