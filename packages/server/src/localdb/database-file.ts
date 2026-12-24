import { join } from "node:path";
import { localDatabaseName } from "@opendatalabs/personal-server-ts-core/localdb";

/** The stream-sync database file of one owner on one network under a server root. */
export function localDatabaseFile(
  storageRoot: string,
  owner: string,
  network: string,
): string {
  return join(
    storageRoot,
    "localdb",
    encodeURIComponent(localDatabaseName(owner, network)) + ".sqlite",
  );
}
