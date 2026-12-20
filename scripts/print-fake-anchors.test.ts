import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { createFakeKeyDeriver } from "../packages/front-door/src/testing/fake-keys.js";

it("prints the configured chain's Gateway trust anchors", () => {
  const script = fileURLToPath(
    new URL("./print-fake-anchors.ts", import.meta.url),
  );
  const output = execFileSync(process.execPath, ["--import", "tsx", script], {
    encoding: "utf8",
    env: { ...process.env, CHAIN_ID: "1" },
  });
  const { anchors, appId } = createFakeKeyDeriver({ chainId: 1 });
  expect(output.trim().split("\n")).toEqual([
    `ENCLAVE_KMS_ROOT_PUBKEY=${anchors.kmsRootPubkey}`,
    `ENCLAVE_APP_ID_ALLOWLIST=${appId}`,
  ]);
});
