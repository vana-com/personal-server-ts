import { pathToFileURL } from "node:url";
import { createFakeKeyDeriver } from "../packages/front-door/src/testing/fake-keys.js";

export function fakeGatewayAnchors(chainId?: number) {
  const { anchors, appId } = createFakeKeyDeriver({ chainId });
  return { kmsRootPubkey: anchors.kmsRootPubkey, appId };
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const anchors = fakeGatewayAnchors(
    process.env.CHAIN_ID === undefined
      ? undefined
      : Number(process.env.CHAIN_ID),
  );
  console.log(`ENCLAVE_KMS_ROOT_PUBKEY=${anchors.kmsRootPubkey}`);
  console.log(`ENCLAVE_APP_ID_ALLOWLIST=${anchors.appId}`);
}
