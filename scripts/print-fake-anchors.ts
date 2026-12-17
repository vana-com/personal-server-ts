import { pathToFileURL } from "node:url";
import {
  createFakeKeyDeriver,
  FAKE_APP_ID,
} from "@opendatalabs/personal-server-ts-front-door/testing";

export function fakeGatewayAnchors() {
  const { anchors } = createFakeKeyDeriver();
  return { kmsRootPubkey: anchors.kmsRootPubkey, appId: FAKE_APP_ID };
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const anchors = fakeGatewayAnchors();
  console.log(`ENCLAVE_KMS_ROOT_PUBKEY=${anchors.kmsRootPubkey}`);
  console.log(`ENCLAVE_APP_ID_ALLOWLIST=${anchors.appId}`);
}
