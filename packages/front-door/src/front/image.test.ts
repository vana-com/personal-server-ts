import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { checkChain, openTlsKey } from "./tls.js";
import { settings } from "./oauth.test-utils.js";

it("matches the experimental image to the software KMS, Gateway and test certificate", async () => {
  const file = (name: string) =>
    readFileSync(new URL("../../image/test/" + name, import.meta.url), "utf8");
  const keys = createFakeKeyDeriver();
  expect(JSON.parse(file("keeper.json"))).toMatchObject({
    appId: keys.appId.slice(2),
    chainId: keys.chainId,
    seedCommitment: keys.seedCommitment.slice(2),
  });
  const { gatewayConfig, gatewayUrl, ...rest } = settings;
  expect(JSON.parse(file("settings.json"))).toEqual({
    ...rest,
    gateway: { ...gatewayConfig, url: gatewayUrl },
  });
  const hostname = new URL(settings.origin).hostname;
  const key = await openTlsKey(keys, hostname);
  checkChain({
    pem: file("chain.pem"),
    key,
    hostname,
    roots: [file("root.pem")],
    now: new Date(),
  });
});
