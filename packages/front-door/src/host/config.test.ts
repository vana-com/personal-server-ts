import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseConfig } from "./config.js";

const example = readFileSync(
  new URL("./launcher.example.json", import.meta.url),
  "utf8",
);

it("reads the example file", () => {
  expect(parseConfig(example)).toMatchObject({
    capacity: 10,
    dynamoRegion: "us-east-1",
    front: { memoryMib: 1024, vcpus: 2 },
    person: { memoryMib: 512, vcpus: 1 },
    seed: { encryptionContext: { network: "14800", purpose: "seed" } },
  });
});

it.each([
  [{ runDir: "/" }, /runDir/],
  [{ runDir: "run/front-door" }, /runDir/],
  [{ runDir: "/run/other" }, /runDir/],
  [{ firecracker: "relative/binary" }, /firecracker/],
  [{ dynamoRegion: "host.example" }, /region/],
  [{ capacity: 254 }, /capacity/],
  [{ person: { memoryMib: "512", vcpus: 1 } }, /person\.memoryMib/],
  [{ seed: { ciphertext: "" } }, /seed/],
  [{ image: undefined }, /image/],
])("names the setting that is wrong: %j", (change, message) => {
  const text = JSON.stringify({ ...JSON.parse(example), ...change });
  expect(() => parseConfig(text)).toThrow(message);
});

it.each(["moksha", "0x39d0", "14800.0", " 14800", 14800, undefined])(
  "rejects a non-decimal seed network %j",
  (network) => {
    const config = JSON.parse(example);
    config.seed.encryptionContext.network = network;
    expect(() => parseConfig(JSON.stringify(config))).toThrow(
      "seed.encryptionContext.network",
    );
  },
);
