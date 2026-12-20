import { once } from "node:events";
import { Agent, createServer, type RequestOptions } from "node:https";
import { connect, type AddressInfo } from "node:net";
import { rootCertificates } from "node:tls";
import { expect, it, vi } from "vitest";
import { createTestAuthority } from "../front/certificates.test-utils.js";
import { openTlsKey, signingRequest } from "../front/tls.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { openDynamo } from "../state/dynamo.js";
import { FRONT_PLACE, gatewayAddress } from "./network.js";
import { createDynamoForward } from "./dynamo-forward.js";

it("carries only TLS records while the guest verifies and signs for the AWS name", async () => {
  const hostname = "dynamodb.us-east-1.amazonaws.com";
  const ca = createTestAuthority();
  const key = await openTlsKey(createFakeKeyDeriver(), hostname);
  const endpoint = {
    key: key.export({ format: "pem", type: "pkcs8" }),
    cert: ca.issue(signingRequest(key, hostname), [hostname]) + ca.intermediate,
  };
  const requests: string[] = [];
  const aws = createServer(endpoint, (req, res) => {
    requests.push(req.headers.host + " " + req.headers.authorization);
    req.resume();
    res.end("{}");
  });
  const wire: Buffer[] = [];
  const local = "127.0.0.1";
  const dial = vi.fn(() => connect((aws.address() as AddressInfo).port, local));
  const proxy = createDynamoForward("us-east-1", dial);
  proxy.server.on("connection", (socket) =>
    socket.on("data", (data) => wire.push(data)),
  );
  await once(aws.listen(0, local), "listening");
  await once(proxy.server.listen(0, local), "listening");
  const client = openDynamo("us-east-1", "private-table", {
    accessKeyId: "guest-key",
    secretAccessKey: "guest-secret",
  });
  try {
    // Redirect the final TCP hop to loopback. Trust the fixture only on the second attempt.
    let trustFixture = false;
    const original = Agent.prototype.createConnection;
    vi.spyOn(Agent.prototype, "createConnection").mockImplementation(function (
      this: Agent,
      options: RequestOptions,
    ) {
      expect(options.ca).toEqual(rootCertificates);
      expect(options.servername).toBe(hostname);
      expect(options.rejectUnauthorized).toBe(true);
      expect(options.family).toBe(4);
      return original.call(this, {
        ...options,
        lookup: (name, opts, done) => {
          expect(name).toBe(hostname);
          options.lookup!(name, opts, (err, address, family) => {
            expect(address).toBe(gatewayAddress(FRONT_PLACE));
            done(err, local, family);
          });
        },
        port: (proxy.server.address() as AddressInfo).port,
        ...(trustFixture && { ca: ca.root }),
      });
    });
    vi.stubEnv("AWS_ACCESS_KEY_ID", "ambient");
    vi.stubEnv("AWS_SECRET_ACCESS_KEY", "ambient");
    vi.stubEnv("AWS_ENDPOINT_URL_DYNAMODB", "http://localhost:1");
    const get = () => client.table.get({ pk: "private-partition", sk: "row" });
    await expect(get()).rejects.toThrow(/certificate/i);
    expect(requests).toHaveLength(0);
    trustFixture = true;
    await expect(get()).resolves.toBeNull();
    expect(requests).toHaveLength(1);
    expect(requests[0]).toContain(
      hostname + " AWS4-HMAC-SHA256 Credential=guest-key/",
    );
    expect(requests[0]).toContain("/us-east-1/dynamodb/aws4_request");
    expect(dial).toHaveBeenCalledWith(443, hostname);
    const bytes = Buffer.concat(wire);
    expect(bytes[0]).toBe(22);
    for (const marker of [
      "guest-key",
      "Authorization",
      "private-table",
      "private-partition",
    ])
      expect(bytes.includes(marker)).toBe(false);
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    client.close();
    await proxy.close();
    aws.close();
    ca.close();
  }
});
