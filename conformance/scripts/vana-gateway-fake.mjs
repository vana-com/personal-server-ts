// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The one Gateway answer Vana Account asks for: which Personal Server an owner has. Account's /pdpp/authorize page
// and its consent routes send `GET <gateway>/v1/servers?owner=<wallet address>` and read `active[].serverUrl`.
// This fake lists the server under test for any owner, and nothing else. It is not Account and not a Gateway: the
// run needs one answer, and a real Gateway would need a registered server and a network.
//
//   node vana-gateway-fake.mjs <port> <server origin>

import { createServer } from "node:http";

const [, , portArg, serverUrl] = process.argv;
const port = Number(portArg);
if (!Number.isInteger(port) || port <= 0 || !serverUrl) {
  process.stderr.write("usage: vana-gateway-fake.mjs <port> <server origin>\n");
  process.exit(64);
}
const addedAt = new Date().toISOString();

createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://gateway.invalid");
  if (request.method === "GET" && url.pathname === "/v1/servers") {
    const ownerAddress = url.searchParams.get("owner") ?? "";
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ active: [{ ownerAddress, serverUrl, addedAt }] }));
    return;
  }
  response.writeHead(404, { "content-type": "application/json" });
  response.end(JSON.stringify({ error: "not_found" }));
}).listen(port, "127.0.0.1");
