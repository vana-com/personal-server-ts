// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The measurement behind "this server retrieves no declaration from a pointer" (Core 934, 942, 944): requests that name a
// declaration by URL, at an address the run listens on, and what the product and the listener did.
//
//   Listener   A TCP listener this process opens (127.0.0.1, an ephemeral port). A product that fetched the pointer would
//              connect to it; the listener hears a connection whatever protocol it speaks.
//   Control    One connection of the run's own, so a listener that cannot hear (control count 0) is told from one that heard
//              nothing because nothing came.
//   Requests   The product's own routes, each carrying the URL where a declaration would go: the operator route that takes
//              a declaration (POST /pdpp/declarations) with the pointer as the whole body and as a JSON member, and the
//              owner-session authorization route (POST /pdpp/v1/authorize) with the pointer as a request parameter. Each
//              answer is kept as the product wrote it.
//
// Limit: the listener is on a loopback address. A product whose network policy refused private addresses before connecting
// would also leave it silent; the refused answers of the routes, and the product's source (vana-ps-inapplicable.ts), say
// there is no retrieval to refuse.

import { connect, createServer, type Server } from "node:net";
import type { DeclarationPointerProbe } from "@pdpp/conformance-suite";

type Fetch = typeof fetch;

const HOST = "127.0.0.1";
const CONTROL_WAIT_MS = 2000;
const SETTLE_MS = 500;
const ANSWER_CHARS = 160;

export interface DeclarationPointerProbeConfig {
  readonly baseUrl: string;
  readonly http: Fetch;
  readonly operatorToken: string;
  /** The owner's bearer for the owner-session authorization route. */
  readonly ownerBearer: () => Promise<string>;
}

export function createDeclarationPointerProbe(config: DeclarationPointerProbeConfig): () => Promise<DeclarationPointerProbe> {
  return async () => {
    const heard: number[] = [];
    const server: Server = createServer((socket) => {
      heard.push(socket.remotePort ?? -1);
      socket.on("error", () => {});
      socket.destroy();
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, HOST, resolve);
    });
    try {
      const address = server.address();
      if (!address || typeof address !== "object") {
        throw new Error("the declaration pointer listener has no address");
      }
      const url = `https://${HOST}:${address.port}/declaration.json`;
      const requests: DeclarationPointerProbe["requests"][number][] = [];
      const send = async (carrier: string, path: string, headers: Record<string, string>, body: string) => {
        const answer = await config.http(`${config.baseUrl}${path}`, {
          method: "POST",
          headers,
          body,
          redirect: "manual",
        });
        const text = await answer.text();
        requests.push({ carrier, method: "POST", path, status: answer.status, answer: text.replace(/\s+/g, " ").slice(0, ANSWER_CHARS) });
      };
      const operator = { authorization: `Bearer ${config.operatorToken}`, "content-type": "application/json" };
      await send("declaration submission, URL as the whole body", "/pdpp/declarations", operator, JSON.stringify(url));
      await send("declaration submission, URL as a JSON member", "/pdpp/declarations", operator, JSON.stringify({ declaration_url: url }));
      const owner = { authorization: `Bearer ${await config.ownerBearer()}`, "content-type": "application/json" };
      await send(
        "authorization request parameter",
        "/pdpp/v1/authorize",
        owner,
        JSON.stringify({ declaration_url: url, source_declaration_uri: url })
      );
      // Let any retrieval the requests started reach the listener before it is read.
      await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
      const control = connect({ host: HOST, port: address.port });
      control.on("error", () => {});
      let controlHits = 0;
      try {
        const peer = await new Promise<number>((resolve, reject) => {
          control.once("connect", () => resolve(control.localPort ?? -1));
          control.once("error", reject);
        });
        const deadline = Date.now() + CONTROL_WAIT_MS;
        while (!heard.includes(peer) && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
        controlHits = heard.filter((remote) => remote === peer).length;
        return { controlHits, fetches: heard.filter((remote) => remote !== peer).length, requests, url };
      } finally {
        control.destroy();
      }
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  };
}
