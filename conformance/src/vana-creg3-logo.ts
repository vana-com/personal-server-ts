// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A listener the run owns on a loopback address, named as the logo host of a client's logo_uri. It answers nothing: it
// only counts the connections made to it, so "the consent page and the product made no request for the client's logo"
// is a record, not an assumption. Account and the Personal Server run on the same machine as the run, so a request
// from either, or from the page's browser, reaches this address. It stands in for no product behaviour.

import { createServer, type Server, type Socket } from "node:net";

export interface LogoHostRecorder {
  /** The https origin a client names as its logo host (https is what the product's client_display validation accepts). */
  origin(): Promise<string>;
  /** Connections accepted so far. */
  hits(): number;
  close(): Promise<void>;
}

export function startLogoHostRecorder(): LogoHostRecorder {
  let hits = 0;
  const sockets = new Set<Socket>();
  let listening: Promise<string> | undefined;
  let server: Server | undefined;
  return {
    origin() {
      listening ??= new Promise<string>((resolve, reject) => {
        server = createServer((socket) => {
          hits += 1;
          sockets.add(socket);
          socket.on("close", () => sockets.delete(socket));
          socket.on("error", () => undefined);
          socket.destroy();
        });
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server?.unref();
          const address = server?.address();
          resolve(`https://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`);
        });
      });
      return listening;
    },
    hits: () => hits,
    async close() {
      for (const socket of sockets) {
        socket.destroy();
      }
      const open = server;
      if (open?.listening) {
        await new Promise<void>((resolve) => open.close(() => resolve()));
      }
    },
  };
}
