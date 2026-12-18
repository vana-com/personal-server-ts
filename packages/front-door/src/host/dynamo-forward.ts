import { connect, createServer, type Socket } from "node:net";
import { dynamoHost } from "../contracts/dynamo.js";

/** Fixed destination. No HTTP parsing, TLS termination or guest-selected address. */
export function createDynamoForward(
  region: string,
  dial: (port: number, host: string) => Socket = connect,
) {
  const hostname = dynamoHost(region);
  const connections = new Set<() => void>();
  const server = createServer((guest) => {
    const upstream = dial(443, hostname);
    const drop = () => {
      connections.delete(drop);
      guest.destroy();
      upstream.destroy();
    };
    connections.add(drop);
    for (const socket of [guest, upstream]) {
      socket.on("error", drop).on("close", drop);
      socket.setTimeout(60_000, drop);
    }
    guest.pipe(upstream).pipe(guest);
  });
  server.maxConnections = 128;
  const dropConnections = () => connections.forEach((drop) => drop());
  return {
    server,
    dropConnections,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        dropConnections();
      }),
  };
}
