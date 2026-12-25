/**
 * S10 declaration-retrieval hygiene: the resolved address is checked and the
 * connection is pinned to it. No real network: the resolver and the request
 * function are injected, and the fake request calls the socket `lookup` hook
 * the way `net.connect` does, so the test sees exactly which address the
 * socket would have been given.
 */
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { retrieveDeclaration } from "./declaration-node.js";
import {
  createPinnedDeclarationFetcher,
  isNonPublicAddress,
  type DeclarationResolver,
  type RequestFn,
  type ResolvedAddress,
} from "./declaration-pinned-fetch.js";

const SOURCE_ID = "https://source.example/connectors/spotify";
const policy = { allowAnyHttpsHost: true };
const PUBLIC: ResolvedAddress = { address: "93.184.216.34", family: 4 };

const DECLARATION = JSON.stringify({
  source_id: SOURCE_ID,
  source_kind: "connector",
  version: "2026-08-11",
  streams: [
    {
      name: "top_artists",
      fields: ["id", "name", "source_updated_at"],
      required_fields: ["id"],
      consent_time_field: "source_updated_at",
      primary_key: ["id"],
    },
  ],
});

interface Connection {
  host: string;
  address: string;
}

/** Fake `https.request`: connects via `lookup`, serves `routes[host]`. */
function fakeRequest(
  routes: Record<string, { status: number; location?: string; body?: string }>,
  connections: Connection[],
): RequestFn {
  type Lookup = (
    hostname: string,
    options: { all: true },
    callback: (error: Error | null, addresses: ResolvedAddress[]) => void,
  ) => void;
  type Reply = Readable & {
    statusCode: number;
    headers: Record<string, string>;
  };
  type Options = { hostname: string; lookup: Lookup };
  return ((options: Options, cb: (response: Reply) => void) => {
    const req = new EventEmitter() as EventEmitter & {
      end(): void;
      destroy(): void;
    };
    req.destroy = () => undefined;
    req.end = () => {
      options.lookup(
        options.hostname,
        { all: true },
        (err: Error | null, addrs: ResolvedAddress[]) => {
          if (err) {
            req.emit("error", err);
            return;
          }
          connections.push({
            host: options.hostname,
            address: addrs[0].address,
          });
          const route = routes[options.hostname];
          const res = Readable.from([Buffer.from(route.body ?? "")]) as Reply;
          res.statusCode = route.status;
          res.headers = route.location ? { location: route.location } : {};
          cb(res);
        },
      );
    };
    return req;
  }) as unknown as RequestFn;
}

function resolverFor(
  table: Record<string, ResolvedAddress[]>,
): DeclarationResolver & ReturnType<typeof vi.fn> {
  return vi.fn(async (host: string) => table[host] ?? []);
}

it("uses the supplied resolver with the default Node transport", async () => {
  const resolver = vi.fn<DeclarationResolver>().mockResolvedValue([]);
  const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
    resolver,
  });
  expect(resolver).toHaveBeenCalledOnce();
  expect(result).toMatchObject({
    ok: false,
    failure: { code: "private_address" },
  });
});

describe("isNonPublicAddress", () => {
  it.each([
    "127.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "0.0.0.0",
    "100.64.0.1",
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:10.0.0.1",
    "64:ff9b::7f00:1",
    "ff02::1",
  ])("treats %s as non-public", (a) => {
    expect(isNonPublicAddress(a)).toBe(true);
  });

  // The same transition and special-purpose ranges the client-document
  // fetch blocks (packages/server/src/pdpp/client-document-fetch.ts): each
  // with an address inside it and the first and last address of its prefix.
  it.each([
    ["6to4 2002::/16", "2002:808:808::1"],
    ["6to4 2002::/16, first", "2002::"],
    ["6to4 2002::/16, last", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
    ["Teredo 2001::/32", "2001:0:4136:e378:8000:63bf:3fff:fdd2"],
    ["Teredo 2001::/32, first", "2001::"],
    ["Teredo 2001::/32, last", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"],
    ["NAT64 local-use 64:ff9b:1::/48", "64:ff9b:1::808:808"],
    [
      "NAT64 local-use 64:ff9b:1::/48, last",
      "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
    ],
    ["site-local fec0::/10", "fec0::1"],
    ["site-local fec0::/10, last", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
    ["documentation 2001:db8::/32", "2001:db8::1"],
  ])("treats %s (%s) as non-public", (_range, a) => {
    expect(isNonPublicAddress(a)).toBe(true);
  });

  it.each([
    ["just past 6to4", "2003::1"],
    ["just past Teredo", "2001:1::1"],
    ["outside 64:ff9b:1::/48", "64:ff9b:2::1"],
  ])("a neighbour of a blocked range, %s (%s), is still public", (_name, a) => {
    expect(isNonPublicAddress(a)).toBe(false);
  });

  it.each([
    "93.184.216.34",
    "8.8.8.8",
    "2606:2800:220:1:248:1893:25c8:1946",
    "::ffff:8.8.8.8",
  ])("treats %s as public", (a) => {
    expect(isNonPublicAddress(a)).toBe(false);
  });
});

describe("retrieveDeclaration address pinning", () => {
  it("refuses a hostname that resolves to loopback", async () => {
    const connections: Connection[] = [];
    const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver: resolverFor({
          "source.example": [{ address: "127.0.0.1", family: 4 }],
        }),
        request: fakeRequest(
          { "source.example": { status: 200, body: DECLARATION } },
          connections,
        ),
      }),
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.failure.code).toBe("private_address");
    expect(connections).toEqual([]);
  });

  it.each([
    ["6to4", "2002:808:808::1"],
    ["Teredo", "2001:0:4136:e378:8000:63bf:3fff:fdd2"],
    ["NAT64 local-use", "64:ff9b:1::808:808"],
    ["site-local", "fec0::1"],
  ])(
    "refuses a host that resolves into %s space before any connection",
    async (_name, address) => {
      const connections: Connection[] = [];
      const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
        fetcher: createPinnedDeclarationFetcher({
          resolver: resolverFor({
            "source.example": [{ address, family: 6 }],
          }),
          request: fakeRequest(
            { "source.example": { status: 200, body: DECLARATION } },
            connections,
          ),
        }),
      });
      expect(result).toMatchObject({
        ok: false,
        failure: { code: "private_address" },
      });
      expect(connections).toEqual([]);
    },
  );

  it("refuses when any one resolved address is private", async () => {
    const connections: Connection[] = [];
    const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver: resolverFor({
          "source.example": [PUBLIC, { address: "::ffff:10.0.0.5", family: 6 }],
        }),
        request: fakeRequest(
          { "source.example": { status: 200, body: DECLARATION } },
          connections,
        ),
      }),
    });
    expect(result.ok).toBe(false);
    expect(connections).toEqual([]);
  });

  it("connects to a public address, exactly the one it checked", async () => {
    const connections: Connection[] = [];
    const resolver = resolverFor({ "source.example": [PUBLIC] });
    const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver,
        request: fakeRequest(
          { "source.example": { status: 200, body: DECLARATION } },
          connections,
        ),
      }),
    });
    expect(result.ok).toBe(true);
    expect(connections).toEqual([
      { host: "source.example", address: PUBLIC.address },
    ]);
    expect(resolver).toHaveBeenCalledTimes(1);
  });

  it("refuses a redirect to a host that resolves private", async () => {
    const connections: Connection[] = [];
    const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver: resolverFor({
          "source.example": [PUBLIC],
          "internal.example": [{ address: "10.0.0.7", family: 4 }],
        }),
        request: fakeRequest(
          {
            "source.example": {
              status: 302,
              location: "https://internal.example/d.json",
            },
            "internal.example": { status: 200, body: DECLARATION },
          },
          connections,
        ),
      }),
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.failure.code).toBe("private_address");
    expect(connections.map((c) => c.host)).toEqual(["source.example"]);
  });

  it("cannot be rebound: one lookup per attempt, socket gets the checked address", async () => {
    // Public on the first resolution, private on every later one.
    let calls = 0;
    const resolver: DeclarationResolver = vi.fn(async () => {
      calls += 1;
      return calls === 1 ? [PUBLIC] : [{ address: "127.0.0.1", family: 4 }];
    });
    const connections: Connection[] = [];
    const result = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver,
        request: fakeRequest(
          { "source.example": { status: 200, body: DECLARATION } },
          connections,
        ),
      }),
    });
    expect(result.ok).toBe(true);
    // The connection used the public address from the one and only lookup.
    expect(connections).toEqual([
      { host: "source.example", address: PUBLIC.address },
    ]);
    expect(resolver).toHaveBeenCalledTimes(1);

    // A later attempt (e.g. a redirect hop back to the same host) resolves
    // freshly and sees the private answer: refused, never connected.
    const second = await retrieveDeclaration(SOURCE_ID, SOURCE_ID, policy, {
      fetcher: createPinnedDeclarationFetcher({
        resolver,
        request: fakeRequest(
          { "source.example": { status: 200, body: DECLARATION } },
          connections,
        ),
      }),
    });
    expect(second.ok).toBe(false);
    expect(connections).toHaveLength(1);
  });

  it("refuses a private address literal handed to the fetcher directly", async () => {
    const fetcher = createPinnedDeclarationFetcher({
      resolver: resolverFor({}),
      request: fakeRequest({}, []),
    });
    await expect(
      fetcher("https://[::ffff:127.0.0.1]/d.json", {
        redirect: "manual",
        signal: new AbortController().signal,
      }),
    ).rejects.toMatchObject({ code: "ERR_PDPP_PRIVATE_ADDRESS" });
  });
});
