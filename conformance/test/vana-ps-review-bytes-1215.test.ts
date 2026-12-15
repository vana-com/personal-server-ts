// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Protected risk (record 7.3-4, "the issued result carries every listed term"): the review the owner page showed was used by
// the model, but the exchange log held no usable review body (the recorder's own copy of the response was lost, and the model's
// second fetch was not recorded), so the suite found no single source declaration revision and the record came out not run.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { followReview, handleReviewRoute, keepProductExchange, type CapturedBodies, type PageRequest, type PageResponse } from "../src/vana-ps-review-bytes.ts";
import { KeptByRequest } from "../src/vana-ps-page-exchanges.ts";

const URL_OF = "http://account.test/api/pdpp-consent/as_1/review";
const reviewWith = (revision: string) => JSON.stringify({ data: { source_declaration_version: revision, streams: [] }, review_digest: `d-${revision}` });

const request = (): PageRequest => ({ method: () => "GET", headers: () => ({ cookie: "x" }), postData: () => null });

/** A response whose own body read fails, as when the browser dropped it or the recorder's copy was lost. */
const lostBody = (sent: PageRequest): PageResponse => ({
  url: () => URL_OF,
  status: () => 200,
  headers: () => ({ "content-type": "application/json" }),
  request: () => sent,
  text: () => Promise.reject(new Error("No data found for resource")),
  json: () => Promise.reject(new Error("No data found for resource")),
});

const recorder = () => {
  const log: Record<string, unknown>[] = [];
  const keepExchange = ((exchange: Record<string, unknown>) => {
    log.push(exchange);
    return { decides() {} };
  }) as never;
  return { log, keepExchange };
};

/**
 * The browser for one review request: the route handler sees it first; what the page then holds depends on whether the handler
 * fetched and fulfilled it. The recorder's own copy of the response (`text`) is lost, as under load; the page's `json` works only
 * when the handler fulfilled the response.
 */
async function browserLoads(wire: string, bodies: CapturedBodies, keepExchange: never, read: unknown[], _fetched: { again: number }) {
  const sent = request();
  let fulfilled: string | undefined;
  const route = {
    request: () => sent,
    continue: async () => undefined,
    fetch: async (_options?: unknown) => ({ text: async () => wire, status: () => 200, headers: () => ({ "content-type": "application/json" }) }),
    fulfill: async (options: { body: string }) => void (fulfilled = options.body),
  };
  // The handler is given the request the response will carry.
  await handleReviewRoute(route as never, bodies);
  const response: PageResponse = {
    ...lostBody(sent),
    json: () => (fulfilled === undefined ? Promise.reject(new Error("No data found for resource")) : Promise.resolve(JSON.parse(fulfilled))),
  };
  await keepProductExchange(response, bodies, keepExchange, new KeptByRequest());
  await followReview(response, bodies, (body) => read.push(body));
}

describe("the review the model used is in the exchange log", () => {
  it("a response whose recorder copy is lost still leaves the review body in the log, and the model reads the same one", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { log, keepExchange } = recorder();
    const read: unknown[] = [];
    const wire = reviewWith("rev-1");
    await browserLoads(wire, bodies, keepExchange, read, { again: 0 });
    assert.deepEqual(read, [JSON.parse(wire)], "the model gets the review");
    assert.equal(log.length, 1);
    assert.equal(log[0]?.body, wire, "the log holds the bytes the browser received");
  });

  it("two reviews with two declaration revisions stay two exchanges, in order", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { log, keepExchange } = recorder();
    const read: unknown[] = [];
    for (const revision of ["rev-1", "rev-2"]) await browserLoads(reviewWith(revision), bodies, keepExchange, read, { again: 0 });
    assert.deepEqual(log.map((exchange) => JSON.parse(String(exchange.body)).data.source_declaration_version), ["rev-1", "rev-2"]);
    assert.equal(read.length, 2);
  });

  it("the page is given exactly the bytes the log holds, and a request that cannot be made in the route passes on unrecorded", async () => {
    const wire = reviewWith("rev-1");
    const sent = request();
    const bodies: CapturedBodies = new WeakMap();
    const given: string[] = [];
    let continued = 0;
    const route = (fails: boolean) => ({
      request: () => sent,
      continue: async () => void (continued += 1),
      fetch: async (_options?: unknown) => {
        if (fails) throw new Error("connection reset");
        return { text: async () => wire };
      },
      fulfill: async (options: { body: string }) => void given.push(options.body),
    });
    await handleReviewRoute(route(false) as never, bodies);
    assert.deepEqual(given, [wire]);
    assert.equal(bodies.get(sent), wire);
    const other = request();
    const failing = { ...route(true), request: () => other };
    await handleReviewRoute(failing as never, bodies);
    assert.equal(continued, 1);
    assert.equal(bodies.has(other), false, "nothing is recorded that the browser did not receive");
    // With no bytes read here, the model uses the page's own read of the response and makes no second request of its own.
    const read: unknown[] = [];
    await followReview({ ...lostBody(other), json: () => Promise.resolve({ ok: true }) }, bodies, (body) => void read.push(body));
    assert.deepEqual([...read], [{ ok: true }]);
    await followReview(lostBody(other), bodies, (body) => void read.push(body));
    assert.equal(read.length, 1, "a review the page could not read and the log does not hold is not used");
  });
});

describe("a page that is closing while the review route answers", () => {
  const routeOf = (over: Record<string, unknown>) => {
    const sent = request();
    return {
      sent,
      route: {
        request: () => sent,
        continue: async () => undefined,
        fetch: async (_options?: unknown) => ({ text: async () => reviewWith("v1") }),
        fulfill: async (_options: unknown) => undefined,
        ...over,
      },
    };
  };

  it("does not let a rejected continue() leave the handler when the fetch failed", async () => {
    const { route } = routeOf({ fetch: async () => Promise.reject(new Error("closed")), continue: async () => Promise.reject(new Error("Target closed")) });
    await handleReviewRoute(route as never, new WeakMap());
  });

  it("does not let a rejected fulfill() leave the handler, and keeps no body the browser was not given", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { route, sent } = routeOf({ fulfill: async () => Promise.reject(new Error("Target closed")) });
    await handleReviewRoute(route as never, bodies);
    assert.equal(bodies.has(sent), false);
  });

  it("keeps the body once fulfill() succeeded", async () => {
    const bodies: CapturedBodies = new WeakMap();
    const { route, sent } = routeOf({});
    await handleReviewRoute(route as never, bodies);
    assert.equal(bodies.get(sent), reviewWith("v1"));
  });
});

