import { describe, it, expect } from "vitest";
import { Hono } from "hono";
import { pdppVersionMiddleware } from "./pdpp-version-negotiation.js";

const report = () => "req_test";

describe("pdppVersionMiddleware scope (mounted at /v1 like the records router)", () => {
  function app() {
    let mutated = 0;
    const core = new Hono();
    core.use("/streams", pdppVersionMiddleware(report));
    core.use("/streams/*", pdppVersionMiddleware(report));
    core.get("/streams", (c) => c.json({ ok: true }));
    const root = new Hono();
    root.route("/v1", core);
    // A non-PDPP router mounted later under the same prefix, as /v1/data is.
    const data = new Hono();
    data.post("/:scope", (c) => {
      mutated += 1;
      return c.json({ stored: true }, 201);
    });
    root.route("/v1/data", data);
    return { root, mutated: () => mutated };
  }

  it("leaves non-Core /v1 routes alone: a write with any PDPP-Version behaves as without it", async () => {
    const a = app();
    const res = await a.root.request("/v1/data/x", {
      method: "POST",
      headers: { "PDPP-Version": "2026-04-06" },
    });
    expect(res.status).toBe(201);
    expect(a.mutated()).toBe(1);
  });

  it("still negotiates on Core paths", async () => {
    const res = await app().root.request("/v1/streams", {
      headers: { "PDPP-Version": "2026-04-06" },
    });
    // The route here skips authentication, so the safety net refuses it.
    expect(res.status).toBe(400);
    expect(res.headers.get("PDPP-Version")).toBeNull();
  });
});

describe("pdppVersionMiddleware safety net", () => {
  it("replaces a success after a failed negotiation without keeping the refused response's headers", async () => {
    const core = new Hono();
    core.use("*", pdppVersionMiddleware(report));
    core.get("/blob", (c) =>
      c.redirect("https://signed.example/blob?sig=secret", 302),
    );
    const res = await core.request("/blob", {
      headers: { "PDPP-Version": "9" },
    });
    expect(res.status).toBe(400);
    expect(res.headers.get("Location")).toBeNull();
    expect(res.headers.get("PDPP-Version")).toBeNull();
  });
});

describe("pdppVersionMiddleware selected contract on unrouted requests", () => {
  // RS-27b sends PATCH /v1/streams/notes/records/n3 with PDPP-Version: 0.1.
  // Core defines no PATCH there; the app's 404 fallback answered without the
  // field (spec-core §8, 8.17-12).
  function app() {
    const core = new Hono();
    core.use("/streams/*", pdppVersionMiddleware(report));
    core.get("/streams/:stream/records/:id", (c) => c.json({ ok: true }));
    const root = new Hono();
    root.route("/v1", core);
    root.notFound((c) => c.json({ error: { code: 404 } }, 404));
    return root;
  }

  it("names the selected contract on the app's 404 for an undefined method", async () => {
    const res = await app().request("/v1/streams/notes/records/n3", {
      method: "PATCH",
      headers: { "PDPP-Version": "0.1" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    expect(res.headers.get("PDPP-Version")).toBe("0.1");
  });

  it("omits the field when negotiation failed", async () => {
    const res = await app().request("/v1/streams/notes/records/n3", {
      method: "PATCH",
      headers: { "PDPP-Version": "9" },
      body: "{}",
    });
    expect(res.headers.get("PDPP-Version")).toBeNull();
  });
});
