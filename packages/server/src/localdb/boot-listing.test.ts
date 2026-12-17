import { afterEach, expect, it } from "vitest";
import { applyConnection } from "../../../core/src/localdb/device-apply.js";
import {
  closeWorldDrivers,
  CONNECTION_ID,
  CONTROL,
  sName,
  world,
} from "./log-world.test-utils.js";

import { requestTrace } from "./request-trace.test-utils.js";
afterEach(closeWorldDrivers);

it("starts the head GET from the owner's listing without another registry read", async () => {
  const w = await world({ streams: 1 });
  const peer = await w.device("peer");
  await peer.run("seed", [{ stream: sName(0), id: "first" }]);
  await peer.cycle();
  let atHead!: () => void;
  const headStarted = new Promise<void>((resolve) => {
    atHead = resolve;
  });
  let release!: () => void;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  const here = await w.device("here", {
    beforeGet: async () => {
      atHead();
      await held;
    },
  });
  const events: string[] = [];
  const list = here.deps.registry.listOwnerRows.bind(here.deps.registry);
  here.deps.registry.listOwnerRows = async () => {
    const rows = await list();
    events.push("listed");
    return rows;
  };
  const read = here.deps.registry.read.bind(here.deps.registry);
  here.deps.registry.read = async (scope) => {
    events.push(`read:${scope}`);
    return read(scope);
  };
  const pull = here.sync.apply();
  try {
    await headStarted;
    expect(events).toEqual(["listed"]);
  } finally {
    release();
    await pull;
  }
  expect(await here.rows()).toEqual(await peer.rows());
});

it("reuses one owner listing for two connections", async () => {
  const w = await world({ streams: 1 });
  const peer = await w.device("peer");
  await peer.run("first", [{ stream: sName(0), id: "first" }]);
  await peer.run("second", [{ stream: sName(0), id: "second" }], {
    connector: "second-connector",
  });
  await peer.cycle();

  const arrivals: string[] = [];
  let notify!: () => void;
  let arrived = new Promise<void>((resolve) => {
    notify = resolve;
  });
  const releases: (() => void)[] = [];
  const here = await w.device("here", {
    beforeGet: async (key) => {
      arrivals.push(key);
      const held = new Promise<void>((resolve) => {
        releases.push(resolve);
      });
      notify();
      await held;
    },
  });
  const events: string[] = [];
  const list = here.deps.registry.listOwnerRows.bind(here.deps.registry);
  here.deps.registry.listOwnerRows = async () => {
    const rows = await list();
    events.push("listed");
    return rows;
  };
  const read = here.deps.registry.read.bind(here.deps.registry);
  here.deps.registry.read = async (scope) => {
    events.push(`read:${scope}`);
    return read(scope);
  };
  const pull = here.sync.apply();
  try {
    await arrived;
    expect(events).toEqual(["listed"]);
    arrived = new Promise<void>((resolve) => {
      notify = resolve;
    });
    releases[0]!();
    await arrived;
    expect(arrivals).toHaveLength(2);
    expect(events).toEqual(["listed"]);
  } finally {
    for (const release of releases) release();
    await pull;
  }
  expect(await here.rows()).toEqual(await peer.rows());
  expect(await here.rows()).toHaveLength(2);
});

it("startup apply replay of the same listing preserves rows and performs no second remote write", async () => {
  const trace = requestTrace();
  const w = await world({ streams: 1, trace });
  const peer = await w.device("peer");
  await peer.run("seed", [{ stream: sName(0), id: "first" }]);
  await peer.cycle();
  const here = await w.device("here");
  const list = here.deps.registry.listOwnerRows.bind(here.deps.registry);
  const listed = await list();
  let lists = 0;
  here.deps.registry.listOwnerRows = async () => {
    // Count the real request, but replay the same captured owner rows.
    await list();
    lists += 1;
    return listed;
  };
  const streams = () =>
    here.db.query("SELECT * FROM stream_state ORDER BY connection_id, stream");
  try {
    trace.clear();
    await here.sync.apply();
    expect(lists).toBe(1);
    expect(trace.count("get")).toBeGreaterThan(0);
    const firstRows = await here.rows();
    const firstStreams = await streams();
    const firstPosition = await here.position();
    expect(firstRows).toEqual(await peer.rows());
    expect(firstRows.length).toBeGreaterThan(0);
    expect(firstStreams.length).toBeGreaterThan(0);

    trace.clear();
    await here.sync.apply();
    expect(lists).toBe(2);
    expect(await here.rows()).toEqual(firstRows);
    expect(await streams()).toEqual(firstStreams);
    expect(await here.position()).toBe(firstPosition);
    // One listing and no other registry/storage operation excludes both
    // registry commits and blob PUTs, not merely duplicate GETs.
    expect(trace.count("list")).toBe(1);
    expect(trace.count("read")).toBe(0);
    expect(trace.count("get")).toBe(0);
    expect(trace.count(), trace.describe()).toBe(1);
    expect(trace.describe()).toMatch(/^list:listOwnerRows /);
  } finally {
    here.deps.registry.listOwnerRows = list;
  }
});

it("a listed active control cannot revive a deletion already observed locally", async () => {
  const w = await world({ streams: 1 });
  const peer = await w.device("peer");
  await peer.run("seed", [{ stream: sName(0), id: "first" }]);
  await peer.cycle();
  const here = await w.device("here");
  await here.cycle();
  const listed = await here.deps.registry.listOwnerRows();
  const control = listed.find((row) => row.scope === CONTROL)!.read;
  expect(control.found).toBe(true);
  await here.db.batch([
    {
      sql: "UPDATE connections SET control_state='deleted',control_version=? WHERE connection_id=?",
      params: [control.found ? control.version : 1, CONNECTION_ID],
    },
  ]);
  const gets = here.gets.length;
  await applyConnection(here.deps, CONNECTION_ID, listed);
  expect(here.gets).toHaveLength(gets);
  expect(
    await here.db.query(
      "SELECT control_state FROM connections WHERE connection_id=?",
      [CONNECTION_ID],
    ),
  ).toEqual([{ control_state: "deleted" }]);
});

it("applies other connections before reporting a startup failure", async () => {
  const w = await world({ streams: 1 });
  const peer = await w.device("peer");
  await peer.run("first", [{ stream: sName(0), id: "first" }]);
  await peer.run("second", [{ stream: sName(0), id: "second" }], {
    connector: "second-connector",
  });
  await peer.cycle();
  const failure = new Error("first connection failed");
  const attempted: string[] = [];
  const here = await w.device("here", {
    beforeGet: async (key) => {
      attempted.push(key);
      if (key.includes("pdpp.fixture")) throw failure;
    },
  });
  await expect(here.sync.apply()).rejects.toBe(failure);
  expect(attempted.some((key) => key.includes("second-connector"))).toBe(true);
  const rows = (await here.rows()).join(" ");
  expect(rows).toContain('"second"');
  expect(rows).not.toContain('"first"');
});
