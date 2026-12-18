import { createPositionWriter } from "../../dist/person/position-writer.js";

let release;
const stalled = new Promise((resolve) => {
  release = resolve;
});
const busy = new Set();
let peak = 0,
  active = 0,
  heap = 0,
  loads = 0,
  duplicates = 0,
  saved = 0;

function sample() {
  heap = Math.max(heap, process.memoryUsage().heapUsed);
}

async function block() {
  peak = Math.max(peak, ++active);
  await stalled;
  active--;
}

const { queue, unsaved, savePositions, loadPosition } = createPositionWriter({
  async savePosition({ position }) {
    if (busy.has(position.connector)) duplicates++;
    busy.add(position.connector);
    await block();
    busy.delete(position.connector);
    if (++saved % 32 === 0) sample();
  },
  async loadPosition() {
    await block();
    loads++;
    return null;
  },
});

for (let i = 0; i < 4096; i++) {
  const connector = "x".repeat(240) + i;
  queue(connector, {
    connector,
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
    logHash: "0x" + "1".repeat(64),
  });
}

const calls = Array.from({ length: 5 }, (_, i) =>
  savePositions({
    id: String(i),
    signal: new AbortController().signal,
    access: { sources: "all", mayReadSource: () => true },
    positionKeys: new Set(unsaved.keys()),
  }),
);
for (let i = 0; i < 8; i++)
  calls.push(
    loadPosition(
      {
        requestId: String(i % 5),
        source: { connector: "load" + i, namespace: "" },
      },
      new AbortController().signal,
    ),
  );

// Let all five releases fill the queue before any callback can finish.
await new Promise((resolve) => setImmediate(resolve));
sample();
release();
const results = await Promise.all(calls);
sample();
console.log(
  JSON.stringify({
    peak,
    heap,
    loads,
    duplicates,
    saved,
    failures: results.filter(Boolean),
  }),
);
