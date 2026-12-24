import { createPositionWriter } from "../../dist/person/position-writer.js";

let release;
const stalled = new Promise((resolve) => {
  release = resolve;
});
const busy = new Set();
let peak = 0,
  active = 0,
  heap = 0,
  wrongHead = 0,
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

const writer = createPositionWriter(
  async ({ position }) => {
    if (busy.has(position.connector)) duplicates++;
    busy.add(position.connector);
    await block();
    busy.delete(position.connector);
    if (position.logPosition !== 5) wrongHead++;
    if (++saved % 32 === 0) sample();
    return "ok";
  },
  () => {
    throw new Error("unexpected invalidation");
  },
);

const batches = Array.from({ length: 5 }, (_, i) =>
  Array.from({ length: 4096 }, (_, j) =>
    writer.stage(
      {
        connector: "x".repeat(240) + j,
        namespace: "",
        controlVersion: 1,
        logPosition: i + 1,
        logHash: "0x" + "1".repeat(64),
      },
      "permit",
    ),
  ),
);
for (const batch of batches) for (const send of batch) send();
writer.stage(
  { connector: "overflow", namespace: "", controlVersion: 1, logPosition: 1 },
  "permit",
)();
const queued = writer.size;
sample();
release();
await new Promise((resolve) => setImmediate(resolve));
sample();
console.log(
  JSON.stringify({
    peak,
    heap,
    duplicates,
    saved,
    queued,
    remaining: writer.size,
    wrongHead,
  }),
);
