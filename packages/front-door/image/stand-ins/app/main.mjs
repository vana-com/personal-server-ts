// STAND-IN for the Node program of both roles; see ../../inputs.env.
//
// front: opens a connection to every person sandbox that becomes ready and
// reports as metrics how many it reached ("requests") and how many of those
// connections ended ("sandbox_deaths"). Ends when the host asks it to drain.
// user: only exists.
import { once } from "node:events";
import { connect } from "node:net";

const role = process.argv[2];
const control = process.env.HOST_CONTROL_URL;

async function report(name) {
  await fetch(`${control}/v1/metrics`, {
    method: "POST",
    body: JSON.stringify({ [name]: 1 }),
  });
}

async function visit(slotId) {
  const { slots } = await (await fetch(`${control}/v1/sandboxes`)).json();
  const slot = slots.find((s) => s.slotId === slotId);
  if (!slot) return;
  const socket = connect(7000, slot.address);
  socket.on("error", () => undefined);
  socket.on("close", () => void report("sandbox_deaths"));
  await once(socket, "connect");
  // Sends something each second, so that a reset can arrive.
  socket.setKeepAlive(true, 1000);
  await report("requests");
}

async function front() {
  const events = await fetch(`${control}/v1/events`);
  let text = "";
  for await (const chunk of events.body.pipeThrough(new TextDecoderStream())) {
    text += chunk;
    const lines = text.split("\n");
    text = lines.pop();
    for (const event of lines.map((line) => JSON.parse(line))) {
      if (event.type === "ready") visit(event.slotId).catch(() => undefined);
      if (event.type === "drain") {
        const { slots } = await (await fetch(`${control}/v1/sandboxes`)).json();
        for (const { slotId } of slots) {
          const stop = await fetch(`${control}/v1/sandboxes/${slotId}`, {
            method: "DELETE",
          });
          if (!stop.ok) process.exit(1);
        }
        const ack = await fetch(`${control}/v1/drained`, { method: "POST" });
        process.exit(ack.ok ? 0 : 1);
      }
    }
  }
  process.exit(1);
}

if (role === "front") await front();
else setInterval(() => undefined, 60_000);
