#!/usr/bin/env node
// A stand-in for Firecracker in the launcher's tests. It takes the same
// arguments, speaks the guest's side of the boot line, and then just lives.
// The "image" is a JSON file that says what each tap device's sandbox does:
// "boot" (default), "exit", "refuse", "console", "events", "burst" or "silent".
// Every start and every line from the host is added to <image>.journal.
import { appendFileSync, readFileSync } from "node:fs";
import { connect } from "node:net";
import { createInterface } from "node:readline";

const file = process.argv[process.argv.indexOf("--config-file") + 1];
const config = JSON.parse(readFileSync(file, "utf8"));
const image = config["boot-source"].kernel_image_path;
const tap = config["network-interfaces"][0].host_dev_name;
const mode = JSON.parse(readFileSync(image, "utf8"))[tap] ?? "boot";
const note = (entry) =>
  appendFileSync(
    `${image}.journal`,
    `${JSON.stringify({ tap, pid: process.pid, ...entry })}\n`,
  );

process.on("SIGTERM", () => process.exit(0));
note({ started: true });
if (mode === "exit") {
  console.error("Cannot allocate sandbox memory");
  process.exit(1);
}
setInterval(() => undefined, 60_000);
if (mode !== "silent") {
  const socket = connect(`${config.vsock.uds_path}_5000`);
  socket.write("init\n");
  createInterface({ input: socket }).on("line", (line) => {
    note({ line });
    if (mode === "events") {
      const events = connect(`${config.vsock.uds_path}_5001`);
      events.on("error", () => {});
      events.write("x".repeat(1500) + "\n");
      events.write(
        JSON.stringify({ event: tap === "tap1" ? "serving" : "ready" }) +
          "\r\n",
      );
      socket.write("ok\n");
      return;
    }
    if (mode === "burst") {
      // Boot cannot finish unless the host keeps draining both guest pipes.
      const burst = ("x".repeat(1023) + "\n").repeat(1024);
      process.stdout.write(burst, () =>
        process.stderr.write(burst, () => socket.write("ok\n")),
      );
      return;
    }
    if (mode === "console") {
      process.stderr.write("wa\x1br\rni\x00ng\u202e");
      process.stdout.write("a".repeat(100_000));
      console.log("tail");
    }
    console.log("guest console text");
    socket.write(mode === "refuse" ? "err pcr17\n" : "ok\n");
  });
}
