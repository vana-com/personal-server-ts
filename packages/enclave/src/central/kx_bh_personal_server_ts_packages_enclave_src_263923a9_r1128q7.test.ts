// Copyright The Personal Server Contributors
import { EventEmitter } from "node:events";
import { expect, it } from "vitest";
import { waitForFleetListeners } from "./bootstrap.js";

it("closes every fleet listener when a later listener fails to bind", async () => {
  const events: string[] = [];
  const fakeListener = (name: string) =>
    Object.assign(new EventEmitter(), {
      close(callback: (error?: Error) => void) {
        events.push(name);
        callback();
      },
    });
  const ready = fakeListener("already-listening");
  const failed = fakeListener("failed-bind");
  const bindError = new Error("fixture listener could not bind");
  const startup = waitForFleetListeners([ready, failed], async () => {
    events.push("mcp");
  });
  ready.emit("listening");
  failed.emit("error", bindError);
  await expect(startup).rejects.toBe(bindError);
  expect(events).toEqual(["mcp", "already-listening", "failed-bind"]);
});
