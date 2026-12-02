import assert from "node:assert/strict";
import { createIndexedDbModeRecordStore } from "./account-mode-store.js";

test("a blocked account store closes the database if opening finishes later", async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  let closed = 0;
  const request: {
    onblocked?: () => void;
    onsuccess?: () => void;
    result: { close(): void };
  } = {
    result: {
      close() {
        closed++;
      },
    },
  };
  Object.defineProperty(globalThis, "indexedDB", {
    configurable: true,
    value: { open: () => request },
  });
  try {
    const records = createIndexedDbModeRecordStore("fixture").load();
    request.onblocked?.();
    await assert.rejects(records, /open blocked/);
    request.onsuccess?.();
    assert.equal(closed, 1);
  } finally {
    if (original) Object.defineProperty(globalThis, "indexedDB", original);
    else Reflect.deleteProperty(globalThis, "indexedDB");
  }
});
