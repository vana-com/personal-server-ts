// A case that holds one of its own requests open, or keeps something with an age limit waiting, is timing the owner's
// next action: Account's page takes tens of seconds to open the first time, longer than the request or the code lives.
// The kit knows when it has done either, because it is the hook that does it. It opens a window here and closes it once
// the held request has been released or the staged code has been used and the exchange has finished; while a window of a
// server is open an owner ending on that server stays on the server's route and says so ("case-times-or-faults-the-request").
// Nothing here names a case.
//
// A window belongs to the server whose request or code it is (its origin), so a hook that never closes its window cannot
// keep another server's endings off the screen, and the fixture's teardown closes every window of its server.

interface Window {
  readonly owner: string;
  readonly until: number;
}

const windows = new Map<symbol, Window>();

/**
 * Open a window for the server at `owner` that closes by itself at `until` (epoch ms), so a case that never closes it cannot
 * hold the route for the rest of the run. Returns the closer.
 */
export function openTimedWindow(until: number, owner: string): () => void {
  const key = Symbol("timed-window");
  windows.set(key, { owner, until });
  return () => {
    windows.delete(key);
  };
}

/** True while any window of the server at `owner` is open. */
export function timedWindowOpen(owner: string, now: number = Date.now()): boolean {
  for (const [key, window] of windows) if (window.until <= now) windows.delete(key);
  for (const window of windows.values()) if (window.owner === owner) return true;
  return false;
}

/** Close every window of the server at `owner` (the fixture's teardown). */
export function closeTimedWindows(owner: string): void {
  for (const [key, window] of windows) if (window.owner === owner) windows.delete(key);
}
