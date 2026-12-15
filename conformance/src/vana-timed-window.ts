// A case that holds one of its own requests open, or keeps something with an age limit waiting, is timing the owner's
// next action: Account's page takes tens of seconds to open the first time, longer than the request or the code lives.
// The kit knows when it has done either, because it is the hook that does it. It opens a window here and closes it when
// the request is released or the staged code is used; while a window is open an owner ending stays on the server's
// route and says so ("case-times-or-faults-the-request"). Nothing here names a case.

const windows = new Map<symbol, number>();

/** Open a window that closes by itself at `until` (epoch ms), so a case that never closes it cannot hold the route for the rest of the run. Returns the closer. */
export function openTimedWindow(until: number): () => void {
  const key = Symbol("timed-window");
  windows.set(key, until);
  return () => {
    windows.delete(key);
  };
}

/** True while any window is open. */
export function timedWindowOpen(now: number = Date.now()): boolean {
  for (const [key, until] of windows) if (until <= now) windows.delete(key);
  return windows.size > 0;
}
