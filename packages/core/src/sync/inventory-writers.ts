/** Tracks work that can change the local inventory during this runtime. */
export function createInventoryWriters() {
  const instance = crypto.randomUUID();
  let generation = 0n;
  let active = 0;
  const listeners = new Set<() => void>();
  const changed = () => {
    for (const listener of [...listeners]) {
      try {
        listener();
      } catch {
        // Observers cannot prevent a writer from releasing its lease.
      }
    }
  };
  return {
    snapshot: () => ({ active, generation: `${instance}:${generation}` }),
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    beginInventoryWrite(_kind: string): () => void {
      generation++;
      active++;
      changed();
      let released = false;
      return () => {
        if (released) return;
        released = true;
        active--;
        changed();
      };
    },
  };
}

export type InventoryWriters = ReturnType<typeof createInventoryWriters>;
