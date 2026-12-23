/**
 * A seam with no runtime dependencies, so the portable version negotiation can
 * report which contract it selected without importing Node code. Nothing
 * happens unless an opt-in trace installs a sink (see
 * pdpp-lookup-trace-context.ts), the same way as pdpp-field-step-hook.ts.
 */
let sink:
  ((version: string | null, requested?: string | null) => void) | undefined;

export function installContractSelectionSink(
  next: (version: string | null, requested?: string | null) => void,
): void {
  sink = next;
}

/**
 * Record which contract the server tried for the current request: the exact
 * selected version, or null when the selector named no supported contract.
 */
export function noteContractSelection(
  version: string | null,
  requested?: string | null,
): void {
  sink?.(version, requested);
}
