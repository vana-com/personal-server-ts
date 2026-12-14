/**
 * A seam with no runtime dependencies, so portable storage and query code can
 * name a step of a read's field decision without importing Node or HTTP code.
 * Nothing happens unless an opt-in trace installs a sink (see
 * pdpp-lookup-trace-context.ts); no value, key or field name passes through.
 */
export const FIELD_STEPS = [
  "syntax",
  "active-grant",
  "stream-authorized",
  "field-comparison",
  "source-schema",
] as const;
export type PdppFieldStep = (typeof FIELD_STEPS)[number];

let sink: ((step: PdppFieldStep) => void) | undefined;

export function installFieldStepSink(
  next: (step: PdppFieldStep) => void,
): void {
  sink = next;
}

export function noteFieldStep(step: PdppFieldStep): void {
  sink?.(step);
}
