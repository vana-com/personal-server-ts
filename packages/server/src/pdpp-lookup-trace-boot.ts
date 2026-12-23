import { createPdppLookupRecorder } from "@opendatalabs/personal-server-ts-core/pdpp-http/pdpp-lookup-trace";
import type { AppDeps } from "./app.js";

/**
 * The boot gate for the opt-in lookup trace: on only when the flag is exactly
 * "1", the deployment speaks PDPP, and an operator credential exists to read
 * a trace back. Any other flag value, or a missing piece, leaves the trace off.
 */
export function pdppLookupTraceFromBoot(input: {
  flag: string | undefined;
  hasPdppAuth: boolean;
  operatorToken: string | undefined;
}): AppDeps["pdppLookupTrace"] {
  if (input.flag !== "1" || !input.hasPdppAuth || !input.operatorToken) {
    return undefined;
  }
  return {
    recorder: createPdppLookupRecorder(true)!,
    operatorToken: input.operatorToken,
  };
}
