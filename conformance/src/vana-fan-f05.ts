// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Slice f05. The owner-lifecycle fixture launches a launcher-owned test server. When that launch does not
// complete, the case stops with the missing operation named instead of ending as an adapter error.

import type { OwnerLifecycleFixture } from "@pdpp/conformance-suite";
import { stop } from "@pdpp/conformance-suite";

/** Wrap `openOwner` so a failed launch is a named stop; a successful launch is returned unchanged. */
export function namedOwnerLifecycleLaunch(
  open: () => Promise<OwnerLifecycleFixture>
): () => Promise<OwnerLifecycleFixture> {
  return async () => {
    try {
      return await open();
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("The disposable clock server exited")) {
        throw stop.control(
          "tokens.openOwnerLifecycle.disposableServer",
          "A separate, launcher-built Personal Server for owner lifecycle cases: its launch ended before it was ready, so no lifecycle case could run against it."
        );
      }
      throw error;
    }
  };
}
