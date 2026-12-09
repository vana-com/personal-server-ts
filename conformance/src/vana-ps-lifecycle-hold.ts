// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which lifecycle operation a request, as sent, names. The answer is "write" or "query" only when the request is
// unambiguous; anything else is `undefined`, so it is never held and never credits a case that waits for a hold.

import type { IncomingHttpHeaders } from "node:http";

export type LifecycleOperation = "write" | "query";

export function classifyLifecycleRequest(request: {
  readonly method: string;
  readonly path: string;
  readonly requestHeaders: IncomingHttpHeaders;
  readonly requestBody: Buffer;
}): LifecycleOperation | undefined {
  if (request.method !== "POST") return undefined;
  const url = new URL(request.path, "http://proxy.invalid");
  // A query string could carry a second disposition, so a request that has one is ambiguous.
  if (url.pathname !== "/pdpp/v1/grant-lifecycle" || url.search !== "") return undefined;
  const type = request.requestHeaders["content-type"];
  if (typeof type !== "string" || type.split(";")[0]!.trim().toLowerCase() !== "application/x-www-form-urlencoded") return undefined;
  const fields = new URLSearchParams(request.requestBody.toString("utf8"));
  const values = fields.getAll("pdpp_disposition");
  if (values.length > 1) return undefined;
  if (values.length === 1) return values[0] === "delete" || values[0] === "keep" ? "write" : undefined;
  // The documented query form names no disposition. An empty body names nothing, so it is not that form.
  return [...fields.keys()].length > 0 ? "query" : undefined;
}
