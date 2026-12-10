// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The read-back of a declaration the disposable server was restarted onto.
//
// The product serves owner stream metadata only for the sources it booted with (records-bootstrap.ts), and reads the
// declarations it accepted when it boots. After a declaration is published and the disposable server is restarted, the
// owner's stream metadata is the product's own account of what it retains: this reader returns it unchanged. Nothing
// is copied from the document the case submitted.

import { stop } from "@pdpp/conformance-suite";
import { mintOwnerToken } from "./vana-ps-owner.ts";

type Json = Record<string, unknown>;

const object = (value: unknown): Json | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : undefined;

export interface RestartedDeclarationReaderConfig {
  readonly baseUrl: string;
  readonly http: typeof fetch;
  /** The boot credential of the current start; read on every call because each restart issues a new one. */
  readonly ownerBootstrapToken: () => string;
}

/**
 * `declarations.read` for a source and stream the disposable server serves after the restart: the owner's stream
 * metadata (GET /v1/streams/:stream), with its `views` as the product published them.
 */
export function restartedDeclarationReader(config: RestartedDeclarationReaderConfig, stream: string) {
  return async (source: string, _revision: string): Promise<unknown> => {
    const owner = await mintOwnerToken(config.baseUrl, config.ownerBootstrapToken(), source, config.http);
    if (!owner) throw stop.control("declarations.read", `An owner token for the declared source ${source}`);
    const response = await config.http(`${config.baseUrl}/v1/streams/${encodeURIComponent(stream)}`, {
      headers: { authorization: `Bearer ${owner}` },
    });
    const body = response.status === 200 ? object(await response.json().catch(() => undefined)) : undefined;
    if (body?.object !== "stream_metadata" || body.name !== stream) {
      throw stop.fixture(
        "declaration-served-after-restart",
        `Owner stream metadata for ${stream} after the restart (GET /v1/streams/${stream} answered ${response.status})`
      );
    }
    return { source: { id: source }, streams: [{ name: stream, views: body.views ?? [] }] };
  };
}
