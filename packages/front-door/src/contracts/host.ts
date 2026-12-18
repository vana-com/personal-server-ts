/**
 * Front door -> launcher. Plain HTTP/1.1 on the host's end of the front door's
 * network link. Untrusted in both directions: no message names a person.
 */

import type { RefusalReason } from "./keeper.js";

export interface HostControl {
  /** Aborting closes the launch request. Definite refusals carry a host error code. */
  start(signal?: AbortSignal): Promise<Slot>; // POST /v1/sandboxes
  /** Kill and wait until it is gone. Safe to repeat. */
  stop(slotId: string): Promise<void>; // DELETE /v1/sandboxes/:slotId
  list(): Promise<{ capacity: number; slots: Slot[] }>; // GET /v1/sandboxes
  /** Newline-delimited JSON, one event per line; reconnect then call list(). */
  events(signal: AbortSignal): AsyncIterable<HostEvent>; // GET /v1/events
  /** Acknowledge a launcher drain after stopping the person sandboxes. */
  drained(): Promise<void>; // POST /v1/drained
  /** Relay to KMS with the host's role. The host adds the stored blob. */
  kmsDecrypt(r: KmsRelayRequest): Promise<{ ciphertextForRecipient: string }>; // POST /v1/kms/decrypt
  publishCsr(bundle: TlsCsr): Promise<void>; // POST /v1/tls-csr
  /** Public certificate chain, PEM. The front door checks it before use. */
  tlsChain(): Promise<string>; // GET /v1/tls-chain
  /** Numbers only; a name left out did not change. */
  metrics(m: Partial<Record<MetricName, number>>): Promise<void>; // POST /v1/metrics
}

export interface TlsCsr {
  /** Exact PKCS#10 PEM, including its final newline. */
  csr: string;
  /** Nitro document, hex without a prefix. */
  attestationDocument: string;
}

export interface Slot {
  /** Random per launch, never reused. */
  slotId: string;
  /** 10.9.<i>.2 */
  address: string;
  state: "starting" | "ready" | "dead";
}

export type HostEvent =
  /** `dead` precedes cleanup. A start may still return `full`. Retry or await stop(slotId). */
  | { type: "ready" | "dead"; slotId: string }
  /** The host is leaving. A lie only causes an outage. */
  | { type: "drain"; deadlineMs: number };

export interface KmsRelayRequest {
  blob: "seed";
  /** Base64; holds a one-use RSA-2048 key. */
  attestationDocument: string;
}

/** Counts since the last report, unless the name says otherwise. */
export type MetricName =
  | "era_initialized"
  | "era_exists"
  | "requests"
  | "busy_answers"
  | "sandbox_deaths"
  | "activity_write_failures"
  | "places_used_now"
  | "places_total_now"
  | "queued_now"
  | "clock_drift_ms_now"
  | `refusals:${RefusalReason}`;
