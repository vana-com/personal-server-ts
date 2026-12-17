/** What the control API answers when it cannot do what was asked. */
export const HOST_ERRORS = {
  /** Every place is taken. */
  full: 503,
  "cleanup-failed": 503,
  /** The host is leaving and starts nothing more. */
  draining: 503,
  /** The sandbox did not become ready, or was stopped before it was. */
  "launch-failed": 502,
  /** The keeper stops on refusal and retries temporary failures. */
  "kms-refused": 403,
  "kms-unavailable": 503,
  /** This host was not given a seed or a certificate. */
  "not-configured": 404,
  "not-found": 404,
  "bad-request": 400,
} as const;
export type HostErrorCode = keyof typeof HOST_ERRORS;

export class HostError extends Error {
  constructor(readonly code: HostErrorCode) {
    super(code);
    this.name = "HostError";
  }
}
