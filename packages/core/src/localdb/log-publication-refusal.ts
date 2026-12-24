// The Gateway's permanent refusals. The attempt journal records them and every
// reader opens that journal, so this holds no Gateway client.
type PermanentPublicationRefusal =
  | "scope-retired"
  | "writer-unauthorised"
  /** HTTP 413: the same bytes can never fit, so resending them loops. */
  | "request-too-large";

export class GatewayPublicationRefusedError extends Error {
  constructor(
    readonly status: number,
    readonly code: PermanentPublicationRefusal,
  ) {
    super(`Stream Sync Gateway refused publication (HTTP ${status})`);
    this.name = "GatewayPublicationRefusedError";
  }
}
