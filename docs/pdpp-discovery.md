# PDPP discovery: served contracts

The existing PDPP OAuth authorization-server and protected-resource well-known documents add an optional-to-read member, `pdpp_served_contracts`. It describes the contracts of the role serving that document. It adds no endpoint and does not turn on PDPP or any development profile.

| Member | Meaning |
| --- | --- |
| `contract` | Exact selector accepted by the role: an RFC 9396 `authorization_details.type` URI on the AS, or a `PDPP-Version` token on the RS. |
| `version` | Version of that contract. The locked AS data-access type and §7 lifecycle recovery type are defined by Core 0.1.0 even though the URIs are not versioned. The locked RS wire selector and version are both `0.1`. |
| `compatibleWithCore01` | `true` for the locked AS data-access and lifecycle recovery contracts and RS `0.1`. `false` for data-access 0.2 and the opt-in development candidate. A row does not grant access or certify full protocol conformance. |
| `descriptor` | The exact public JSON description for this contract, including its selector, role, published endpoint or query base, and refusal/fallback behavior. It contains no credentials or record data. On the AS the advertised entry endpoints can point to the configured Account; the descriptor does not independently verify that external service. |
| `digest` | Lowercase SHA-256 hex of the UTF-8 RFC 8785 canonical JSON of the row's `descriptor` only, recalculated when serving the document. It is not a signature or a digest of the external specification, of the whole metadata response, or of a user's records. |

The AS legacy `authorization_details_types_supported` member is unchanged. The new inventory reflects the actual selection gate: a Core-0.1-only profile excludes data-access 0.2 and the candidate even if the candidate is advertised in the legacy field when both flags are set. Unrecognized or disabled AS detail types are refused as `invalid_authorization_details`, not remapped to another type. This does not change existing OAuth validation or authorization order.

The RS uses `0.1` when `PDPP-Version` is absent. A malformed field, including a duplicate or list, is `invalid_request`. An unsupported but syntactically valid token is `unsupported_version`; the standard error message lists the supported RS identifiers and does not repeat the supplied value. There is no fallback on a bad token and no selected `PDPP-Version` response header. The usual authentication decision takes precedence.
