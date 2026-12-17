import { canonicalJsonBytes } from "../derivatives/e2ee/jcs.js";
import { sha256Hex } from "../pdpp/crypto.js";

type ContractDescriptor = {
  contract: string;
  version: string;
  compatibleWithCore01: boolean;
} & (
  | {
      role: "authorization_server";
      selector: "authorization_details.type";
      purpose: "data_access" | "lifecycle_recovery";
      authorization_endpoint: string;
      pushed_authorization_request_endpoint?: string;
      require_pushed_authorization_requests?: boolean;
      token_endpoint: string;
      unknown_contract_error: "invalid_authorization_details";
      automatically_selects_alternative: false;
    }
  | {
      role: "resource_server";
      selector: "PDPP-Version";
      pdpp_core_query_base: string;
      default_contract: string;
      malformed_selector_error: "invalid_request";
      unknown_contract_error: "unsupported_version";
      automatically_selects_alternative: false;
    }
);

/** Fingerprint the exact public descriptor served with this row, not a remote spec or owner state. */
export function servedContractDescriptor(descriptor: ContractDescriptor) {
  return {
    contract: descriptor.contract,
    version: descriptor.version,
    compatibleWithCore01: descriptor.compatibleWithCore01,
    descriptor,
    digest: sha256Hex(canonicalJsonBytes(descriptor)),
  };
}
