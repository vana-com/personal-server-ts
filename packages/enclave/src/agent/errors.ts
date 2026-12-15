const BAD_REQUEST = 400;
const CONFLICT = 409;
const UNPROCESSABLE_CONTENT = 422;

export class AgentError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class OwnerMismatch extends AgentError {
  constructor() {
    super(
      "Owner does not match the delivery signature",
      UNPROCESSABLE_CONTENT,
      "OWNER_MISMATCH",
    );
  }
}

/** A v2 capsule that does not open, or does not hold the owner's master-key signature. */
export class CapsuleInvalid extends AgentError {
  constructor() {
    super(
      "Capsule does not hold the owner's master-key signature",
      BAD_REQUEST,
      "CAPSULE_INVALID",
    );
  }
}

export class EpochRetired extends AgentError {
  constructor() {
    super("Requested epoch is retired", CONFLICT, "EPOCH_RETIRED");
  }
}

export class StaleDelivery extends AgentError {
  constructor() {
    super("Delivery timestamp is stale", BAD_REQUEST, "STALE_DELIVERY");
  }
}

export class DeliveryInvalid extends AgentError {
  constructor() {
    super("Delivery is invalid", BAD_REQUEST, "DELIVERY_INVALID");
  }
}

export class EnclaveAddressMismatch extends AgentError {
  constructor() {
    super(
      "Enclave address does not match",
      UNPROCESSABLE_CONTENT,
      "ENCLAVE_MISMATCH",
    );
  }
}

export class EnvelopeVersionMismatch extends AgentError {
  constructor() {
    super(
      "Delivery version does not match the submitted envelopeVersion",
      BAD_REQUEST,
      "ENVELOPE_VERSION_MISMATCH",
    );
  }
}
