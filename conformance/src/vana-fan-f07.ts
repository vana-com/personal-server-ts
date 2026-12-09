// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Slice f07: client grants for the same-source reference case (RS-23 client-resource-ref-resolves-or-redacts-in-place).
//
// The base reference fixture holds a referring record and its target in one connection. This adds two ordinary client
// grants over that connection, both issued through the real authorization journey:
//   - `allowed`: the referring stream (`id`, `ref`) and the target stream (`id`), so the grant can read the target.
//   - one `restricted` leg, constraint "stream": the referring stream only, so the grant cannot read the target.
// The case then reads the referring record under each grant and compares the served `ref` with what Core section 4
// requires. Nothing here answers for the product: the served value is whatever the product returns. A step the product
// refuses leaves the base fixture unchanged and the case stays Not run.

import type { ResourceReferenceFixture } from "@pdpp/conformance-suite";
import { VANA_SEED_TARGET_STREAM } from "./vana-ps-seed-fixtures.ts";
import type { VanaSeedKit } from "./vana-ps-seed-fixtures.ts";

export function withClientReferenceLegs(
  kit: VanaSeedKit,
  base: () => Promise<ResourceReferenceFixture | null>
): () => Promise<ResourceReferenceFixture | null> {
  return async () => {
    const fixture = await base();
    const lookup = fixture?.ownerLookup;
    if (!(fixture && lookup)) {
      return fixture;
    }
    const owner = await kit.sourceOwner();
    if (!owner) {
      return fixture;
    }
    const instance = { id: lookup.targetInstanceId, scoped: lookup.allowed.accessToken };
    const both = await kit.issueClient(owner, [instance], ["id", "ref"], [{ name: VANA_SEED_TARGET_STREAM, fields: ["id"] }]);
    const referringOnly = await kit.issueClient(owner, [instance], ["id", "ref"]);
    const bothHandle = both?.handleOf.get(instance.id);
    const onlyHandle = referringOnly?.handleOf.get(instance.id);
    if (!(both && referringOnly && bothHandle && onlyHandle)) {
      return fixture;
    }
    return {
      ...fixture,
      allowed: { grant: kit.issued(both), referringInstanceId: bothHandle },
      restricted: [{ grant: kit.issued(referringOnly), referringInstanceId: onlyHandle, constraint: "stream" }],
      // The client's handle for the instance that holds the target, as the case reads the target under `allowed`.
      target: { ...fixture.target, instanceId: bothHandle },
    };
  };
}
