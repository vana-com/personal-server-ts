// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Duties whose Core condition is a separated deployment (an authorization server and a resource server running
// apart). The Vana Personal Server offers one deployment only, co-located: the same process mounts both halves, and
// the resource server resolves every token through a local equivalent. The program ruled that duties of a separated
// resource server are Not applicable to Vana, the way OpenID and Inferno pick tests from the configuration a product
// declares. The ruling has two conditions, and this file keeps both:
//   (a) "co-located only" is a stated answer: the worksheet (conformance/vana-personal-server.target.json, `pics`
//       topology "co-located" and item `separated-topology` No), with the product source below.
//   (b) Each entry below names a record whose own Core condition is the separation. A duty Core imposes whatever the
//       deployment shape is NOT declared here: it stays in and is judged on the co-located server.
//
// Not declared, and why (each is judged on the co-located server):
//   8.3-11, RS-3b       "A co-located RS" / a co-located deployment: the condition is true for Vana.
//   8.L2006a, 8.3-3..6  The AS's introspection answer: unconditional, whatever the shape.
//   8.3-12..16, RS-24b, RS-30a/b, RS-4, 7-1387-5, 7-1469-1, 8.4-4a/b, 8.L2028b
//                       Unconditional. The suite cases that decide some of them need a separated fixture; that is a
//                       suite-side change, not a reason to excuse the duty (see the lane report).
//   8.L1959c, 8.L1960a/b, 7.7-2, 7.4-6
//                       The condition is a token kind, a grant or a subject, never the deployment shape.
//
// A declaration fills only a record no case observed (suite declared-outcomes.ts); an observed outcome stands.

import type { DeclaredInapplicability } from "@pdpp/conformance-suite";

type Evidence = DeclaredInapplicability["evidence"];

const PS = "personal-server-ts (fe4271e1a)";

/** Evidence that Vana is co-located only: the worksheet's own answer and the product source it rests on. */
const COLOCATED_ONLY = (coreLine: number, condition: string): Evidence => [
  {
    source: `PDPP Core spec-core.md:${coreLine}`,
    observation: `The condition "${condition}" names a deployment whose authorization server and resource server run apart; the duty does not arise for a co-located deployment, which Core lets use a local equivalent (spec-core.md:1991, 2006-2008, 2730).`,
  },
  {
    source: "conformance/vana-personal-server.target.json (pics: topology, separated-topology)",
    observation:
      "The published worksheet answers topology `co-located` and `separated-topology` No (source: topology); the adapter flag `capabilities.separatedDeployment` is false. Vana offers a co-located deployment only.",
  },
  {
    source: `${PS} packages/server/src/bootstrap.ts:1814-1820, packages/server/src/pdpp/records-bootstrap.ts:611`,
    observation:
      "The real boot mounts the resource server only alongside a mounted authorization server, \"so a real boot yields both halves over ONE token authority\" (bootstrap.ts:1814-1820), and the resource server's authorization is coLocatedAuthorizationService(pdppAuth) (records-bootstrap.ts:611). No configuration reaches a resource server that resolves tokens at a separate authorization server.",
  },
  {
    source: `${PS} packages/server/src/pdpp/replica-authorization.ts:187, scripts/pdpp-replica-consent-live-journey.ts:196`,
    observation:
      "createReplicaAuthorizationService, the separated-resource-server path, is called only by replica-authorization.test.ts and by scripts/pdpp-replica-consent-live-journey.ts:196, a script whose first line says it is dev-only (\"Dev-only single-issuer consent\"). The server boot (bootstrap.ts) does not call it, so no served deployment offers it: code that is present and unwired from the boot is not an offered feature.",
  },
];

const ROW = (recordId: string, coreLine: number, condition: string): DeclaredInapplicability => ({
  recordId,
  condition: { coreLine, condition },
  evidence: COLOCATED_ONLY(coreLine, condition),
});

const SEPARATED_DEPLOYMENTS = "For separated AS/RS deployments";

/** The conditions below are the record's own, word for word; the suite refuses a declaration that differs. */
export const vanaTopologyInapplicable: readonly DeclaredInapplicability[] = [
  ROW("8.3-1", 1991, SEPARATED_DEPLOYMENTS),
  ROW("8.L2006b", 1991, SEPARATED_DEPLOYMENTS),
  ROW("8.L2006c", 1991, SEPARATED_DEPLOYMENTS),
  ROW("8.3-10", 1991, SEPARATED_DEPLOYMENTS),
  ROW("8.3-17a", 2014, "A separated RS"),
  ROW("8.3-17b", 2014, "A separated RS"),
  ROW("AS-18a", 2534, "For a separated AS and RS"),
  ROW("RS-3a", 2581, "In a separated deployment"),
  ROW("RS-24a", 2603, "In a separated deployment"),
  ROW("S10-token-security-1", 2730, SEPARATED_DEPLOYMENTS),
  ROW("S10-token-security-2", 2730, SEPARATED_DEPLOYMENTS),
];
