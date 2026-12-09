// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Lane b3: the inputs four conformance cases ask the target for, each read from the run's own launcher declaration,
// target configuration or the server's normal routes. Nothing here answers in place of the product.
//
//   AS-13  temporalSortDeclarations   owner stream metadata of the two temporal fixture streams, read back
//   AS-12  declaredViews              the view the launcher's boot declaration gives `saved_tracks`
//   AS-13c openClientView             this server, which is also the Resource Server that trusts its own issuer
//   S10-2  deployment                 the target configuration's own PICS answer for the deployment's purpose

import type {
  AuthorizationFamily,
  FamilyAdapters,
  SelectionFixture,
  TargetAdapter,
} from "@pdpp/conformance-suite";
import { DECLARATION_SELECTION_FIXTURE as SEEDS, SELECTION_FIXTURE as FIXTURE } from "@pdpp/conformance-suite";
import { requireOwnerToken } from "./vana-ps-owner.ts";

type Json = Record<string, unknown>;
type Fetch = typeof fetch;

const object = (value: unknown): Json | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : undefined;

const formatOf = (metadata: Json, field: string) =>
  object(object(object(metadata.schema)?.properties)?.[field])?.format;

/**
 * The two fixture streams that carry a cursor field distinct from the consent-time field, as the owner's stream
 * metadata declares them (Core 8, owner token: the full current document). Read from the Resource Server after the
 * boot declaration was loaded, never from the review or the grant a case judges. Undefined when either stream's
 * metadata does not show the expected cursor, consent-time field and format, so the case reads Not run rather than
 * judging a declaration this run could not confirm.
 */
export async function temporalSortDeclarations(
  read: (stream: string) => Promise<Json | undefined>
): Promise<NonNullable<SelectionFixture["temporalSortDeclarations"]> | undefined> {
  const declared = [SEEDS.dates, SEEDS.instants];
  const metadata = await Promise.all(declared.map((entry) => read(entry.stream)));
  const rows = declared.map((entry, index) => {
    const row = metadata[index];
    return row !== undefined &&
      row.cursor_field === entry.cursor &&
      row.consent_time_field === entry.consent &&
      formatOf(row, entry.cursor) === entry.format &&
      formatOf(row, entry.consent) === entry.format
      ? { stream: entry.stream, cursor: entry.cursor, consent: entry.consent, format: entry.format }
      : undefined;
  });
  return rows.every((row) => row !== undefined) ? rows : undefined;
}

/** The view the launcher's boot declaration gives `saved_tracks` (scripts/vana-target.sh). The two change together. */
export const VANA_B3_VIEW = { stream: "saved_tracks", view: "title-only", fields: ["id", "title"] } as const;

const DEPLOYMENT_SOURCE_FALLBACK = "https://github.com/vana-com/personal-server-ts/tree/main/conformance";

export interface B3Config {
  readonly baseUrl: string;
  readonly ownerBootstrapToken: string;
  /** The target configuration's PICS `deployment` answer ("test" or "production"); absent when the file gives none. */
  readonly deployment?: unknown;
  /** Where the deployment claim is documented, an https URL. */
  readonly deploymentSource?: string;
  readonly http?: Fetch;
}

/** Adapter members for AS-12: the view the kit declared, as its own record and never read back from the server. */
export function vanaB3Adapter(): Pick<TargetAdapter, "declaredViews"> {
  return {
    declaredViews: () =>
      Promise.resolve([{ stream: VANA_B3_VIEW.stream, view: VANA_B3_VIEW.view, fields: [...VANA_B3_VIEW.fields] }]),
  };
}

/** Authorization-family members for AS-13c and S10-grant-integrity-2. */
export function vanaB3Authorization(config: B3Config): Partial<AuthorizationFamily> {
  const http = config.http ?? fetch;
  const purpose = config.deployment === "test" || config.deployment === "production" ? config.deployment : undefined;
  return {
    ...(purpose
      ? { deployment: { purpose, source: config.deploymentSource ?? DEPLOYMENT_SOURCE_FALLBACK } }
      : {}),
    // One process serves the authorization server and the resource server, so the Resource Server that trusts the
    // issuer is this server. The owner's token for the fixture source reads its owner stream metadata.
    openClientView: async () => ({
      queryBase: `${config.baseUrl}/v1`,
      ownerToken: await requireOwnerToken(config.baseUrl, config.ownerBootstrapToken, FIXTURE.source, http),
      view: "summary",
      close: () => Promise.resolve(),
    }),
  };
}

/** Lay the lane's authorization members over a families object, leaving every other member as it was. */
export function withB3Authorization(families: Partial<FamilyAdapters>, extra: Partial<AuthorizationFamily>) {
  return families.authorization ? { ...families, authorization: { ...families.authorization, ...extra } } : families;
}
