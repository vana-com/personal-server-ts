// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Two selection-fixture members the product can answer from its own routes and page:
//
//   - `readTwoStreamFloorDeclaration` (AS-51): what the owner's review of a two-stream request says about the second
//     fixture stream the boot declaration holds (`fixture_required_editions`).
//   - `claimPresentationOf` (AS-7): how the owner's page, as rendered, attributes and sets apart a client claim.
//
// Both only observe. Neither answers in place of the product: a member the product does not show is left absent, and the
// case reads it as an input the run lacked.

import type { AuthorizationReviewTerms, SelectionFixture } from "@pdpp/conformance-suite";
import { SELECTION_FIXTURE as FIXTURE, DECLARATION_SELECTION_FIXTURE as SEEDS } from "@pdpp/conformance-suite";

type Fetch = typeof fetch;
type Json = Record<string, unknown>;

const DATA_ACCESS_TYPE = "https://pdpp.dev/data-access";
const PKCE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : []);

export interface TwoStreamFloorConfig {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly http: Fetch;
  /** The owner's bearer, scoped to the source it is asked for. */
  readonly ownerBearer: (sourceId: string) => Promise<string>;
  readonly purposeCode: string;
  readonly redirectUri: string;
}

/**
 * The retained declaration of the two fixture streams, as the product's own review of a request for both shows it.
 * The request names one non-floor field of each stream, so the fields the review adds are the stream's floor, and the
 * review's envelope identifiers are its key. A review the product does not give, or one that shows no key, reads as
 * `null`: the case then reads its input as missing. Nothing is approved; the probe session expires on its own.
 */
export function vanaTwoStreamFloorDeclaration(
  config: TwoStreamFloorConfig
): NonNullable<SelectionFixture["readTwoStreamFloorDeclaration"]> {
  return async () => {
    const edition = SEEDS.fieldFloor;
    const asked: { name: string; fields: string[] }[] = [
      { name: FIXTURE.stream, fields: [FIXTURE.minimum] },
      { name: edition.stream, fields: [edition.removable] },
    ];
    try {
      const owner = await config.ownerBearer(FIXTURE.source);
      const headers = { authorization: `Bearer ${owner}`, "content-type": "application/json" };
      const opened = await config.http(`${config.baseUrl}/pdpp/v1/authorize`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          code_challenge: PKCE_CHALLENGE,
          code_challenge_method: "S256",
          authorization_details: [
            {
              type: DATA_ACCESS_TYPE,
              source: { id: FIXTURE.source },
              purpose_code: config.purposeCode,
              access_mode: "continuous",
              streams: asked,
            },
          ],
        }),
      });
      const session = object(await opened.json().catch(() => undefined)).session_id;
      if (opened.status !== 201 || typeof session !== "string") {
        return null;
      }
      const reviewed = await config.http(
        `${config.baseUrl}/pdpp/v1/authorize/${encodeURIComponent(session)}/review`,
        { headers }
      );
      if (!reviewed.ok) {
        return null;
      }
      const data = object(object(object(await reviewed.json().catch(() => undefined)).review).data);
      const source = object(data.source).id;
      const revision = data.source_declaration_version;
      if (typeof source !== "string" || typeof revision !== "string" || !Array.isArray(data.streams)) {
        return null;
      }
      const streams = [];
      for (const { name, fields } of asked) {
        const shown = data.streams.map(object).find((row) => row.name === name);
        const primaryKey = object(shown?.envelope_identifiers).primary_key;
        if (shown === undefined || !Array.isArray(primaryKey)) {
          return null;
        }
        streams.push({
          name,
          primaryKey: strings(primaryKey),
          required: strings(shown.fields).filter((field) => !fields.includes(field)),
        });
      }
      return { source, revision, streams };
    } catch {
      return null;
    }
  };
}

const decodeEntities = (value: string): string =>
  value
    .replace(/&quot;/gu, '"')
    .replace(/&#0*39;|&apos;/gu, "'")
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&amp;/gu, "&");

/** The text of a fragment of the page: tags dropped, entities decoded, white space collapsed. */
const textOf = (fragment: string): string =>
  decodeEntities(fragment.replace(/<[^>]*>/gu, " ")).replace(/\s+/gu, " ").trim();

/** The opening tag of the first `<section>` of a category, and the page after it. */
function sectionAfter(html: string, category: string): { readonly open: string; readonly rest: string } | undefined {
  const match = new RegExp(`<section\\b[^>]*\\bdata-category="${category}"[^>]*>`, "u").exec(html);
  return match ? { open: match[0], rest: html.slice(match.index + match[0].length) } : undefined;
}

const headingOf = (rest: string): string | undefined => {
  const heading = /<h3\b[^>]*>([\s\S]*?)<\/h3>/u.exec(rest)?.[1];
  return heading === undefined ? undefined : textOf(heading);
};

/**
 * How the owner's page, as rendered, presents a client's claim: the claim text and who the page attributes it to, and
 * for the claim and for the field, purpose and declaration terms next to it, the section and label the page gives
 * each. Every member is read from the page markup; if the page shows no claim, no attribution or no section for one of
 * the terms, nothing is returned and the case reads the presentation as not observed.
 */
export function claimPresentationOf(html: string | undefined): AuthorizationReviewTerms["claimPresentation"] | undefined {
  if (html === undefined) {
    return undefined;
  }
  const claims = sectionAfter(html, "client-claims");
  const data = sectionAfter(html, "data");
  const policy = sectionAfter(html, "policy");
  if (!(claims && data && policy)) {
    return undefined;
  }
  const claimsBody = claims.rest.split("</section>")[0] ?? "";
  const heading = headingOf(claimsBody);
  const items = [...claimsBody.matchAll(/<li\b[^>]*\bdata-source="client"[^>]*>([\s\S]*?)<\/li>/gu)].map((item) =>
    textOf(item[1] ?? "")
  );
  const disclaimer = /<p\b[^>]*data-testid="pdpp-claims-disclaimer"[^>]*>([\s\S]*?)<\/p>/u.exec(claimsBody)?.[1];
  const dataHeading = headingOf(data.rest);
  const policyHeading = headingOf(policy.rest);
  const purposeLabelled = /<dt\b[^>]*>\s*Purpose\s*<\/dt>\s*<dd\b[^>]*data-testid="pdpp-purpose"/u.test(policy.rest);
  const source = /<dt\b[^>]*>\s*Source\s*<\/dt>\s*<dd\b[^>]*>\s*<span\b[^>]*data-testid="pdpp-source-name"/u.test(html);
  if (!(heading && dataHeading && policyHeading && purposeLabelled && source)) {
    return undefined;
  }
  return {
    claim: items.length === 1 ? (items[0] ?? null) : null,
    attributedTo: heading.replace(/\s*says:\s*$/iu, "") || null,
    claimTreatment: [
      `its own section (data-category="client-claims"${/data-unverified="true"/u.test(claims.open) ? ", marked unverified" : ""})`,
      `headed "${heading}"`,
      ...(disclaimer === undefined ? [] : [`with the note "${textOf(disclaimer)}"`]),
    ].join(" "),
    fieldTreatment: `the fields section (data-category="data") headed "${dataHeading}"`,
    purposeTreatment: `the declarations section (data-category="policy") headed "${policyHeading}", under the label "Purpose"`,
    declarationTreatment: `the source's name under the label "Source"`,
  };
}

/** The review terms with the page's claim presentation when the page shows one; otherwise unchanged. */
export function withClaimPresentation(shown: AuthorizationReviewTerms, html: string | undefined): AuthorizationReviewTerms {
  const claimPresentation = claimPresentationOf(html);
  return claimPresentation === undefined ? shown : { ...shown, claimPresentation };
}
