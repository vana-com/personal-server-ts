/**
 * Bounded SourceDeclaration retrieval (§5 declaration acceptance, §10
 * declaration retrieval hygiene).
 *
 * An AS that fetches a client-supplied URL is an SSRF engine unless it is
 * fenced. The rules here are the fence: HTTPS only, no private or loopback or
 * link-local address literals, a bounded redirect chain that is re-checked at
 * every hop, a response size cap, and a timeout. Each redirect is validated
 * again because a public hostname resolving to a public IP can redirect to
 * `http://169.254.169.254/` and a one-shot check at the start would miss it.
 *
 * What this module deliberately does NOT do is decide whether a declaration is
 * *trusted*. That is deployment policy (`DeclarationTrustPolicy`), applied
 * explicitly by the caller, because "we fetched it safely" and "we accept its
 * authority over this source" are different questions.
 */

// The npm alias keeps this dialect separate from legacy validators using Ajv 6.
import { Ajv2020 } from "ajv2020/dist/2020.js";
import { sha256Hex } from "./crypto.js";
import type {
  DeclarationSnapshot,
  DeclaredDisplay,
  DeclaredView,
  DeclaredFieldDisplay,
  SourceKind,
} from "./types.js";
import { MAX_DECLARATION_BYTES } from "./declaration-limits.js";
import {
  isWellFormedLanguageTag,
  validateLanguageMap,
  type LanguageMap,
} from "./language.js";
import { declaredTimeType } from "./time.js";
import { isPrivateAddressError } from "./declaration-fetch-errors.js";

export { MAX_DECLARATION_BYTES };
export const MAX_REDIRECTS = 3;
export const DECLARATION_FETCH_TIMEOUT_MS = 5_000;

export type DeclarationFailureCode =
  | "insecure_scheme"
  | "private_address"
  | "too_many_redirects"
  | "too_large"
  | "fetch_failed"
  | "invalid_document"
  | "digest_mismatch"
  | "source_id_mismatch"
  | "untrusted_source"
  | "declaration_equivocation"
  | "unsupported_version";

export interface DeclarationFailure {
  code: DeclarationFailureCode;
  message: string;
}

export type DeclarationResult =
  | { ok: true; snapshot: DeclarationSnapshot }
  | { ok: false; failure: DeclarationFailure };

/**
 * Explicit deployment trust policy. §1 of the delivery scope requires the AS to
 * apply an *explicit* policy rather than trusting whatever it can reach.
 */
export interface DeclarationTrustPolicy {
  /**
   * Hosts whose declarations this deployment accepts. An empty list with
   * `allowAnyHttpsHost: false` accepts nothing, which is the safe default for
   * a deployment that has not configured trust yet.
   */
  trustedHosts?: string[];
  /** Opt in to accepting any HTTPS-reachable declaration host. */
  allowAnyHttpsHost?: boolean;
  /**
   * Permit plain HTTP and private addresses. Test and loopback-development
   * only — never in a deployment reachable from a network.
   */
  allowInsecureForTesting?: boolean;
}

/**
 * Private, loopback, link-local, and unique-local ranges. Checked against
 * address *literals* in the URL. A hostname that resolves into these ranges is
 * a DNS-rebinding concern; the literal form is rejected here, and the
 * resolved address is checked and pinned per connection attempt in
 * declaration-pinned-fetch.ts.
 */
function isPrivateAddressLiteral(host: string): boolean {
  // WHATWG URL supplies canonical dotted IPv4 and bracketed IPv6.
  const bracketed = host.startsWith("[") && host.endsWith("]");
  const bare = bracketed ? host.slice(1, -1) : host;

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) {
    const parts = bare.split(".").map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    // 169.254.0.0/16 — link-local, and the cloud metadata endpoint.
    if (a === 169 && b === 254) return true;
    return false;
  }
  if (bracketed) {
    const lower = bare.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    // fc00::/7 unique-local, fe80::/10 link-local.
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("fe8") || lower.startsWith("fe9")) return true;
    if (lower.startsWith("fea") || lower.startsWith("feb")) return true;
    return false;
  }

  // Not a literal. Hostname forms that always mean "this machine".
  const lowerHost = bare.toLowerCase();
  return lowerHost === "localhost" || lowerHost.endsWith(".localhost");
}

/** Validate one URL in the chain. Applied to the origin URL and every hop. */
export function checkDeclarationUrl(
  raw: string,
  policy: DeclarationTrustPolicy,
): DeclarationFailure | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return {
      code: "fetch_failed",
      message: `malformed declaration URL: ${raw}`,
    };
  }

  if (url.protocol !== "https:" && !policy.allowInsecureForTesting) {
    return {
      code: "insecure_scheme",
      message: `declaration URL must use https, got ${url.protocol}`,
    };
  }

  if (
    isPrivateAddressLiteral(url.hostname) &&
    !policy.allowInsecureForTesting
  ) {
    return {
      code: "private_address",
      message: `declaration URL resolves to a private or loopback address: ${url.hostname}`,
    };
  }

  if (!policy.allowAnyHttpsHost) {
    const trusted = policy.trustedHosts ?? [];
    if (!trusted.includes(url.hostname)) {
      return {
        code: "untrusted_source",
        message: `declaration host '${url.hostname}' is not in this deployment's declaration trust policy`,
      };
    }
  }

  return null;
}

/**
 * Project a normative §5 `SourceDeclaration` onto the internal snapshot shape.
 *
 * Returns the document unchanged when it is already in the internal shape, so
 * existing private fixtures keep working — this is a compatibility adapter,
 * not a redefinition of either format.
 *
 * The projection is deliberately narrow:
 *   - `source.id` / `source.kind` → `source_id` / `source_kind`
 *   - `declaration_version`       → `version`
 *   - per stream, `schema.properties` keys → `fields`, and `schema.required`
 *     → `required_fields`
 *
 * Deriving fields from the JSON Schema is the substantive part. The internal
 * model wants a flat allowlist because §6 field selection and §8 projection
 * operate on top-level names; the normative model carries a real schema
 * because a declaration must describe record shape, not just name it. Reading
 * `properties` keys is the honest projection of one onto the other, and
 * `required` is exactly the per-stream consent floor §6 already calls for.
 *
 * Nothing here validates the normative document beyond what the projection
 * needs — the checks that follow do that, and they run on the projected form
 * so one code path enforces both.
 */
/**
 * The source id a declaration document claims, in either shape.
 *
 * A caller that needs the id *before* parsing — a deployment loader keying
 * retention by source, say — would otherwise have to reach into the document
 * itself and pick a field. That is how the boot path came to accept only the
 * internal flat `source_id` and silently skip every normative document, which
 * left the AS unmounted with nothing but a warning to say why.
 *
 * Reading the shape is this module's job, so the question is answered here
 * once. Returns null when neither shape carries a usable id; `parseDeclaration`
 * remains the authority on whether the document is actually valid.
 */
export function declaredSourceId(body: string): string | null {
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return null;
  }
  if (typeof doc !== "object" || doc === null) return null;

  // Normative §5: `source.id`. Internal/flat: `source_id`.
  const nested = (doc as { source?: { id?: unknown } }).source?.id;
  const flat = (doc as { source_id?: unknown }).source_id;
  const id = typeof nested === "string" && nested.length > 0 ? nested : flat;

  return typeof id === "string" && id.length > 0 ? id : null;
}

function normalizeNormativeDeclaration(
  doc: RawDeclarationDocument,
): RawDeclarationDocument {
  const source = (doc as { source?: unknown }).source;
  if (typeof source !== "object" || source === null) return doc;

  const { id, kind } = source as { id?: unknown; kind?: unknown };
  const declarationVersion = (doc as { declaration_version?: unknown })
    .declaration_version;

  const streams = Array.isArray(doc.streams)
    ? doc.streams.map((raw) => {
        const stream = raw as Record<string, unknown>;
        // Already internal-shaped: leave it alone rather than guessing.
        if (Array.isArray(stream.fields)) return stream;

        const schema = stream.schema as
          | { properties?: Record<string, unknown>; required?: unknown }
          | undefined;
        if (!schema || typeof schema !== "object") return stream;

        return {
          ...stream,
          fields: Object.keys(schema.properties ?? {}),
          required_fields: Array.isArray(schema.required)
            ? (schema.required as string[])
            : [],
        };
      })
    : doc.streams;

  return {
    ...doc,
    ...(typeof id === "string" && { source_id: id }),
    ...(typeof kind === "string" && { source_kind: kind }),
    ...(typeof declarationVersion === "string" && {
      version: declarationVersion,
    }),
    streams,
  } as RawDeclarationDocument;
}

/** The dialect §5 fixes for every embedded stream schema. */
const SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema";

/**
 * Meta-validate one embedded stream schema (§5).
 *
 * "If `$schema` is present, it MUST equal
 * `https://json-schema.org/draft/2020-12/schema`. [...] The AS MUST
 * meta-validate each embedded stream schema before accepting the declaration.
 * Embedded `$ref` and `$dynamicRef` values MUST be local fragment references.
 * A declaration MUST NOT make consent interpretation depend on a mutable
 * remote schema."
 *
 * That last sentence is what the reference check is for, and it is the reason
 * a remote `$ref` is a refusal rather than a warning: a schema the AS never
 * fetched and never froze can be changed by a third party after the owner has
 * consented, which rewrites what the consent covers without the declaration
 * changing at all.
 *
 * The walk is recursive because a `$ref` under `properties`, `items`, `$defs`
 * or a combinator is exactly as remote as one at the root; a top-level-only
 * check would be a formality rather than a fence.
 *
 * Returns a human-readable reason, or null when the schema is acceptable.
 */
function metaValidateSchema(schema: unknown): string | null {
  if (typeof schema !== "object" || schema === null || Array.isArray(schema)) {
    return "schema must be a JSON Schema object";
  }

  const dialect = (schema as { $schema?: unknown }).$schema;
  if (dialect !== undefined && dialect !== SCHEMA_DIALECT) {
    return `schema declares $schema '${String(dialect)}', but §5 fixes the dialect at ${SCHEMA_DIALECT}`;
  }

  const remote = findRemoteReference(schema);
  if (remote) return remote;

  // The dialect and reference checks alone accept a schema whose own
  // keywords are ill-typed — `maxProperties: "2"`, a numeric `title` — a
  // shape no consumer can interpret the same way twice. Meta-validate
  // against the draft 2020-12 metaschema itself, which fixes the type of
  // every known keyword, recursively through subschemas. `strict: false`
  // keeps unknown keywords and formats as annotations, matching record
  // validation, so an extension keyword is not a refusal. A fresh instance
  // lets separate declarations reuse the same `$id`.
  const ajv = new Ajv2020({
    allErrors: false,
    strict: false,
    validateFormats: false,
  });
  let valid: boolean;
  try {
    valid = ajv.validateSchema(schema) === true;
  } catch (err) {
    return `schema is not a valid draft 2020-12 schema: ${
      err instanceof Error ? err.message : String(err)
    }`;
  }
  if (!valid) {
    const [error] = ajv.errors ?? [];
    const where = error?.instancePath ? ` at ${error.instancePath}` : "";
    return `schema is not a valid draft 2020-12 schema${where}: ${
      error?.message ?? "does not match the metaschema"
    }`;
  }
  return null;
}

/**
 * The first non-local `$ref`/`$dynamicRef` anywhere in `node`, as a reason.
 *
 * "Local fragment reference" means a value beginning with `#` — a pointer into
 * this same document. Anything else names a document the AS does not hold.
 */
function findRemoteReference(node: unknown): string | null {
  if (Array.isArray(node)) {
    for (const entry of node) {
      const problem = findRemoteReference(entry);
      if (problem) return problem;
    }
    return null;
  }
  if (typeof node !== "object" || node === null) return null;

  for (const keyword of ["$ref", "$dynamicRef"] as const) {
    const value = (node as Record<string, unknown>)[keyword];
    if (typeof value === "string" && !value.startsWith("#")) {
      return `schema resolves ${keyword} '${value}', which is not a local fragment reference`;
    }
  }

  for (const value of Object.values(node as Record<string, unknown>)) {
    const problem = findRemoteReference(value);
    if (problem) return problem;
  }
  return null;
}

/**
 * The registered IANA top-level types. A closed set, unlike the subtypes.
 */
const TOP_LEVEL_MEDIA_TYPES = new Set([
  "application",
  "audio",
  "example",
  "font",
  "haptics",
  "image",
  "message",
  "model",
  "multipart",
  "text",
  "video",
]);

/** RFC 6838 restricted-name grammar for a subtype (or a tree-prefixed one). */
const SUBTYPE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}$/;

/**
 * Is `value` a valid IANA media type (§4.8)?
 *
 * Checked against the GRAMMAR, not a registry snapshot. IANA adds subtypes
 * continuously and without a spec revision, so refusing a well-formed subtype
 * this server has not heard of would reject conforming declarations and turn
 * the check into a registry-freshness test rather than a validity one. The
 * top-level types are a closed set, so that half IS an exact check.
 */
function isValidMediaType(value: string): boolean {
  // Parameters (`; charset=utf-8`) are part of a well-formed value; the
  // type/subtype pair is what the clause constrains.
  const [essence] = value.split(";");
  const parts = essence.trim().split("/");
  if (parts.length !== 2) return false;
  const [type, subtype] = parts;
  return TOP_LEVEL_MEDIA_TYPES.has(type.toLowerCase()) && SUBTYPE.test(subtype);
}

/**
 * The first invalid declared `blob_ref` media type in a stream, as a reason.
 *
 * §4 shows `mime_type` inside a RECORD's `blob_ref`. A declaration describes
 * record shape, so it can pin one in two places and both are checked rather
 * than one being privileged:
 *
 *   - a `blob_fields` member listing blob-bearing fields and their types;
 *   - a `const`/`enum` on a `blob_ref.mime_type` property inside the embedded
 *     schema, which is how a declaration constrains any record field.
 *
 * Neither is mandatory: a stream declaring no blob field is untouched, which
 * is the clause's own applicability condition.
 */
function findInvalidBlobMediaType(
  stream: Record<string, unknown>,
): string | null {
  const blobFields = stream.blob_fields;
  if (Array.isArray(blobFields)) {
    for (const raw of blobFields) {
      if (typeof raw !== "object" || raw === null) continue;
      const { name, mime_type: mimeType } = raw as {
        name?: unknown;
        mime_type?: unknown;
      };
      if (typeof mimeType !== "string" || !isValidMediaType(mimeType)) {
        return `declares blob_ref field '${String(name)}' with mime_type '${String(mimeType)}', which is not a valid IANA media type`;
      }
    }
  }

  return findInvalidSchemaMediaType(stream.schema);
}

/**
 * A `const`/`enum` media type pinned on a `mime_type` property anywhere in the
 * embedded schema, checked wherever it appears.
 */
function findInvalidSchemaMediaType(node: unknown): string | null {
  if (Array.isArray(node)) {
    for (const entry of node) {
      const problem = findInvalidSchemaMediaType(entry);
      if (problem) return problem;
    }
    return null;
  }
  if (typeof node !== "object" || node === null) return null;

  const properties = (node as { properties?: unknown }).properties;
  if (typeof properties === "object" && properties !== null) {
    const pinned = (properties as Record<string, unknown>).mime_type;
    if (typeof pinned === "object" && pinned !== null) {
      const candidates = [
        ...(typeof (pinned as { const?: unknown }).const === "string"
          ? [(pinned as { const: string }).const]
          : []),
        ...(Array.isArray((pinned as { enum?: unknown }).enum)
          ? ((pinned as { enum: unknown[] }).enum.filter(
              (v) => typeof v === "string",
            ) as string[])
          : []),
      ];
      const bad = candidates.find((c) => !isValidMediaType(c));
      if (bad !== undefined) {
        return `pins mime_type '${bad}', which is not a valid IANA media type`;
      }
    }
  }

  for (const value of Object.values(node as Record<string, unknown>)) {
    const problem = findInvalidSchemaMediaType(value);
    if (problem) return problem;
  }
  return null;
}

export function computeDeclarationDigest(body: string): string {
  return sha256Hex(body);
}

interface RawDeclarationDocument {
  source_id?: unknown;
  source_kind?: unknown;
  version?: unknown;
  streams?: unknown;
  views?: unknown;
  selection_presets?: unknown;
  display?: unknown;
}

/**
 * Read a stream's §5 `display` object, keeping only string members.
 *
 * Returns `{ display }` or undefined, so the caller can spread it and let an
 * absent or empty object stay absent. `{ label: "" }` is treated as no label:
 * §5's fallback chain is label → description → stream name, and an empty
 * string would win that race and render nothing where a name belongs.
 */
function readDeclaredDisplay(
  value: unknown,
  defaultLanguage: string | undefined,
): { display: DeclaredDisplay } | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const { label, detail } = value as { label?: unknown; detail?: unknown };
  const labelMap = asLanguageMap(label);
  const detailMap = asLanguageMap(detail);
  // A language map's plain projection is its `default_language` version
  // (spec-core L857 requires that key), so readers that predate language maps
  // keep a string to render. The AS chooses the rendered version itself.
  const labelText = labelMap
    ? defaultVersion(labelMap, defaultLanguage)
    : label;
  const detailText = detailMap
    ? defaultVersion(detailMap, defaultLanguage)
    : detail;
  const fieldDisplay = readDeclaredFieldDisplay(
    (value as { fields?: unknown }).fields,
    defaultLanguage,
  );
  const display: DeclaredDisplay = {
    ...(typeof labelText === "string" &&
      labelText.length > 0 && { label: labelText }),
    ...(typeof detailText === "string" &&
      detailText.length > 0 && { detail: detailText }),
    ...(labelMap && { label_map: labelMap }),
    ...(detailMap && { detail_map: detailMap }),
    ...(fieldDisplay && { fields: fieldDisplay }),
  };
  return Object.keys(display).length > 0 ? { display } : undefined;
}

/**
 * §5 `streams[].display.fields`, projected like `label` / `detail`: each
 * entry's plain member holds the plain string or the default-language version
 * of a map, and the map is kept for the AS's language choice. Key validity is
 * checked in `parseDeclaration`, where the stream's field list is known.
 */
function readDeclaredFieldDisplay(
  value: unknown,
  defaultLanguage: string | undefined,
): Record<string, DeclaredFieldDisplay> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return undefined;
  const out: Record<string, DeclaredFieldDisplay> = {};
  for (const [field, raw] of Object.entries(value as Record<string, unknown>)) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) continue;
    const { label, meaning } = raw as { label?: unknown; meaning?: unknown };
    const labelMap = asLanguageMap(label);
    const meaningMap = asLanguageMap(meaning);
    const labelText = labelMap
      ? defaultVersion(labelMap, defaultLanguage)
      : label;
    const meaningText = meaningMap
      ? defaultVersion(meaningMap, defaultLanguage)
      : meaning;
    const entry: DeclaredFieldDisplay = {
      ...(typeof labelText === "string" &&
        labelText.length > 0 && { label: labelText }),
      ...(labelMap && { label_map: labelMap }),
      ...(typeof meaningText === "string" &&
        meaningText.length > 0 && { meaning: meaningText }),
      ...(meaningMap && { meaning_map: meaningMap }),
    };
    if (Object.keys(entry).length > 0) out[field] = entry;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * §5 `streams[].views`, projected onto `DeclaredView`: the declaration keys
 * each view by `id`, which becomes the view's `name` (a legacy `name` is
 * accepted too). Entries without a usable identifier or field list are
 * dropped rather than kept as views no request could resolve — keeping one
 * would turn a malformed declaration entry into a crash at lookup time.
 * Absence stays absence, like `display`.
 */
function readDeclaredViews(
  value: unknown,
): { views: DeclaredView[] } | undefined {
  if (!Array.isArray(value)) return undefined;
  const views: DeclaredView[] = [];
  for (const raw of value) {
    if (typeof raw !== "object" || raw === null) continue;
    const { id, name, label, fields } = raw as {
      id?: unknown;
      name?: unknown;
      label?: unknown;
      fields?: unknown;
    };
    const viewName =
      typeof id === "string" && id.length > 0
        ? id
        : typeof name === "string" && name.length > 0
          ? name
          : undefined;
    if (viewName === undefined || !Array.isArray(fields)) continue;
    if (!fields.every((f) => typeof f === "string")) continue;
    const retainedLabel =
      typeof label === "string" ? label : asLanguageMap(label);
    views.push({
      name: viewName,
      fields: fields as string[],
      ...(retainedLabel !== undefined && { label: retainedLabel }),
    });
  }
  return views.length > 0 ? { views } : undefined;
}

/** A value that passed `validateDisplayLanguages` as a language map. */
function asLanguageMap(value: unknown): LanguageMap | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as LanguageMap)
    : undefined;
}

/** The map version whose key matches `default_language` without regard to case. */
function defaultVersion(
  map: LanguageMap,
  defaultLanguage: string | undefined,
): string | undefined {
  if (defaultLanguage === undefined) return undefined;
  const key = Object.keys(map).find(
    (k) => k.toLowerCase() === defaultLanguage.toLowerCase(),
  );
  return key === undefined ? undefined : map[key];
}

/**
 * spec-core L834 "Display text languages", enforced at acceptance (AS item 22):
 * "The AS MUST reject a declaration that breaks a structural or language-tag
 * rule in this section."
 *
 * Checks every localizable display value L836 lists — `display.name`,
 * `selection_presets[].label`, `streams[].description`,
 * `streams[].display.label` / `.detail`, each `streams[].display.fields`
 * entry's `label` / `meaning`, and `streams[].views[].label` (plus the
 * internal top-level `views[].label`) — is a plain string or a well-formed
 * language map, that `display.default_language` is a well-formed tag, that it
 * is present when any map is, and that every map has a key matching it
 * without regard to case. Runs on the raw document, before projection.
 */
function validateDisplayLanguages(doc: Record<string, unknown>): string | null {
  const values: Array<[string, unknown]> = [];
  const display = doc.display;
  let defaultLanguage: unknown;
  if (typeof display === "object" && display !== null) {
    const d = display as Record<string, unknown>;
    if (d.name !== undefined) values.push(["display.name", d.name]);
    defaultLanguage = d.default_language;
  }
  if (Array.isArray(doc.selection_presets)) {
    for (const preset of doc.selection_presets as Record<string, unknown>[]) {
      if (preset && preset.label !== undefined)
        values.push([
          `selection_presets[${String(preset.name ?? preset.id)}].label`,
          preset.label,
        ]);
    }
  }
  if (Array.isArray(doc.views)) {
    for (const view of doc.views as Record<string, unknown>[]) {
      if (view && view.label !== undefined)
        values.push([
          `views[${String(view.name ?? view.id)}].label`,
          view.label,
        ]);
    }
  }
  if (Array.isArray(doc.streams)) {
    for (const raw of doc.streams as Record<string, unknown>[]) {
      if (!raw || typeof raw !== "object") continue;
      const name = String(raw.name);
      if (raw.description !== undefined)
        values.push([`streams[${name}].description`, raw.description]);
      const sd = raw.display;
      if (typeof sd === "object" && sd !== null) {
        const sdo = sd as Record<string, unknown>;
        if (sdo.label !== undefined)
          values.push([`streams[${name}].display.label`, sdo.label]);
        if (sdo.detail !== undefined)
          values.push([`streams[${name}].display.detail`, sdo.detail]);
        const fields = sdo.fields;
        if (typeof fields === "object" && fields !== null) {
          for (const [field, entry] of Object.entries(
            fields as Record<string, unknown>,
          )) {
            if (typeof entry !== "object" || entry === null) continue;
            const e = entry as Record<string, unknown>;
            if (e.label !== undefined)
              values.push([
                `streams[${name}].display.fields.${field}.label`,
                e.label,
              ]);
            if (e.meaning !== undefined)
              values.push([
                `streams[${name}].display.fields.${field}.meaning`,
                e.meaning,
              ]);
          }
        }
      }
      if (Array.isArray(raw.views)) {
        for (const view of raw.views as Record<string, unknown>[]) {
          if (view && view.label !== undefined)
            values.push([
              `streams[${name}].views[${String(view.id ?? view.name)}].label`,
              view.label,
            ]);
        }
      }
    }
  }

  if (
    defaultLanguage !== undefined &&
    !isWellFormedLanguageTag(defaultLanguage)
  )
    return `display.default_language '${String(defaultLanguage)}' is not a well-formed BCP 47 language tag`;

  let anyMap = false;
  for (const [path, value] of values) {
    if (typeof value === "string") continue;
    const problem = validateLanguageMap(value);
    if (problem) return `${path}: ${problem}`;
    anyMap = true;
    if (typeof defaultLanguage === "string") {
      const folded = defaultLanguage.toLowerCase();
      if (!Object.keys(value as object).some((k) => k.toLowerCase() === folded))
        return `${path}: language map has no key matching display.default_language '${defaultLanguage}'`;
    }
  }
  if (anyMap && defaultLanguage === undefined)
    return "display.default_language is required when any display value is a language map";
  return null;
}

/**
 * Parse and structurally validate a declaration document.
 *
 * Validates the embedded stream schemas enough that resolution can rely on
 * them: every stream needs a name, a field list, and a primary key, and its
 * `required_fields` must be a subset of its declared fields — otherwise the
 * per-stream consent floor would name fields the schema does not have.
 */
export function parseDeclaration(
  body: string,
  expectedSourceId: string,
  expectedDigest?: string,
): DeclarationResult {
  const digest = computeDeclarationDigest(body);
  if (expectedDigest !== undefined && digest !== expectedDigest) {
    return {
      ok: false,
      failure: {
        code: "digest_mismatch",
        message: "declaration digest does not match the expected value",
      },
    };
  }

  let doc: RawDeclarationDocument;
  try {
    doc = JSON.parse(body) as RawDeclarationDocument;
  } catch {
    return {
      ok: false,
      failure: {
        code: "invalid_document",
        message: "declaration is not valid JSON",
      },
    };
  }

  // Accept the NORMATIVE §5 SourceDeclaration and project it onto this
  // module's internal snapshot shape.
  //
  // PS historically parsed a private shape (`source_id`, `source_kind`,
  // `version`, flat `fields[]`/`required_fields[]`). That shape is not the
  // protocol: the published schema
  // (`https://pdpp.dev/schemas/source-declaration/0.1.0`, `reference-contract`)
  // requires `protocol_version`, nested `source {kind,id}`,
  // `declaration_version`, `publisher`, `display`, and a real JSON-Schema
  // `schema` per stream — and sets `additionalProperties: false`, so the
  // private shape is affirmatively INVALID, not merely different.
  //
  // Normalizing here rather than loosening the checks below keeps the
  // protocol boundary honest: a normative document is validated as normative,
  // and the internal snapshot stays an internal detail. The raw bytes and
  // their digest are untouched — `digest` above is computed over `body`
  // exactly as retrieved, which is the property that proves a producer read
  // the same bytes the owner consented against.
  // AS item 22 / spec-core L857: language maps and `display.default_language`
  // are checked on the document as authored, before projection.
  if (typeof doc === "object" && doc !== null && !Array.isArray(doc)) {
    const languageProblem = validateDisplayLanguages(
      doc as unknown as Record<string, unknown>,
    );
    if (languageProblem) {
      return {
        ok: false,
        failure: { code: "invalid_document", message: languageProblem },
      };
    }
  }
  const rawDisplay = (doc as { display?: unknown } | null)?.display;
  const defaultLanguage =
    typeof rawDisplay === "object" &&
    rawDisplay !== null &&
    typeof (rawDisplay as { default_language?: unknown }).default_language ===
      "string"
      ? (rawDisplay as { default_language: string }).default_language
      : undefined;

  doc = normalizeNormativeDeclaration(doc);

  if (typeof doc.source_id !== "string" || doc.source_id.length === 0) {
    return {
      ok: false,
      failure: {
        code: "invalid_document",
        message: "declaration is missing source_id",
      },
    };
  }

  // The declaration must claim the source we asked about. Without this check a
  // trusted host could serve an authority for a source it does not own.
  if (doc.source_id !== expectedSourceId) {
    return {
      ok: false,
      failure: {
        code: "source_id_mismatch",
        message: `declaration declares source_id '${doc.source_id}' but was retrieved for '${expectedSourceId}'`,
      },
    };
  }

  if (
    doc.source_kind !== "connector" &&
    doc.source_kind !== "provider_native"
  ) {
    return {
      ok: false,
      failure: {
        code: "invalid_document",
        message: "declaration source_kind must be connector or provider_native",
      },
    };
  }

  if (typeof doc.version !== "string" || doc.version.length === 0) {
    return {
      ok: false,
      failure: {
        code: "invalid_document",
        message: "declaration is missing version",
      },
    };
  }

  if (!Array.isArray(doc.streams) || doc.streams.length === 0) {
    return {
      ok: false,
      failure: {
        code: "invalid_document",
        message: "declaration declares no streams",
      },
    };
  }

  // Source-level views are a legacy fallback for any stream without a
  // matching local view. Retain both supported aliases as lookup does.
  const sourceViews: DeclaredView[] = Array.isArray(doc.views)
    ? doc.views.flatMap((raw: unknown) => {
        if (typeof raw !== "object" || raw === null) return [];
        const {
          id: rawId,
          name: rawName,
          fields,
          ...metadata
        } = raw as Record<string, unknown>;
        const id =
          typeof rawId === "string" && rawId.length > 0 ? rawId : undefined;
        const name =
          typeof rawName === "string" && rawName.length > 0 ? rawName : id;
        if (
          !name ||
          !Array.isArray(fields) ||
          !fields.every((field) => typeof field === "string")
        ) {
          return [];
        }
        return [
          {
            ...metadata,
            name,
            ...(id === undefined ? {} : { id }),
            fields: fields as string[],
          },
        ];
      })
    : [];
  const streams = [];
  const seenStreams = new Set<string>();
  for (const raw of doc.streams) {
    const s = raw as Record<string, unknown>;
    if (typeof s.name !== "string" || s.name.length === 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: "a declared stream is missing name",
        },
      };
    }
    if (seenStreams.has(s.name)) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' is declared more than once`,
        },
      };
    }
    seenStreams.add(s.name);

    if (!Array.isArray(s.fields) || s.fields.length === 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' declares no fields`,
        },
      };
    }
    const fields = s.fields as string[];
    const requiredFields = Array.isArray(s.required_fields)
      ? (s.required_fields as string[])
      : [];
    // §7: a grant's required_fields is a set of unique names (StreamGrant
    // table) frozen from this floor. A schema declaration cannot repeat one
    // (meta-validation refuses a non-unique root `required`), but the flat
    // shape carries the floor as a plain list and skips meta-validation, so
    // refuse a repeat here rather than issue a grant the owner approved and
    // no client can use.
    const repeated = requiredFields.filter(
      (f, i) => requiredFields.indexOf(f) !== i,
    );
    if (repeated.length > 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' lists a required field more than once: ${[...new Set(repeated)].join(", ")}`,
        },
      };
    }
    const missing = requiredFields.filter((f) => !fields.includes(f));
    if (missing.length > 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' marks fields required that its schema does not declare: ${missing.join(", ")}`,
        },
      };
    }
    if (!Array.isArray(s.primary_key) || s.primary_key.length === 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' declares no primary_key`,
        },
      };
    }

    // §5 `streams[].schema`: "`primary_key` and `cursor_field` MUST reference
    // fields declared here."
    //
    // Checked against `fields` rather than against `schema.properties`
    // directly, because `fields` IS that projection for a normative document
    // and is what the internal flat shape carries — so one check covers both
    // shapes. Without it a declaration can promise record ordering over a
    // field that does not exist; nothing catches the contradiction until read
    // time, long after the owner consented to the document.
    const undeclaredKey = (s.primary_key as string[]).filter(
      (f) => !fields.includes(f),
    );
    if (undeclaredKey.length > 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' names primary_key fields its schema does not declare: ${undeclaredKey.join(", ")}`,
        },
      };
    }
    if (
      typeof s.cursor_field === "string" &&
      !fields.includes(s.cursor_field)
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' names cursor_field '${s.cursor_field}', which its schema does not declare`,
        },
      };
    }

    // §5 `streams[].consent_time_field`: "MUST reference a field declared in
    // the schema."
    //
    // Its own check, not folded into the one above, because this field is not
    // read ordering — §6 makes its PRESENCE the authoritative signal that a
    // stream is time-range-capable, and it is the field a `time_range` grant
    // is evaluated against. An undeclared one therefore advertises a consent
    // boundary with no column behind it: an owner who approves "the last six
    // months" has that bound applied to nothing.
    //
    // Absence stays legal — §5: "Streams that cannot define a stable
    // `consent_time_field` simply omit it."
    if (
      s.consent_time_field !== undefined &&
      typeof s.consent_time_field !== "string"
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' declares a non-string consent_time_field`,
        },
      };
    }
    if (
      typeof s.consent_time_field === "string" &&
      !fields.includes(s.consent_time_field)
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' names consent_time_field '${s.consent_time_field}', which its schema does not declare`,
        },
      };
    }

    // Naming a declared field is not enough: the field must actually hold
    // dates or date-times, or a `time_range` bound is evaluated against
    // values that cannot be ordered against it. Only checked when a schema
    // is present — the internal flat shape carries a field list and no
    // property definitions to check a format against (cf. the schema
    // meta-validation below).
    if (
      typeof s.consent_time_field === "string" &&
      s.schema !== undefined &&
      declaredTimeType({
        consent_time_field: s.consent_time_field,
        schema: s.schema as Record<string, unknown>,
      }) === undefined
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' names consent_time_field '${s.consent_time_field}', which is not declared as a string with format date or date-time`,
        },
      };
    }

    // §5 `streams[].consent_time_content_may_exceed`: "The AS MUST reject a
    // non-boolean value." (AS item 27.)
    if (
      s.consent_time_content_may_exceed !== undefined &&
      typeof s.consent_time_content_may_exceed !== "boolean"
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' declares a non-boolean consent_time_content_may_exceed`,
        },
      };
    }

    // §5 `display.fields`: "Each key MUST name a top-level field declared in
    // `streams[].schema`, and the AS MUST reject a declaration with any other
    // key." An entry that is not an object has no `label` / `meaning` to read.
    const rawFieldDisplay =
      typeof s.display === "object" && s.display !== null
        ? (s.display as { fields?: unknown }).fields
        : undefined;
    if (rawFieldDisplay !== undefined) {
      if (
        typeof rawFieldDisplay !== "object" ||
        rawFieldDisplay === null ||
        Array.isArray(rawFieldDisplay)
      ) {
        return {
          ok: false,
          failure: {
            code: "invalid_document",
            message: `stream '${s.name}' display.fields is not an object`,
          },
        };
      }
      for (const [key, entry] of Object.entries(
        rawFieldDisplay as Record<string, unknown>,
      )) {
        if (!fields.includes(key))
          return {
            ok: false,
            failure: {
              code: "invalid_document",
              message: `stream '${s.name}' display.fields names '${key}', which its schema does not declare`,
            },
          };
        if (typeof entry !== "object" || entry === null || Array.isArray(entry))
          return {
            ok: false,
            failure: {
              code: "invalid_document",
              message: `stream '${s.name}' display.fields.${key} is not an object`,
            },
          };
      }
    }

    // A view is a named field set composed from fields declared in the
    // stream schema. Refuse a view naming an absent field rather than
    // dropping it silently: admission would build consent and grants around
    // a field that does not exist and hide the publisher's mistake. Checked
    // against `fields` for the same reason as primary_key/cursor_field
    // above — it is the schema-properties projection for a normative
    // document and the flat shape's field list, so one check covers both.
    // Only views readDeclaredViews would keep (usable id/name and a string
    // field list) are checked; unusable entries stay dropped as before.
    // Source-level views are checked once, against the whole source, after
    // this loop: each applies to a stream through the fields that stream
    // declares (expandedRequestFields, stream-declarations.ts).
    const declaredViews = readDeclaredViews(s.views)?.views ?? [];
    for (const view of declaredViews) {
      const undeclared = view.fields.filter((f) => !fields.includes(f));
      if (undeclared.length > 0) {
        return {
          ok: false,
          failure: {
            code: "invalid_document",
            message: `stream '${s.name}' view '${view.name}' names fields its schema does not declare: ${undeclared.join(", ")}`,
          },
        };
      }
    }

    // §5: meta-validate the embedded schema before accepting the declaration.
    // Only when one is present — the internal flat shape carries a field list
    // and no schema, and §5's obligation is about the schema a normative
    // document embeds.
    if (s.schema !== undefined) {
      const schemaProblem = metaValidateSchema(s.schema);
      if (schemaProblem) {
        return {
          ok: false,
          failure: {
            code: "invalid_document",
            message: `stream '${s.name}': ${schemaProblem}`,
          },
        };
      }
    }

    // §4.8: "`mime_type` MUST be a valid IANA media type." The value is what
    // every consumer uses to decide how to interpret fetched bytes, so one no
    // registry defines means each client guesses differently — and the guess
    // is frozen into the document the owner's consent is written against.
    if (s.schema !== null && typeof s.schema === "object") {
      const properties = (s.schema as { properties?: unknown }).properties;
      if (
        properties !== null &&
        typeof properties === "object" &&
        !Array.isArray(properties)
      ) {
        const names = new Set(Object.keys(properties));
        if (
          fields.length !== names.size ||
          new Set(fields).size !== names.size ||
          fields.some((name) => !names.has(name))
        ) {
          return {
            ok: false,
            failure: {
              code: "invalid_document",
              message: `stream '${s.name}' fields do not match schema.properties`,
            },
          };
        }
      }
    }
    const mediaTypeProblem = findInvalidBlobMediaType(s);
    if (mediaTypeProblem) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' ${mediaTypeProblem}`,
        },
      };
    }

    // §5 stream semantics. An unrecognized value is a rejection rather than a
    // silent fallback: coercing an unknown semantics to `mutable_state` would
    // upsert records a declaration may have meant to be immutable.
    if (
      s.semantics !== undefined &&
      s.semantics !== "mutable_state" &&
      s.semantics !== "append_only"
    ) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `stream '${s.name}' declares unsupported semantics '${String(s.semantics)}'`,
        },
      };
    }

    streams.push({
      name: s.name,
      fields,
      required_fields: requiredFields,
      // §5 consent-surface copy. Carried verbatim and kept as two distinct
      // fields: `display` is the consent-surface metadata the AS renders,
      // `description` is explicitly not. Dropping either left the consent
      // surface with nothing but the raw stream name to show the owner.
      //
      // Absence stays absence — an empty `display: {}` would make a renderer
      // print a blank label where it must fall back to the stream name.
      ...(typeof s.description === "string" &&
        s.description.length > 0 && { description: s.description }),
      // L836: a description authored as a language map keeps its
      // default-language version as the plain member, for existing readers.
      ...(asLanguageMap(s.description) && {
        description_map: asLanguageMap(s.description),
        ...(defaultVersion(asLanguageMap(s.description)!, defaultLanguage) !==
          undefined && {
          description: defaultVersion(
            asLanguageMap(s.description)!,
            defaultLanguage,
          ),
        }),
      }),
      ...(readDeclaredDisplay(s.display, defaultLanguage) ?? {}),
      ...(typeof s.semantics === "string" && {
        semantics: s.semantics as "mutable_state" | "append_only",
      }),
      ...(typeof s.consent_time_field === "string" && {
        consent_time_field: s.consent_time_field,
      }),
      ...(typeof s.consent_time_content_may_exceed === "boolean" && {
        consent_time_content_may_exceed: s.consent_time_content_may_exceed,
      }),
      ...(typeof s.cursor_field === "string" && {
        cursor_field: s.cursor_field,
      }),
      primary_key: s.primary_key as string[],
      // Carried verbatim from the normative declaration so §8 metadata can
      // report record shape, selection and query capability, and declared
      // relationships without a second lookup.
      ...(typeof s.schema === "object" && s.schema !== null
        ? { schema: s.schema as Record<string, unknown> }
        : {}),
      ...(typeof s.selection === "object" && s.selection !== null
        ? { selection: s.selection as Record<string, unknown> }
        : {}),
      // §5 `streams[].views`: kept on the stream that declares them.
      // Dropping them left a preset expansion naming such a view refused
      // at review as an undefined view, even though the declaration the
      // owner consented to defines it.
      ...(readDeclaredViews(s.views) ?? {}),
      ...(typeof s.query === "object" &&
      s.query !== null &&
      !Array.isArray(s.query)
        ? { query: s.query as Record<string, unknown> }
        : {}),
      ...(Array.isArray(s.relationships)
        ? { relationships: s.relationships as unknown[] }
        : {}),
    });
  }

  // A source-level view is a legacy fallback that applies to each stream
  // through the fields that stream declares: consent expands it per stream
  // (selection.ts expandedRequestFields) and owner metadata filters it per
  // stream (stream-declarations.ts). A stream lacking some of its fields is
  // therefore not an error, but a view naming a field that no stream of the
  // source declares can never be received, so the declaration is refused
  // rather than letting consent be built around a field that does not exist.
  const sourceFields = new Set(streams.flatMap((stream) => stream.fields));
  for (const view of sourceViews) {
    const undeclared = view.fields.filter((f) => !sourceFields.has(f));
    if (undeclared.length > 0) {
      return {
        ok: false,
        failure: {
          code: "invalid_document",
          message: `view '${view.name}' names fields no stream declares: ${undeclared.join(", ")}`,
        },
      };
    }
  }

  // §6: a preset naming the same stream twice makes the declaration invalid.
  // That is a declaration-acceptance failure, not deferred to issuance.
  const presets = Array.isArray(doc.selection_presets)
    ? (doc.selection_presets as Array<{
        id?: string;
        name?: string;
        streams: Array<{ name: string }>;
      }>)
    : undefined;
  if (presets) {
    for (const preset of presets) {
      const seen = new Set<string>();
      for (const stream of preset.streams ?? []) {
        if (seen.has(stream.name)) {
          return {
            ok: false,
            failure: {
              code: "invalid_document",
              message: `selection preset '${preset.id ?? preset.name}' names stream '${stream.name}' more than once`,
            },
          };
        }
        seen.add(stream.name);
      }
    }
  }

  const rawSourceName = (doc as { display?: { name?: unknown } }).display?.name;
  const sourceNameMap = asLanguageMap(rawSourceName);
  const sourceDisplayName = sourceNameMap
    ? defaultVersion(sourceNameMap, defaultLanguage)
    : rawSourceName;
  const sourceDisplay = {
    ...(typeof sourceDisplayName === "string" &&
      sourceDisplayName.length > 0 && { name: sourceDisplayName }),
    ...(sourceNameMap && { name_map: sourceNameMap }),
    ...(defaultLanguage !== undefined && { default_language: defaultLanguage }),
  };

  return {
    ok: true,
    snapshot: {
      source_id: doc.source_id,
      source_kind: doc.source_kind as SourceKind,
      version: doc.version,
      digest,
      streams,
      // §5 top-level `display.name`. Only carried when it is a non-empty
      // string: a blank name would outrank the source id in the renderer's
      // fallback chain and put an empty heading on the consent surface.
      ...(Object.keys(sourceDisplay).length > 0 && { display: sourceDisplay }),
      ...(Array.isArray(doc.views) && { views: sourceViews }),
      ...(presets && {
        selection_presets: presets as DeclarationSnapshot["selection_presets"],
      }),
    },
  };
}

/**
 * Read a response body, giving up as soon as it exceeds `limit` bytes.
 *
 * Returns null when the cap is passed. The stream is cancelled at that point,
 * so a hostile or misconfigured host cannot make us hold more than the cap in
 * memory however it frames the response. Falls back to a buffered read only
 * when the runtime gives no readable stream, and still checks the size.
 */
async function readCapped(
  response: Response,
  limit: number,
): Promise<string | null> {
  const stream = response.body;
  if (!stream) {
    const buffered = await response.text();
    return new TextEncoder().encode(buffered).byteLength > limit
      ? null
      : buffered;
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes);
}

/** The host supplies the transport; shared PDPP code never opens a connection itself. */
export type DeclarationFetcher = (
  url: string,
  init: { redirect: "manual"; signal: AbortSignal },
) => Promise<Response>;

/**
 * Retrieve one declaration under the bounded rules, then parse and digest it.
 *
 * Redirects are followed manually so each hop can be re-validated. This is the
 * difference between a fence and a formality: `fetch`'s automatic redirect
 * following would validate only the URL we started with.
 */
export async function retrieveDeclaration(
  url: string,
  expectedSourceId: string,
  policy: DeclarationTrustPolicy,
  options: {
    fetcher?: DeclarationFetcher;
    expectedDigest?: string;
  } = {},
): Promise<DeclarationResult> {
  const { fetcher } = options;
  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const problem = checkDeclarationUrl(current, policy);
    if (problem) return { ok: false, failure: problem };
    if (!fetcher) {
      return {
        ok: false,
        failure: {
          code: "fetch_failed",
          message: "Declaration retrieval requires a configured transport",
        },
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(),
      DECLARATION_FETCH_TIMEOUT_MS,
    );

    let response: Response | undefined;
    try {
      response = await fetcher(current, {
        redirect: "manual",
        signal: controller.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) {
          return {
            ok: false,
            failure: {
              code: "fetch_failed",
              message: "redirect response carried no Location header",
            },
          };
        }
        // Resolve relative redirects against the current URL, then re-check.
        current = new URL(location, current).toString();
        continue;
      }

      if (!response.ok) {
        return {
          ok: false,
          failure: {
            code: "fetch_failed",
            message: `declaration retrieval returned HTTP ${response.status}`,
          },
        };
      }

      const declaredLength = response.headers.get("content-length");
      if (declaredLength && Number(declaredLength) > MAX_DECLARATION_BYTES) {
        return {
          ok: false,
          failure: {
            code: "too_large",
            message: `declaration exceeds ${MAX_DECLARATION_BYTES} bytes`,
          },
        };
      }

      // Read incrementally and abort the moment the cap is passed. `text()`
      // would buffer the whole response first, so a host that omits or lies
      // about Content-Length could make us allocate an unbounded body and only
      // then be told it was too large — the cap has to bound the allocation, not
      // just the outcome.
      const body = await readCapped(response, MAX_DECLARATION_BYTES);
      if (body === null) {
        return {
          ok: false,
          failure: {
            code: "too_large",
            message: `declaration exceeds ${MAX_DECLARATION_BYTES} bytes`,
          },
        };
      }

      return parseDeclaration(body, expectedSourceId, options.expectedDigest);
    } catch (err) {
      if (isPrivateAddressError(err)) {
        return {
          ok: false,
          failure: {
            code: "private_address",
            message: err instanceof Error ? err.message : String(err),
          },
        };
      }
      return {
        ok: false,
        failure: {
          code: "fetch_failed",
          message: `declaration retrieval failed: ${err instanceof Error ? err.message : String(err)}`,
        },
      };
    } finally {
      clearTimeout(timer);
      if (response && !response.bodyUsed) {
        void response.body?.cancel().catch(() => undefined);
      }
    }
  }

  return {
    ok: false,
    failure: {
      code: "too_many_redirects",
      message: `declaration retrieval exceeded ${MAX_REDIRECTS} redirects`,
    },
  };
}
