/**
 * Resolution of `resource_ref` targets (spec-core §4 "Cross-stream
 * references"; §9 RS item 23).
 *
 * A producer emits a reference without `instance_id`; a same-source target
 * is in the referring record's instance. The RS serves the resolved form only
 * when that target exists and the requesting token may read it, and the
 * redacted form otherwise. This module decides which; the token-specific
 * check is the caller's `ReferenceAuthorizer`.
 */
import { encodeRecordKey } from "./record-key.js";
import {
  forEachResourceRef,
  type ResourceRefResolver,
} from "./served-values.js";
import type { PdppStoredRecord } from "./types.js";

export interface ResourceRef {
  source_id: string;
  stream: string;
  record_id: unknown;
}

/**
 * True when the requesting token may read `target`, the existing record a
 * reference names in the referring record's instance. The caller checks that
 * `ref.source_id` is that instance's source and every constraint of its
 * token: the client grant's stream, instance, `resources`, time constraint
 * and key-field access, or the owner's subject, source and connection scope.
 */
export type ReferenceAuthorizer = (
  ref: ResourceRef,
  target: PdppStoredRecord,
) => boolean;

/** The live record at `(instance, stream, key)`, or undefined. */
export type ReferenceTargetLookup = (
  instance: string,
  stream: string,
  recordKey: string,
) => PdppStoredRecord | undefined;

/**
 * The canonical key a reference names (spec-core §4 "Compound key
 * encoding"), or undefined when `record_id` is not a non-empty string or a
 * non-empty array of non-empty strings. Such a reference is served redacted.
 */
export function referenceTargetKey(ref: ResourceRef): string | undefined {
  const id = ref.record_id;
  if (typeof id === "string") return id.length > 0 ? id : undefined;
  if (
    Array.isArray(id) &&
    id.length > 0 &&
    id.every((part) => typeof part === "string" && part.length > 0)
  ) {
    return encodeRecordKey(id as string[]);
  }
  return undefined;
}

/** One reference's identity within its referring instance. */
export function referenceIdentity(ref: ResourceRef, key: string): string {
  return JSON.stringify([ref.source_id, ref.stream, key]);
}

/**
 * The stored instance of each reference target in `row` that resolves, by
 * `referenceIdentity`. A reference with no entry is served redacted.
 */
export function resolveReferences(
  row: { instance: string; data: Record<string, unknown> },
  lookup: ReferenceTargetLookup,
  authorizes: ReferenceAuthorizer,
): Map<string, string> {
  const resolved = new Map<string, string>();
  const seen = new Set<string>();
  forEachResourceRef(row.data, (ref) => {
    const key = referenceTargetKey(ref);
    if (key === undefined) return;
    const identity = referenceIdentity(ref, key);
    if (seen.has(identity)) return;
    seen.add(identity);
    const target = lookup(row.instance, ref.stream, key);
    if (target && !target.deleted && authorizes(ref, target)) {
      resolved.set(identity, target.instance);
    }
  });
  return resolved;
}

/**
 * A resolver that serves the targets in `resolved`, each with the
 * `instance_id` its reader sees (`handle`: the client's handle, or the
 * stored id for an owner).
 */
export function servedReferences(
  resolved: ReadonlyMap<string, string>,
  handle: (instance: string) => string = (instance) => instance,
): ResourceRefResolver {
  return (ref) => {
    const key = referenceTargetKey(ref);
    const instance =
      key === undefined ? undefined : resolved.get(referenceIdentity(ref, key));
    return instance === undefined ? undefined : handle(instance);
  };
}

/** True when `data` holds at least one `resource_ref`. */
export function hasResourceRefs(data: Record<string, unknown>): boolean {
  let found = false;
  forEachResourceRef(data, () => {
    found = true;
  });
  return found;
}
