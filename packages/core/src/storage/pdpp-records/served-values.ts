/**
 * Read-time rewrites of reference values in served record `data`
 * (spec-core §4 "Binary data (blob_ref)" and "Cross-stream references").
 */

/**
 * A §4 `resource_ref` shape: an object with a string `source_id`, a string
 * `stream` and a `record_id` member. The `record_id` type is not checked: an
 * invalid one is redacted the same way rather than passed through.
 */
export function isResourceRef(value: unknown): value is {
  source_id: string;
  stream: string;
  record_id: unknown;
} {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    return false;
  const ref = value as Record<string, unknown>;
  return (
    typeof ref.source_id === "string" &&
    typeof ref.stream === "string" &&
    Object.hasOwn(ref, "record_id")
  );
}

/** A §4 `blob_ref`: an object naming a `blob_id`. */
export function isBlobRef(
  value: unknown,
): value is { blob_id: string } & Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as { blob_id?: unknown }).blob_id === "string"
  );
}

/**
 * The `instance_id` to serve a reference with, or `undefined` to serve it
 * redacted (spec-core §4 "Cross-stream references").
 */
export type ResourceRefResolver = (ref: {
  source_id: string;
  stream: string;
  record_id: unknown;
}) => string | undefined;

/**
 * Serve every `resource_ref`, at any depth, in its resolved or redacted form.
 *
 * spec-core §4: the RS serves the resolved form, the reference with
 * `instance_id` added, "only when the target is in the referencing record's
 * source and is authorized under the requesting token". "Otherwise it serves
 * the redacted form, which has exactly `source_id`, `stream`, and
 * `redacted: true`", "wherever a `resource_ref` can appear", and "never drops
 * the field that holds it" (§9 RS item 23). `resolve` makes that decision for
 * one reference; without one, every reference is redacted.
 */
export function serveResourceRefs(
  data: Record<string, unknown>,
  resolve?: ResourceRefResolver,
): Record<string, unknown> {
  // The test applies to values inside `data`, never to `data` itself: a
  // record whose own fields are `source_id`, `stream` and `record_id` is a
  // record, not a reference (§4: a `resource_ref` is a field value).
  let out: Record<string, unknown> | undefined;
  for (const [field, value] of Object.entries(data)) {
    const next = serveValue(value, resolve);
    if (next !== value) (out ??= { ...data })[field] = next;
  }
  return out ?? data;
}

/** Every reference redacted: the form for a reader with no resolver. */
export function redactResourceRefs(
  data: Record<string, unknown>,
): Record<string, unknown> {
  return serveResourceRefs(data);
}

/** Calls `visit` for each `resource_ref` in `data`, at any depth. */
export function forEachResourceRef(
  data: Record<string, unknown>,
  visit: (ref: {
    source_id: string;
    stream: string;
    record_id: unknown;
  }) => void,
): void {
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) {
      value.forEach(walk);
      return;
    }
    if (typeof value !== "object" || value === null) return;
    if (isResourceRef(value)) {
      visit(value);
      return;
    }
    Object.values(value).forEach(walk);
  };
  Object.values(data).forEach(walk);
}

function serveValue(value: unknown, resolve?: ResourceRefResolver): unknown {
  if (Array.isArray(value)) {
    let out: unknown[] | undefined;
    value.forEach((item, index) => {
      const next = serveValue(item, resolve);
      if (next !== item) (out ??= [...value])[index] = next;
    });
    return out ?? value;
  }
  if (typeof value !== "object" || value === null) return value;
  if (isResourceRef(value)) {
    const instanceId = resolve?.(value);
    return instanceId === undefined
      ? { source_id: value.source_id, stream: value.stream, redacted: true }
      : { ...value, instance_id: instanceId };
  }
  let out: Record<string, unknown> | undefined;
  for (const [key, member] of Object.entries(value)) {
    const next = serveValue(member, resolve);
    if (next !== member)
      (out ??= { ...(value as Record<string, unknown>) })[key] = next;
  }
  return out ?? value;
}

/**
 * Add `fetch_url` to every top-level `blob_ref`. "A `blob_id` is unique only
 * within one instance, so the `fetch_url` carries the blob's `instance_id`"
 * (spec-core §4; §8 "Get a blob").
 */
export function withBlobFetchUrls(
  data: Record<string, unknown>,
  instance: string,
  blobBase: string,
): Record<string, unknown> {
  let out: Record<string, unknown> | undefined;
  for (const [field, value] of Object.entries(data)) {
    if (!isBlobRef(value)) continue;
    out ??= { ...data };
    out[field] = {
      ...value,
      fetch_url: `${blobBase}/${encodeURIComponent(value.blob_id)}?instance_id=${encodeURIComponent(instance)}`,
    };
  }
  return out ?? data;
}
