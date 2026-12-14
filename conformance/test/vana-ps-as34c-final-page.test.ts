import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { readAs34cFinalOwnerPage } from "../src/vana-ps-as34c-final-page.ts";

const authority = "complete-owner-page-renderer-v1" as const;
const first = "fixture-review-1";
const second = "fixture-review-2";
const row = (kind: string, member: string, text: string, scope = ""): string =>
  `<span data-decl-kind="${kind}" data-decl-member="${member}" lang="en"${scope}>${text}</span>`;
const stream = ' data-decl-stream="journal"';
const field = `${stream} data-decl-field="topic"`;
const rows = (label = "Topic"): string[] => [
  row("source-name", "display.name", "Élan &amp; Fieldnotes"),
  row("stream-label", "streams[journal].display.label", "Journal", stream),
  row("field-label", "streams[journal].fields[topic].display.label", label, field),
  row("preset-label", "presets[recent].display.label", "Recent", stream),
  row("view-label", "views[brief].display.label", "Brief", stream),
  row("meaning", "streams[journal].fields[topic].meaning", "What the note is about.", field),
];
const page = (revision: string, values: readonly string[], count = values.length): string =>
  `<!doctype html><html><body><main data-pdpp-declaration-inventory="complete-v1" data-review-revision="${revision}" data-row-count="${count}">\n${values.join("\n")}\n</main></body></html>`;
const read = (html: string | undefined, observedRevision = first, approval = first) =>
  readAs34cFinalOwnerPage({ html, observedRevision, inventoryAuthority: authority }, approval);

test("AS-34c: capture binds the complete HTML inventory to the exact approved revision", () => {
  const baselineHtml = page(first, rows());
  const variedHtml = page(second, rows("Subject"));
  const baseline = read(baselineHtml);
  const varied = read(variedHtml, second, second);
  assert.ok(baseline);
  assert.ok(varied);
  assert.equal(baseline.provenance, "independent-final-owner-page");
  assert.equal(baseline.complete, true);
  assert.equal(baseline.revision, first);
  assert.equal(baseline.htmlSha256, createHash("sha256").update(baselineHtml, "utf8").digest("hex"));
  assert.equal(varied.htmlSha256, createHash("sha256").update(variedHtml, "utf8").digest("hex"));
  assert.notEqual(baseline.htmlSha256, varied.htmlSha256);
  assert.deepEqual(baseline.values, [
    { kind: "source-name", member: "display.name", text: "Élan & Fieldnotes", tag: "en" },
    { kind: "stream-label", member: "streams[journal].display.label", text: "Journal", tag: "en", stream: "journal" },
    { kind: "field-label", member: "streams[journal].fields[topic].display.label", text: "Topic", tag: "en", stream: "journal", field: "topic" },
    { kind: "preset-label", member: "presets[recent].display.label", text: "Recent", tag: "en", stream: "journal" },
    { kind: "view-label", member: "views[brief].display.label", text: "Brief", tag: "en", stream: "journal" },
    { kind: "meaning", member: "streams[journal].fields[topic].meaning", text: "What the note is about.", tag: "en", stream: "journal", field: "topic" },
  ]);
  assert.deepEqual(varied.values, baseline.values.map((value) => value.kind === "field-label" ? { ...value, text: "Subject" } : value));
});

test("AS-34c: an authored extra value remains in the inventory even without a recognized kind", () => {
  const capture = read(page(first, [...rows(), row("other", "display.extra", "Fictional extra wording")]));
  assert.ok(capture);
  assert.equal(capture.values.length, 7);
  assert.deepEqual(capture.values.at(-1), { kind: "other", member: "display.extra", text: "Fictional extra wording", tag: "en" });
});

test("AS-34c: unrelated, ambiguous, unsupported and absent captures are unobserved", () => {
  const html = page(first, rows());
  assert.equal(read(undefined), null);
  assert.equal(read(html, second, first), null, "the independently captured revision is unrelated");
  assert.equal(read(html, second, second), null, "the HTML marker itself names an unrelated revision");
  assert.equal(readAs34cFinalOwnerPage({ html, observedRevision: first, inventoryAuthority: null }, first), null);
  assert.equal(read(html.replace(' data-pdpp-declaration-inventory="complete-v1"', "")), null);
  assert.equal(read(html.slice(0, -17)), null, "truncated page");
  assert.equal(read(page(first, rows(), 7)), null, "declared inventory is longer than the capture");
  assert.equal(read(page(first, rows(), 5)), null, "an extra marked value cannot be ignored");
  assert.equal(read(page(first, rows().slice(1))), null, "no authored source name");
  assert.equal(read(page(first, [...rows(), row("other", "display.name", "Duplicate locator")])), null);
  assert.equal(read(page(first, [...rows(), '<span data-testid="unmarked">Unattributed text</span>'])), null);
  assert.equal(read(page(first, rows("&unknown;"))), null, "unsupported text serialization");
  assert.equal(read(page(first, rows("<em>not a plain-text sink</em>"))), null);
});
