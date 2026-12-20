import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// Source-wiring test in the kit-test style (see kit-hosted-identity-fresh-1220.test.ts):
// AS-50b reads the refusal code where the product puts it — a nested { error: { code } }
// body (the shape the signed run's errorCodeOf read), the redirect's error parameter, or
// the owner page's JSON — instead of only a string `error` member.
const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

test("AS-50b refusal codes are read from nested bodies, redirect error, and owner-page JSON", () => {
  const productAnswer = read("../_suite/src/harness/product-answer.ts");
  assert.match(productAnswer, /export function refusalBodyOfPageText\(/);
  assert.match(productAnswer, /const code = registeredCode\(body\);/);

  const journey = read("../_suite/src/harness/journey/authorization-journey.ts");
  assert.match(journey, /return refusalBodyOfPageText\(text\) \?\? \(await this\.noticeShown\(page\)\);/);

  const admission = read("../_suite/src/tests/authorization-family-admission.ts");
  // denialReason: callback error, then nested/string body code, then the redirect's error parameter.
  assert.match(admission, /return reply\?\.get\("error"\) \?\? registeredCode\(body\) \?\?/);
  assert.match(admission, /searchParams\.get\("error"\)/);
  // The owner-step evidence records where the redirect went and what it carried (names only).
  assert.match(admission, /redirect \$\{where\.pathname\} with/);
});
