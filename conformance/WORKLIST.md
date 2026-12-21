# Vana worklist: what to fix after the conformance run

Run on 2026-12-20: PDPP suite `4824ab8decfe714c1b7f06896aaeb69110580346`, Personal Server product `sha256:8430afea23361f513589309507abae8f32bfcb8c23143fa07117c01f3d17b665`, Vana Account `af6dbe21e2ac9a0cd82bb3af35ebd34259b8b3d7`. The suite ran 32 parts and joined them; see [run.json](reports/run.json), [assessment.json](reports/assessment.json) and [assessment.md](reports/assessment.md). The JSON gives the final verdict for each record. The Markdown also shows individual cases, so a passing case does not override a failed record.

PDPP has no reference implementation. A Fail is a result about this product at these pins, not about PDPP.

## Counts

| Pass | Warning | Fail | Error | Inconclusive | Not run | Not applicable | Total |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 745 | 0 | 18 | 6 | 14 | 243 | 504 | 1530 |

Run exit: 1. Error and Inconclusive are not product Fails. A screened statement is an attestation, not a Pass.

## Personal Server

- **Fail: RS-14, 8.L2109a, 8.12-7.** Owner stream metadata must expose the full current schema and capabilities. The deciding evidence says the response “omitted, changed or added query, view or relationship capabilities relative to the independent current seed.” Compare the owner response to that seed and make its metadata match the declared capabilities. The report does not identify which capability differs.

## Vana Account

- **Fail: AS-7a.** Consent must display requester identity and client-authored claims separately from declaration text. The page check says “consent page without the client-supplied remote logo: observed true, expected false.” Compare the captured consent page with the check's expected display before changing the logo behavior. The report does not establish that a remote asset was fetched.

## Conformance adapter

- **Error: 4.4-11.** An expired sync token should produce `410 cursor_expired`. The store-copy setup says the health address “still answers: the server is up.” Fix stop confirmation before copying the store, then rerun.
- **Error: RS-20b.** Preserve unexpired sync visibility or return `410 cursor_expired` when history is lost. The store-copy setup reports “the run could not stop.” Fix the same launcher stop step before judging the result.
- **Error: 8.4-4b.** The resource server must reject reads outside the token's subject scope. `openOtherOwnerServer` failed during setup: “a second instance is already running; end it first.” End the previous fixture instance before opening the next one, then rerun the case.

## PDPP suite

- **Error: 7.23-16b.** Fail closed until authoritative history is recovered. “The harness could not decode or complete this probe.” Complete or fix the probe before judging the product.
- **Error: 7.23-8.** A restore must not restart the original result lifetime. The case “restores a path [the deployment] does not detect.” Match the test to a declared detected restore path, or report the missing fixture.
- **Error: S10-token-security-5.** Do not use an introspection result after its lifetime. “Its deciding evidence was supplied by the kit,” not captured from the product. Decide the case from a captured product response; the existing evidence is not a Pass.

## Needs a look

These are the remaining failures and inconclusive results. The evidence points to an authorization outcome, but does not say which component produced the mismatch.

### Fail

- **AS-51a, AS-51b.** Freeze the schema-required field floor and carry it through review, grant issuance and introspection. The resource-server-visible grant's floor was “absent”; the related row says a review, consent or enforcement result “omitted or modified” it. Compare the retained declaration, reviewed floor and issued and introspected grants; fix the first divergence.
- **AS-3a, AS-3b.** Issue a Section 7 grant that resolves the authenticated selection. “Not met: the grant resolves the requested selection.” Trace the review-to-grant handoff to the first difference. This evidence does not establish that the grant escaped the authenticated exchange.
- **6.16-10, 6.16-12, AS-31a.** Preserve the authorized purpose and retention terms from request through review and grant. The grant “carries a purpose other than the requested one” and “omits or changes the requested retention.” Compare the current request, review and grant; keep the authorized terms through issuance.
- **AS-29d.** Use a globally resolvable subject ID only when the owner chooses to disclose it to that client. “With no owner choice to disclose it, two clients received the same subject.id.” Check identifier choice and how it is applied to the client-visible grant.
- **5.8-2.** A view may only include fields in the retained declaration schema. The recorded check is that “a view exceeding the schema is refused rather than resolved.” Inspect the deciding response and fixture before changing view validation; the public result does not name the unexpected field.
- **5.8-4.** Treat an unknown view URI as opaque. The deciding check says it is “refused as undefined, never parsed or matched against a similar known view.” Inspect the deciding response to establish which part of that check failed.
- **6.12-7, 6.12-8, 6.12-12, 6.12-13.** Ineligibility is not malformed input. A required unavailable stream denies the detail; an optional unavailable stream is omitted without disclosing private ineligibility. The deciding check says “its required detail is denied and a successful optional result omits it.” Compare the required and optional responses to see which arm failed; the published detail does not distinguish them.

### Inconclusive

- **AS-27c.** Public-validation errors apply only to public invalidity. The valid control “did not establish a terminal answer” after HTTP 307. Capture its terminal result and rerun.
- **P5-3.** Revoking an access token covered by a family ends that token only. The case lacks “a decoded inactive decision for the revoked access token.” Capture that decision and rerun.
- **P5-4.** Revoking an access token outside a family ends its grants in the tested variant. The case lacks “a decoded inactive decision for the revoked single-use access token.” Capture that decision and rerun.
- **6.14-1.** Compute the field ceiling before minimum checks. A minimum outside the ceiling returned an HTTP 400 that was neither the expected refusal nor owner interaction. Capture the typed outcome and rerun.
- **6.15-16.** Separate minimum validation from whether the owner's selection satisfies it. The undeclared or outside-ceiling field returned an unclassified HTTP 400. Capture the typed outcome and rerun.
- **6.15-2.** Reject invalid minimum objects and fields outside the ceiling. The outside-ceiling field returned an unclassified HTTP 400. Capture the typed outcome and rerun.
- **6.15-3.** Minimum fields must be declared top-level names. The undeclared field returned an unclassified HTTP 400. Capture the typed outcome and rerun.
- **6.15-7.** Time bounds must match the declared time field's type. Date-time bounds on a date field returned an unclassified HTTP 400. Capture the typed outcome and rerun.
- **6.15-9.** Reject a minimum time window when the stream has no consent time field. That fixture returned an unclassified HTTP 400. Capture the typed outcome and rerun.
- **7.2-3.** Freeze the required field floor at issuance. Owner approval returned HTTP 502, “which is not a decision.” Capture a terminal approval result before judging issuance.
- **4.6-8.** Reject a noncanonical resource identifier. Owner approval returned HTTP 502, “which is not a decision.” Rerun with a working approval path.
- **6.11-4.** The field wildcard must be the only field. The valid control had “no terminal authorization answer after the owner approved (HTTP 502).” Get a terminal control result and rerun.
- **6.11-5.** Reject a resource with more than one instance ID for the stream. The valid control had “no terminal authorization answer after the owner approved (HTTP 502).” Get a terminal control result and rerun.
- **7.2-4.** Keep the required field floor unchanged on refresh. Owner approval returned HTTP 502, “which is not a decision.” Finish approval before judging refresh.

## Not run: what is missing

| Reason family | Records | What to do |
| --- | ---: | --- |
| Missing control (`control:`) | 82 | Check the named adapter binding and confirm the product offers it. The largest groups are representative sessions (13), provider action (10), declaration fetch (10) and the kit owner-token control (9). Do not count an unoffered product action as an adapter bug. |
| Missing fixture (`fixture:`) | 71 | Supply the deciding fixture, starting with an approved authorization code (7), an authorization callback (5), and accepted pushed requests and evidence-type inventories (4 each). Check the named prerequisite before attributing a product defect. |
| Missing input (`input:`) | 52 | Supply the missing evidence or review. The largest groups name a statement list (26) and owner temporal-explanation review (6). Check the screened slots before requesting statements again; the underlying Not run verdict does not become a Pass. |
| Product refused setup (`product-answered:`) | 35 | Trace the refused setup response first, especially grant issuance (29) and review reads (5); one refusal was on request setup. Fix or route each refusal to the owning component, then rerun the blocked case. These are not 35 conformance Fails. |
| Rerun needed (`rerun`) | 3 | Use the record's named control in the assessment and capture a deciding response. |

### Account / suite 83d9380 follow-up

These are the disposition of the requested cause codes, not replacement verdicts or counts for the published run above. Verify the product pin used by the runner: the checked-in kit default and a product override need not point to the same binary.

| Cause | Disposition |
| --- | --- |
| `input:statement-list` | Existing signed rows cover 16 distinct reason IDs across 21 historical case slots. Reconcile the new requested slots, exact pins and independent review before adding attestations; do not self-sign or turn Not run into Pass. |
| `product-answered:issueGrant` | The Account proxy emits upstream transport errors as 502/503; the suite can synthesize 400 from the browser marker. Need a sanitized per-case boundary/status/code trace for PAR, owner proof, source authorize and callback; do not infer a Personal Server input defect from the reported status. |
| `fixture:authorization-callback` | Account uses the exact registered callback, with one plain code only for single-source and results for multisource. The suite fallback can choose an unregistered port after EADDRINUSE (authorization-journey.ts:100–119); use a configuration-owned listener/reservation, not a wildcard or fake code. |
| `control:representativeSessions` | Existing control maps real owner and second-owner contexts. Verify its requested variations and retained observations; no extra account or arbitrary fixture value is implied. |
| `input:owner-review-acceptance-evidence` | A browser marker can yield synthetic 400, and Account can map live upstream errors. Capture actual method, route, status, allowlisted reason and pre/post-review stage before changing the correct Personal Server 400/403/409 distinction. |
| `control:owner-review` | Observe the real Account source-refusal page and its scoped refusal exit. Keep normal and recovery reviews; generic error/return controls cannot witness review or approval. |
| `control:openProviderAction` | Existing binding is not proof of actionable owner state. Need an actual provider action fixture with the owner interaction and its source-bound receipt. |
| `control:declarations.fetch` | Existing route is bound. Capture the requested declaration through the precise public member and independently retained current version before attributing a server error. |
| `input:review:owner-temporal-explanation` | Bind the notice paragraph itself. Keep the human decision on wording and time interpretation separate from selector success. |
| `control:identities` | Owner credentials already exist; the matched OIDC `prompt=none` experiment lacks its arm and captures. Do not substitute an interactive review. |
| `fixture:accepted-pushed-authorization-request` | Recovery PAR/review/approval already bound. Capture an accepted live recovery request URI, preserving its separate source-id sentinel. |
| `fixture:read-missing` | Need an independent cooperating AS/RS evidence fixture, not self-generated introspection in a co-located deployment. |
| `control:resources.introspection.answer.exp-soon` | Existing opt-in exp-soon profile uses a real 120-second issuance. Run the exact variant and capture the timed answers; do not enable it in the default profile. |
| `control:declare` | Existing declaration intake is not the per-case reversible change. Need suite control to revise and restore the very same retained document without changing the grant. |
| `fixture:retained-consent-record` | Real owner consent GET is bound. Need approved review digest, issued grant identity, source-authenticated read and retained digest/claims from one journey. |
| `control:lifecycleDeployment.open.stageIssuance` | Declare only the OAuth device-code variant unoffered; the suite must confirm discovery and actual refusal. Distinct from Personal Server device login. |

For a new measurement use the [thin-kit run instructions](MAINTAINING.md) and record the new pins. The old December 9 findings and counts are not this worklist.
