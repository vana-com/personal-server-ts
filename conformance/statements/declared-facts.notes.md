# Declared deployment facts: readable notes

The signed file is [declared-facts.json](declared-facts.json), in the suite's declared-deployment
format v1. It states facts only. It names no record and closes none. The suite derives the affected records from its
own catalogue, only when the signature verifies. Nothing here is signed. Fields marked `FILLED_AT_SIGNING` are set when the file
is signed. `statement` is generated from the structured fields (canonical JSON), never written by hand.

`deployment.targetVersion` is empty on purpose. The signing step fills it, the same step that computes
`subjectSha256`, from the assessed run's target version. The launcher builds that value from the kit's own
commit (`personal-server-ts@<kit commit> <8-char short>`), so a committed file cannot hold it in advance.
FORMAT.md v1 has no ignored note field, so this note lives here.

Both facts carry an empty `corroboration` list. The basis of a fact is the signed declaration. The check against
reality is the suite's contradiction check on the judged run itself: that run's boot-role manifests and launcher
host traces. If they show separate processes, the affected records fail. Digests from an earlier run say nothing
about the run being judged, so none are attached.

## as-rs-one-process (Core 90), value `true`

The authorization server and the resource server run co-located in one process: Vana's Personal Server at product commit 0c65c4bfc, booted as one process by scripts/vana-target.sh, serves both /pdpp/v1 (authorization server) and /v1 (resource server), and where the PDPP records and blob routes resolve a bearer token, they call the authorization server's token resolver in that same process, with no introspection call over a network (packages/server/src/pdpp/records-bootstrap.ts:654,804-833; packages/core/src/pdpp-http/pdpp-records.ts:1047, reached when no authorized owner context is already present, :1045-1048).

Unsigned. Product code: packages/server/src/pdpp/records-bootstrap.ts:654 wires coLocatedAuthorizationService as the records router's auth, and :804-833 resolves each bearer token through the authorization server in the same process; :690-697 names the same-origin issuer; packages/core/src/pdpp-http/pdpp-records.ts:1047 awaits that resolver for a bearer read; an already authorized owner context short-circuits it (:1045-1048). This covers the ordinary PDPP records and blob bearer path only. Owner and MCP entry paths, and the one-process boot, need their own evidence; the suite's contradiction check on the judged run supplies the boot side. The separate Account broker is a consent service, not a separated resource server. Core 90: roles may be co-located in a single deployment or separated; the spec defines the interfaces between roles, not the deployment topology.

## claimed-roles (Core Section 9, line 2506)

The team's line, verbatim:

> Claimed roles for this assessment: authorization-server, resource-server; not claimed: client, collection-runtime, conformance-report-publisher, data-holder, declaration-publisher, profile-publisher, registry-maintainer, source-declaration, specification-publisher.

Core Section 9 (2506: conformance claims reference this section; role sections at 2510 authorization server, 2575 resource server, 2616 client). FORMAT.md v1 fixes line 2506 as the Core line for this fact. The target claims config.roles (personal-server-ts conformance/src/vana-ps-adapter.ts:546). On pairwf-12120613 the selected records are authorization-server 650 and resource-server 330; 380 records are not applicable on a role: basis (client 278, profile-publisher 38, source-declaration 29, conformance-report-publisher 17, collection-runtime 9, specification-publisher 4, registry-maintainer 3, declaration-publisher 1, data-holder 1). Readers: C2-2, C2-3, C8-4, C8-5 and the scope rows. Line supplied verbatim by n-signprep (~/.tmp/endgame/n-signprep-roles-fact-1212.txt), which dropped its draft slot at 2495ad2a4.
