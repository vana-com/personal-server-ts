# Personal Server checks against locked PDPP Core v0.1.0

The loopback check shows which Core authorization and read behaviors a client
can observe in Personal Server. It starts a disposable server with synthetic
records and uses ordinary authorization, owner review, approval and PKCE.
It covers the co-located authorization and resource server. The Vana Account
consent screen and deployed production configuration are outside this check.

## Results

The four runs used Node v24.14.1 and
[PDPP suite `addb37ab1d`](https://github.com/PDP-Connect/pdpp/tree/addb37ab1dd8ee3b158140652e5f6ba97437fc3b/packages/conformance-suite).
Each run covers 367 unique cases across the two server roles, including cases
the suite reports by clause. The product and the adapter were checked out at
separate revisions.

| Product revision       | Adapter revision                                                    | Exit | Pass | Fail | Skip | Unsupported |
| ---------------------- | ------------------------------------------------------------------- | ---: | ---: | ---: | ---: | ----------: |
| `main` `3fc28f67f`     | [`039f381d5`](addb37a-main-3fc28f67-adapter-039f381/evidence.json)  |    1 |    3 |    6 |  346 |          12 |
| `main` `3fc28f67f`     | [`238e16871`](addb37a-main-3fc28f67-adapter-238e168/evidence.json)  |    1 |   11 |   30 |  313 |          13 |
| Draft #895 `8a517632b` | [`039f381d5`](addb37a-pr895-8a517632-adapter-039f381/evidence.json) |    2 |   40 |    0 |  313 |          14 |
| Draft #895 `8a517632b` | [`238e16871`](addb37a-pr895-8a517632-adapter-238e168/evidence.json) |    1 |   70 |    8 |  274 |          15 |

The expanded adapter let the suite judge ordinary selection, staged approval
and projected reads that previously skipped. For #895, 30 skipped cases moved
to pass, eight to fail and one to unsupported. Failures in the expanded run
include selection validation, approval terms and a required field on an owner
read. These are suite observations for the pinned loopback fixture. They leave
full conformance unestablished.

The suite exits with `0` for complete evidence without a blocking failure,
`1` when it observes a blocking failure and `2` for incomplete evidence
without a blocking failure. Lifecycle and separated AS/RS checks still lack
the deployment they require. Some selection and declaration cases also lack
the observations their positive controls require.

The earlier 290-case runs are retained for
[main](main-7197808/evidence.json) and [draft #895](pr895-8a51763/evidence.json)
at suite commit `b9bd815ff70dac5ac5b1d35c7abc18bcbe823613`.

## Reproduce a run

Use Node 24 and a clean suite checkout at
`addb37ab1dd8ee3b158140652e5f6ba97437fc3b`. Install the suite's dependencies.
In a clean Personal Server checkout at the product revision under test, run
`npm ci && npm run build`. To reproduce an expanded run, copy the two harness
files from the adapter revision into the product checkout. They are untracked
there. The runner verifies their bytes against the named adapter commit.

```sh
suite_checkout=/path/to/pdpp
out_dir=/path/to/empty-output
adapter_commit=238e1687130fd48c590d60368ab7f12208bcd831
adapter_path=packages/server/src/pdpp-conformance/vana-suite-adapter.harness.ts
runner_path=scripts/run-pdpp-conformance-suite.mjs

mkdir -p "$(dirname "$adapter_path")"
git show "$adapter_commit:$adapter_path" > "$adapter_path"
git show "$adapter_commit:$runner_path" > "$runner_path"

PDPP_CONFORMANCE_SUITE_DIR="$suite_checkout/packages/conformance-suite" \
  node "$runner_path" --out "$out_dir" \
    --adapter-commit "$adapter_commit" \
    --suite-commit addb37ab1dd8ee3b158140652e5f6ba97437fc3b
```

The earlier adapter `039f381d5` predates the two commit flags. Its fixture
manifest records the adapter source hash. Each deployment manifest records
the product checkout commit, tree, lockfile digest and Node version.

## Evidence files

Each published run contains `evidence.json`, the shareable `report.json`,
and two manifests. The evidence lists the cases and outcomes and binds the
report and manifests by SHA-256. The original runs' private diagnostics,
logs and private diagnostic wording stay out of the new published receipts.

```sh
npm test -- packages/server/src/pdpp-conformance/pdpp-conformance-evidence.test.ts
```
