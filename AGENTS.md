# AGENTS.md

## Repo shape

- npm workspaces monorepo; use npm, not pnpm/yarn. Root build is `tsc --build` over `packages/core`, `packages/server`, `packages/cli`, `packages/front-door`, `packages/lite`, `packages/stream-sync`, and `scripts` via TS project references.
- Package boundaries matter: `core` owns protocol/auth/grants/storage/keys/gateway/sync; `server` owns the Hono HTTP app and runtime bootstrap; `cli` is only a facade re-exporting core config and server bootstrap. `front-door` (not published) owns the hosted guest programs, contracts, keys, sealing, sign-in state and test fakes. `packages/core/src/legacy-projection` is the internal, pure PDPP→legacy scope projection (not a published package); it must stay browser-safe, so ESLint rejects `node:` imports there.
- Public API is controlled by package `exports`; update `packages/*/package.json` when moving exported files or subpaths.

## Commands that are easy to guess wrong

- Install like CI: `npm ci`.
- Typecheck is named `npm run lint` (`tsc --noEmit`); ESLint is separate: `npm run lint:eslint`.
- Full local validation: `npm run lint && npm run lint:eslint && npm run format:check && npm test`.
- CI also requires `npm run build && npm test` on Node 20 and 22.
- Unit/integration tests: `npm test` (`packages/*/src/**/*.test.ts`). Focus with Vitest args, e.g. `npm test -- packages/server/src/routes/data.test.ts`.
- Server and lite tests import `@opendatalabs/personal-server-ts-core/...` through `packages/core/dist`, not its source. After any core change, and in any fresh checkout, run `npm run build -w @opendatalabs/personal-server-ts-core` before them; a stale or missing core build shows up as odd failures in `packages/lite/src/runtime-pdpp.test.ts`. That file also needs `packages/lite/dist/pdpp-sqlite.bundle.js`; `scripts/vitest-global-setup.mjs` builds it when it is missing (without it every request answers 503 "PDPP state is unavailable"). Run on Node 22 or 24 (the sqlite binary does not load under Node 26).
- E2E tests are separate: `npm run test:e2e` (`tests/e2e/**/*.e2e.test.ts`, 15s timeout).
- `npm run dev` performs a full `tsc --build` before `tsx watch`; `npm start` rebuilds before running `packages/server/dist/index.js`.
- Server package build has an extra UI artifact step: `packages/server` runs `copy-ui` so `src/ui/index.html` lands in `dist/ui`.

## Runtime/config gotchas

- Default root namespace is `${PERSONAL_SERVER_ROOT_PATH:-~/personal-server}`; runtime writes `data/`, `config.json`, `index.db`, `key.json`, `logs/`, `tokens.json`, `drk-stanza.json` (the owner's DRK stanza: the wrap to `key.json`'s key and the capsule, never the plaintext DRK), and possibly `bin/frpc*` under it.
- `loadConfig()` auto-creates/rewrites `config.json` with defaults, so simply starting the server can mutate the configured root.
- Cloud overrides (`SERVER_PORT`, `SERVER_ORIGIN`, `TUNNEL_ENABLED`, `DEV_UI_ENABLED`) only apply when `CLOUD_MODE=true`.
- Owner keys resolve in this order: `VANA_DRK` (with `OWNER_ADDRESS`), then `<root>/drk-stanza.json`, then `VANA_MASTER_KEY_SIGNATURE` (`.env.example` has a dev/test one and documents the DRK variables). `OWNER_ADDRESS` alone enables owner routes, so the server can take its first `PUT /v1/owner/drk-stanza`, but sync, additions, replication, stream-sync and MCP state start only after a restart with a key (`restartRequired` in the answer and in `/health`). With no owner at all, owner-restricted endpoints return server-not-configured errors and sync/tunnel are disabled. Rollout rules (readers first) are in `docs/drk-deployment.md`.
- Dev UI is enabled by default in config, but it is mounted only when an ephemeral startup token is generated; restart rotates the token.
- Non-cloud startup may bind two listeners: the main server port and a loopback auth listener on `LOCAL_AUTH_PORT` or `server.port + 1`.
- Startup serves HTTP before slow background services finish; gateway registration and tunnel connection happen after listen.
- Tunnel requires `config.tunnel.enabled`, owner key material, and an on-demand frpc download. Missing prereqs degrade to local-only warnings; an unregistered server makes an established tunnel unroutable.

## Hono/server conventions

- Composition root is `packages/server/src/bootstrap.ts`; route mounting and global JSON error/404 shape live in `packages/server/src/app.ts`.
- Prefer adding route deps to `AppDeps`/route factory deps instead of importing singletons; tests instantiate routes with mocked deps.
- Auth is not only `Web3Signed`: owner routes can also authenticate via dev token, `PS_ACCESS_TOKEN`, or persisted CLI session tokens in `tokens.json`.
- Two storage ports: readers (data route, MCP, derivatives) get `withLegacyProjection(raw)`, which serves legacy scope bodies projected from stored PDPP `{records}`; sync upload/download must get the raw port so stored bytes and hashes never change. `?view=stored` gives the owner the stored file's body (no stored-record projection and no canonical view); owner `POST ?supersede=legacy` deletes older legacy-form versions locally only (not on the gateway).
- Body limits are endpoint-specific: default helper is 1 MB, but data ingest uses 50 MB and structured 413 JSON.

## Testing/style conventions

- Tests are co-located as `foo.test.ts`; test utilities live under `packages/core/src/test-utils` and route tests build mock gateways/deps directly.
- Use red/green TDD for behavior changes and bug fixes: add one focused failing test through the public route/core API, make the minimal code change to pass, then repeat; do not batch-write imagined tests up front.
- For Personal Server UI/API work, test through the debug UI whenever applicable, end to end as far as local/runtime prerequisites allow.
- ESLint enforces type-only imports and errors on unused vars unless prefixed with `_`; `no-explicit-any` is only a warning in source and disabled in tests.
- Root `.editorconfig` is 2-space, LF, final newline; Markdown allows trailing whitespace.
- Husky runs `lint-staged` pre-commit and commitlint on commit messages; PR titles are semantic-convention checked in GitHub Actions.

## Release/deploy/git notes

- Stable release: `release.yml` runs semantic-release on push to `main` and publishes `packages/stream-sync` → `packages/core` → `lite` → `server` → `cli` (see `.releaserc.yaml`). Workspace `*` deps are pinned to the release version before publish via `scripts/semantic-release-pin-workspace-deps.cjs` (same idea as canary).
- Canary prereleases: `prerelease.yml` on `dev`/`develop`/`feat/*` rewrites package versions/pins then `npm publish --tag canary` for stream-sync/core/lite/server/cli.
- Docker builds only core, lite, server and their project references; container defaults set `CLOUD_MODE=true`, `PERSONAL_SERVER_ROOT_PATH=/data`, `TUNNEL_ENABLED=false`, and `DEV_UI_ENABLED=false`.
- Use conventional commits for commit messages
