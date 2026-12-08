# PDPP conformance for the Vana Personal Server

This directory assesses the Personal Server as a PDPP authorization server and resource server with the public PDPP
conformance suite ([PDP-Connect/pdpp](https://github.com/PDP-Connect/pdpp), `packages/conformance-suite`). The
Personal Server runs its own AS (`/pdpp/v1/*`) and RS (`/v1/*`) on one origin. Vana Account
(`apps/account` in [vana-com/unity-surfaces](https://github.com/vana-com/unity-surfaces)) is the owner's consent
screen in front of the AS, so the run boots both.

**Status: scaffold.** The fetch-and-link mechanics work. The target modules and the boot steps are still in the pdpp
repository (`packages/conformance-suite/src/targets/vana-ps-*.ts`, `scripts/vana-target.sh`,
`scripts/vana-account.sh`, `docs/targets/vana-personal-server.md`) and arrive here in the move step. Until then
`run.sh` fetches and links the suite and stops with exit 69.

## What each side owns

Personal Server owns, in this directory: the adapter that drives it, the launcher that boots it and Account, its
implementation conformance statement (ICS: the facts it states about itself, with citations, and the records that do
not apply), and the reports.

The suite owns the cases, the stand-in peers, the target interface, the shape of an ICS and the report format. Its
`docs/targets/README.md` describes that split.

## Run it

From a clean checkout of this repository:

```sh
conformance/run.sh --out /absolute/path/to/empty/out
```

It fetches the suite at the commit in `suite.env` and, once the move step lands, boots the Personal Server and
Account, runs the suite against this checkout's commit, and writes the report and a provenance file into the out
directory. Today it stops after the suite step (exit 69).

Run this directory's own tests, or typecheck it, against the same suite:

```sh
conformance/test.sh            # all of test/*.test.ts (none yet)
conformance/test.sh --tsc      # needs conformance/tsconfig.json (arrives in the move step)
```

## How it fits together

- `suite.env` pins the suite commit. For now it is pdpp `e76850d74e`, the commit the move starts from. The pin
  moves to the final suite commit at the move step. To change the pin afterwards, edit it, run the assessment again
  and commit the report difference in the same commit.
- `scripts/suite.sh` fetches that commit once (`git fetch --depth 1`) into `~/.cache/pdpp-conformance/<commit>`
  (override with `PDPP_SUITE_CACHE`) and installs its dependencies with pnpm. It then links
  `node_modules/@pdpp/conformance-suite` here to the checkout's `packages/conformance-suite`. Git ignores the link.
  `src/` and `test/` import the suite only by that package name, which is its public entry point. Pass `--suite DIR`
  to use a PDPP checkout you already have (add `--allow-unpinned` to `run.sh` if it is at another commit).
- `src/` and `test/` are empty. Each holds a README line saying the target modules arrive in the move step.

The shape is the same as the UU API's `conformance/` directory.
