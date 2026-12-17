# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Sourced by ../run.sh and ../test.sh. Resolves the PDPP suite this target runs, by suite.env's pin, and links it
# where src/ and test/ import it by package name (`@pdpp/conformance-suite`). Bash 3.2 safe.
#
#   resolve_suite <pdpp checkout or empty> <install: yes|no>
#     sets suite_root (the PDPP checkout) and suite (its packages/conformance-suite).
#
# With no checkout given, fetches PDPP_SUITE_COMMIT from PDPP_SUITE_REPO once into
# ${PDPP_SUITE_CACHE:-~/.cache/pdpp-conformance}/<commit>. This is the only step that needs a network.

# link_into_place <target> <link>: make <link> a symlink to <target>, atomically. `ln -sfn` removes the old link and then
# creates the new one, so launches started at once fail on each other ("File exists"). This creates the link under a
# temporary name and renames it over <link> (rename is atomic), so every launch ends with a valid link and exit 0.
link_into_place() {
  local target=$1 link=$2 tmp
  if [[ "$(readlink "$link" 2> /dev/null || true)" == "$target" ]]; then return 0; fi
  tmp=$link.tmp.$$.$RANDOM
  ln -s "$target" "$tmp"
  # -T (GNU) and -h (BSD) both make mv replace a symlink to a directory instead of moving the new link into it.
  mv -fT "$tmp" "$link" 2> /dev/null || mv -fh "$tmp" "$link" || { rm -f "$tmp"; return 1; }
}

pnpm_cmd() { if command -v corepack > /dev/null; then corepack pnpm "$@"; else pnpm "$@"; fi; }

resolve_suite() {
  suite_root=$1
  local install=$2 cache_root
  if [[ -z "$suite_root" ]]; then
    cache_root=${PDPP_SUITE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/pdpp-conformance}
    suite_root=$cache_root/$PDPP_SUITE_COMMIT
    if [[ ! -e "$suite_root.ready" ]]; then
      mkdir -p "$cache_root"
      rm -rf "$suite_root"
      printf 'Fetching the PDPP suite at %s...\n' "$PDPP_SUITE_COMMIT" >&2
      git init -q "$suite_root"
      git -C "$suite_root" fetch -q --depth 1 "$PDPP_SUITE_REPO" "$PDPP_SUITE_COMMIT"
      git -C "$suite_root" -c advice.detachedHead=false checkout -q FETCH_HEAD
      [[ "$(git -C "$suite_root" rev-parse HEAD)" == "$PDPP_SUITE_COMMIT" ]] || { printf 'Fetched the wrong commit.\n' >&2; return 70; }
      : > "$suite_root.ready"
    fi
  elif [[ ! -d "$suite_root" ]]; then
    printf 'No PDPP checkout at %s.\n' "$suite_root" >&2
    return 64
  fi
  suite_root=$(cd "$suite_root" && pwd)
  suite=$suite_root/packages/conformance-suite
  [[ -f "$suite/package.json" ]] || { printf 'No conformance suite in %s.\n' "$suite_root" >&2; return 64; }
  if [[ "$install" == yes ]]; then
    if [[ ! -d "$suite/node_modules" ]]; then
      (cd "$suite_root" && pnpm_cmd install --frozen-lockfile --filter @pdpp/conformance-suite...)
    fi
    # The link is Git-ignored (.gitignore), so it never dirties the checkout under assessment.
    mkdir -p "$conformance/node_modules/@pdpp"
    link_into_place "$suite" "$conformance/node_modules/@pdpp/conformance-suite"
  fi
}
