# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# The Account session tokens of one run. The suite's browser holds the owner's session cookie from the first start of the
# instance; a restart of the product (a restore case stops it and starts it again on the same state folder) brings Account
# up on a new database, which would leave that cookie unknown and send the owner to the sign-in page. So the token is
# derived from a seed kept beside the other Account state, and a restart writes the same token's digest again.
#
#   session_seed <file>           create the seed if the file has none (mode 600)
#   session_token <file> <label>  the token for <label> ("1", "2"): as2_ + a URL-safe digest of the seed and the label
session_seed() {
  [ -s "$1" ] || (umask 077 && openssl rand -hex 32 >"$1")
}

session_token() {
  local digest
  digest="$(printf '%s:%s' "$(cat "$1")" "$2" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  printf 'as2_%s' "$digest"
}
