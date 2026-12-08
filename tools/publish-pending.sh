#!/bin/sh
# Publishes the workspace crates whose current version is not on crates.io
# yet, in dependency order (`cargo publish --workspace`, crates already
# published excluded). Safe to run again after it stopped half-way, e.g. at
# the crates.io rate limit for new crates.
#
#   tools/publish-pending.sh                 # publish (needs a crates.io token)
#   tools/publish-pending.sh --no-verify     # extra args go to cargo publish
#   tools/publish-pending.sh --list          # only show what is published
#
# Used by .github/workflows/release.yml and for releases by hand
# (docs/releasing.md). Needs cargo, curl and jq.
set -eu

UA="rs-thread release script (github.com/markushx/rs-thread)"
META=$(cargo metadata --no-deps --format-version 1)
CRATES=$(printf '%s' "$META" | jq -r '.packages[] | select(.publish != []) | .name')

LIST=0
if [ "${1:-}" = "--list" ]; then
    LIST=1
    shift
fi

EXCLUDE=""
PENDING=""
for c in $CRATES; do
    v=$(printf '%s' "$META" | jq -r --arg c "$c" '.packages[] | select(.name == $c) | .version')
    code=$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" "https://crates.io/api/v1/crates/$c/$v")
    case "$code" in
        200) echo "published  $c $v"; EXCLUDE="$EXCLUDE --exclude $c" ;;
        404) echo "pending    $c $v"; PENDING="$PENDING $c" ;;
        *) echo "error: crates.io answered $code for $c $v" >&2; exit 1 ;;
    esac
done

if [ -z "$PENDING" ]; then
    echo "nothing to publish"
    exit 0
fi
if [ "$LIST" = 1 ]; then
    exit 0
fi

# shellcheck disable=SC2086 # word splitting of the --exclude list is intended
exec cargo publish --workspace $EXCLUDE "$@"
