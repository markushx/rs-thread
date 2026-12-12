#!/usr/bin/env bash
#
# prepare-release.sh <X.Y.Z>
#
# Prepares a release of the rs-thread workspace:
#
#   1. bumps the shared version (`[workspace.package] version` and every
#      `rs-thread-*` dependency pin, plus the example firmwares that carry
#      their own version) from the current value to <X.Y.Z>;
#   2. prepends the `## X.Y.Z - <today>` CHANGELOG.md section with git-cliff
#      (the commits since the last tag);
#   3. checks the result the way `.github/workflows/release.yml` does, so the
#      tag build cannot fail on the version / changelog gate.
#
# It does NOT commit, tag or push: review `git diff`, then open a PR to main,
# merge it, and only then tag `vX.Y.Z` (see docs/releasing.md). Members with
# an independent version (e.g. the unpublished `openthread-sys`) are left
# untouched: only the package-version lines and `rs-thread-*` pins move.
#
# Requires git-cliff (https://git-cliff.org) and cargo on PATH.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

NEW="${1:-}"
case "$NEW" in
  [0-9]*.[0-9]*.[0-9]*) : ;;
  v*) die "pass the version without a leading 'v' (got '$NEW')" ;;
  *)  die "usage: ${0##*/} <X.Y.Z>" ;;
esac

command -v git-cliff >/dev/null 2>&1 || command -v cliff >/dev/null 2>&1 \
  || die "git-cliff not found (install: 'brew install git-cliff' or 'cargo install git-cliff')"
CLIFF=git-cliff
command -v git-cliff >/dev/null 2>&1 || CLIFF=cliff

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

# Current shared version: the `version = "..."` inside [workspace.package].
OLD="$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\([^"]*\)".*/\1/p;}' Cargo.toml | head -n1)"
[ -n "$OLD" ] || die "could not read [workspace.package] version from Cargo.toml"
[ "$OLD" != "$NEW" ] || die "the workspace version is already $NEW"

echo "Bumping the workspace version $OLD -> $NEW"

# Bump across every tracked Cargo.toml, but only the lines that legitimately
# carry the shared version:
#   * a package version line        -> ^version = "OLD"
#   * an rs-thread-* dependency pin  -> rs-thread-xxx = { ... version = "OLD" ... }
# Third-party pins and independently-versioned members are left alone.
# (bash 3.2 on macOS has no `mapfile`, so read the list with a loop)
MANIFESTS=()
while IFS= read -r m; do MANIFESTS+=("$m"); done < <(git ls-files '*Cargo.toml' Cargo.toml | sort -u)
[ "${#MANIFESTS[@]}" -gt 0 ] || die "no Cargo.toml files found under git"
OLD="$OLD" NEW="$NEW" perl -0777 -i -pe '
  my ($old, $new) = ($ENV{OLD}, $ENV{NEW});
  s/^(version = ")\Q$old\E(")/$1$new$2/mg;
  s/(rs-thread-[A-Za-z0-9_-]+\b[^\n]*?\bversion = ")\Q$old\E(")/$1$new$2/mg;
' "${MANIFESTS[@]}"

# Changelog: the commits since the last tag, under a dated `## X.Y.Z` heading.
echo "Updating CHANGELOG.md with $CLIFF (commits since the last tag)"
"$CLIFF" --unreleased --tag "v$NEW" --prepend CHANGELOG.md

echo "Verifying the result (as release.yml does) ..."
grep -q "^version = \"$NEW\"" Cargo.toml \
  || die "Cargo.toml [workspace.package] version is not $NEW after the bump"
grep -q "^## $NEW - [0-9]" CHANGELOG.md \
  || die "CHANGELOG.md has no dated '## $NEW - <date>' section"
# The release workflow also rejects an empty section. git-cliff produces one
# when every commit since the last tag is a merge/docs/chore/ci/test commit
# (all skipped by cliff.toml); add notes by hand before releasing.
SECTION="$(awk -v v="$NEW" '
  $0 ~ "^## " v " - " { insec = 1; next }
  insec && /^## / { exit }
  insec { print }
' CHANGELOG.md | grep -v '^[[:space:]]*$' || true)"
[ -n "$SECTION" ] \
  || die "the '## $NEW' section is empty (all commits since the last tag are merge/docs/chore/ci/test); add release notes under that heading by hand, then re-check"
if git grep -nE "rs-thread-[A-Za-z0-9_-]+\b[^\n]*\bversion = \"$OLD\"" -- '*Cargo.toml' >/dev/null 2>&1; then
  git grep -nE "rs-thread-[A-Za-z0-9_-]+\b[^\n]*\bversion = \"$OLD\"" -- '*Cargo.toml' >&2
  die "some rs-thread-* pins still reference $OLD (see above)"
fi
cargo metadata --no-deps --format-version 1 >/dev/null \
  || die "cargo metadata failed; the manifests are inconsistent"

cat <<EOF

Done. Workspace is at $NEW and CHANGELOG.md has the $NEW section.

Next (see docs/releasing.md):
  1. review:   git diff
  2. edit CHANGELOG.md by hand if the generated notes need polish
  3. commit:   git commit -am "chore(release): v$NEW"
  4. open a PR to main, merge it once CI is green
  5. tag main: git tag -a v$NEW -m "rs-thread $NEW" && git push origin v$NEW
EOF
