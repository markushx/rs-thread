# Releasing

All crates of the workspace share one version (`[workspace.package] version`
in `Cargo.toml`) and are released together under a tag `vX.Y.Z`. Pushing the
tag starts `.github/workflows/release.yml`:

1. checks that the workspace version matches the tag and that `CHANGELOG.md`
   has a dated section `## X.Y.Z - YYYY-MM-DD`;
2. publishes the crates not yet on crates.io (`tools/publish-pending.sh`,
   `cargo publish --workspace` in dependency order) with a crates.io token
   from trusted publishing;
3. creates the GitHub release with that `CHANGELOG.md` section as notes.

23 crates are published; `openthread-sys`, `rs-thread-difftest`,
`rs-thread-rcp-sim` and `rs-thread-embassy-tests` are `publish = false`.

## Every release

1. Bump the version (skip for 0.1.0): `version` in `[workspace.package]` and
   the `version = "..."` of every `rs-thread-*` entry in
   `[workspace.dependencies]` (and the path dependencies with a version in
   the crates' own `Cargo.toml`).
2. Changelog with [git-cliff](https://git-cliff.org) (`brew install
   git-cliff` or `cargo install git-cliff`), configured in `cliff.toml`:

   ```sh
   git cliff --unreleased --tag vX.Y.Z --prepend CHANGELOG.md
   ```

   It adds `## X.Y.Z - <today>` with the commits since the last tag (only
   Conventional Commits `feat` / `fix` / `perf` / `refactor` and the older
   `<crate>: ...` messages; docs, tests, CI and build commits are left out).
   Edit the section by hand where the commit subjects are not enough. For
   0.1.0, which has no previous tag, the section is written by hand: replace
   `Unreleased` in `## 0.1.0 - Unreleased` with the date.
3. Check the packages (macOS: with the `llvm-ar` shim of `CLAUDE.md` on
   `PATH`, as `rs-thread-nrf` builds the Nordic C driver):

   ```sh
   cargo publish --workspace --dry-run
   ```

4. Pull request with the version bump and the changelog; merge it once CI is
   green.
5. Tag the merge commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag -a vX.Y.Z -m "rs-thread X.Y.Z"
   git push origin vX.Y.Z
   ```

## First release (0.1.0): publish by hand

crates.io sets up a trusted publisher only for a crate that already exists,
so the workflow cannot publish crates that are new. Publish 0.1.0 by hand,
then push the tag (the workflow then finds every crate published and only
creates the GitHub release).

1. **crates.io account**: log in at <https://crates.io> with GitHub and
   verify your email address (Account Settings); publishing needs a verified
   address.
2. **API token**: Account Settings → API Tokens → New Token, scopes
   `publish-new` and `publish-update`, optionally restricted to the crate
   name patterns `rs-thread-*` and `rsthread-*`, with a short expiry. Then:

   ```sh
   cargo login            # paste the token (stored in ~/.cargo/credentials.toml)
   ```

3. **Changelog date and dry run**: steps 2 to 4 above (date in
   `## 0.1.0 - Unreleased`, `cargo publish --workspace --dry-run`, PR,
   merge).
4. **Publish** from an up-to-date, clean `main`:

   ```sh
   git checkout main && git pull
   tools/publish-pending.sh --list     # all 23 "pending"
   tools/publish-pending.sh            # cargo publish --workspace
   ```

   crates.io rate-limits the creation of new crates (a small burst, then
   about one new crate every few minutes; check the current limits on
   crates.io). If the run stops with HTTP 429 ("too many requests"), wait and
   run `tools/publish-pending.sh` again: it skips the crates already
   published. To publish all 23 in one go, ask help@crates.io for a temporary
   higher limit beforehand.
5. **Tag** (step 5 above): `git tag -a v0.1.0 -m "rs-thread 0.1.0"`, `git
   push origin v0.1.0`. The release workflow creates the GitHub release.
6. **Trusted publishers**: for each of the 23 crates, on crates.io: crate →
   Settings → Trusted Publishing → Add GitHub publisher: owner `markushx`,
   repository `rs-thread`, workflow `release.yml`, environment empty. From
   then on the tag alone publishes; the API token can be revoked (`cargo
   logout` and delete it on crates.io).
7. **Owners** (optional): add co-maintainers per crate with
   `cargo owner --add <github-user> <crate>`.
