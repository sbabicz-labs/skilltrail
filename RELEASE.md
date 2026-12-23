# Publishing an immutable release

Follow [GitHub's immutable release guidance](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases). Stage the complete release as a draft, review it and publish once. Correct a published artifact with a new version. Never move, replace or reuse a release tag.

## Prepare a release

1. Set `version` in `main.go` to a stable `vMAJOR.MINOR.PATCH`. Update the README, notices, research results, demo and `docs/releases/<tag>.md`. Keep prior SBOMs.
2. Run `scripts/build.sh` from the repository root with Docker. It requires a fresh output directory and accepts another location as its first argument. Copy the generated `skilltrail-<tag>.cdx.json` to `docs/sbom/`. Commit, push to `main` and wait for [CI](.github/workflows/ci.yml) to pass on that commit.
3. Confirm that your checkout is clean and matches the remote. Use a maintainer account authorized to read repository administration settings. GitHub's default workflow token cannot verify that setting. Check for existing tags and drafts before starting.

```sh
set -eu
repo=sbabicz-labs/skilltrail
tag=v1.0.0
commit=$(git rev-parse HEAD)
test -z "$(git status --porcelain)"
test "$commit" = "$(gh api "repos/$repo/commits/main" --jq .sha)"
test "$(gh api "repos/$repo/immutable-releases" --jq .enabled)" = true
tags=$(git ls-remote --tags origin "refs/tags/$tag")
test -z "$tags"
gh release list -R "$repo" --limit 100
stage=$(mktemp -d)
scripts/build.sh "$stage/dist"
cmp "$stage/dist/skilltrail-$tag.cdx.json" "docs/sbom/skilltrail-$tag.cdx.json"
```

Review all checksums against the successful CI run. The build uses pinned container digests, runs offline once the images are present and disables cgo, local paths and VCS stamping for the six release binaries. The [SBOM generator](scripts/sbom.py) reads Go metadata from each file and fails on unexpected dependencies. Any dependency change requires a fresh inventory and license review.

## Stage and review

Run the [Release workflow](.github/workflows/release.yml) on `main`.

```sh
gh workflow run release.yml -R "$repo" --ref main
gh run list -R "$repo" --workflow release.yml --limit 3
```

Wait for the matching run to succeed. It rebuilds, compares the checked-in inventory, creates a draft targeting the exact SHA and compares all GitHub asset digests with the runner's files. It has no publish step. If interrupted, inspect the existing draft before taking any action. Never replace files on a published release.

```sh
gh release view "$tag" -R "$repo" --json isDraft,isPrerelease,tagName,targetCommitish,assets,body
gh release download "$tag" -R "$repo" -D "$stage/draft"
diff -rq "$stage/dist" "$stage/draft"
(cd "$stage/draft" && shasum -a 256 -c SHA256SUMS)
```

Confirm the release notes, version, target commit, draft state, stable status and **ten assets**. Expect six executables, one CycloneDX inventory, `LICENSE`, `THIRD_PARTY_NOTICES.txt` and `SHA256SUMS`. The checksum list covers the other nine files.

## Publish and verify

Recheck immutability, the base commit, draft state and tag availability immediately before publication.

```sh
test "$(gh api "repos/$repo/immutable-releases" --jq .enabled)" = true
test "$commit" = "$(gh api "repos/$repo/commits/main" --jq .sha)"
tags=$(git ls-remote --tags origin "refs/tags/$tag")
test -z "$tags"
gh release view "$tag" -R "$repo" --json isDraft,isPrerelease,tagName,targetCommitish,assets |
  jq -e --arg sha "$commit" --arg tag "$tag" \
    '.isDraft and (.isPrerelease | not) and .tagName == $tag and .targetCommitish == $sha and (.assets | length == 10)'
gh release edit "$tag" -R "$repo" --draft=false --latest
gh api "repos/$repo/releases/tags/$tag" |
  jq -e --arg sha "$commit" '.immutable and (.draft | not) and (.prerelease | not) and .target_commitish == $sha'
test "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "$commit"
gh release verify "$tag" -R "$repo"
gh release download "$tag" -R "$repo" -D "$stage/published"
diff -rq "$stage/dist" "$stage/published"
(cd "$stage/published" && shasum -a 256 -c SHA256SUMS)
for file in "$stage/published"/*; do
  gh release verify-asset "$tag" "$file" -R "$repo"
done
```

[Attestation verification](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity) can take a short time to become available. Retry verification without republishing. Test the README install in a clean directory. Record the full commit and verified file hashes in a separate documentation commit after verification. Keep issues open, pull requests disabled, and branch and tag protections active.
