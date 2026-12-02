#!/usr/bin/env bash
# Prepare a release commit and tag locally. Never pushes.
#
#   scripts/release.sh [--dry-run] VERSION        (VERSION like 0.7.5 or v0.7.5)
#
# Steps:
#   1. require a clean git tree, a new version (> current) and an unused tag
#   2. set `version` in Cargo.toml and refresh Cargo.lock (cargo update --workspace)
#   3. prepend a debian/changelog entry: one bullet per commit subject since
#      the last tag (or, without tags, since the last "@v…"/"release v…"
#      commit), signed with `git config user.name/user.email` and `date -R`
#   4. commit "release vVERSION" and create the annotated tag vVERSION
#   5. print the push command — pushing the tag triggers the release workflow
#      (.github/workflows/release.yml), which builds binaries + .deb and
#      publishes the GitHub release
#
# --dry-run prints the changelog entry and the plan without changing anything.
# Edit the changelog bullets afterwards with `git commit --amend` + re-tag
# (`git tag -fa vVERSION`) if needed, before pushing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() { echo "release.sh: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; }

DRY_RUN=0
VERSION=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -n|--dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option $1 (see --help)" ;;
        *) [[ -z "$VERSION" ]] || die "unexpected argument $1"; VERSION="$1"; shift ;;
    esac
done
[[ -n "$VERSION" ]] || { usage; exit 1; }
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "'$VERSION' is not a semver version (X.Y.Z[-pre])"
TAG="v$VERSION"

# --- preconditions -----------------------------------------------------------
[[ -z "$(git status --porcelain)" ]] || die "git tree is not clean (commit or stash first)"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "tag $TAG already exists"

CURRENT="$(sed -n '/^\[package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' Cargo.toml | head -n1)"
[[ -n "$CURRENT" ]] || die "could not read the package version from Cargo.toml"
[[ "$CURRENT" != "$VERSION" ]] || die "Cargo.toml is already at $VERSION"
newest="$(printf '%s\n%s\n' "$CURRENT" "$VERSION" | sort -V | tail -n1)"
[[ "$newest" == "$VERSION" ]] || die "$VERSION is older than the current version $CURRENT"

NAME="$(git config user.name || true)"
EMAIL="$(git config user.email || true)"
[[ -n "$NAME" && -n "$EMAIL" ]] || die "set git config user.name and user.email"

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
[[ "$BRANCH" == main ]] || echo "release.sh: warning: releasing from branch '$BRANCH', not main" >&2

# --- changelog bullets -------------------------------------------------------
if BASE="$(git describe --tags --abbrev=0 2>/dev/null)"; then
    BASE_DESC="tag $BASE"
else
    BASE="$(git log -n1 --format=%H -E --grep='^(@v|release v)[0-9]' || true)"
    BASE_DESC="${BASE:+commit $(git log -n1 --format='%h %s' "$BASE")}"
fi
RANGE="${BASE:+$BASE..}HEAD"
mapfile -t SUBJECTS < <(git log --no-merges --format=%s "$RANGE" \
    | grep -Ev '^(@v|release v)[0-9]' || true)
[[ ${#SUBJECTS[@]} -gt 0 ]] || SUBJECTS=("release $VERSION")

ENTRY="netscanner ($VERSION-1) stable; urgency=medium
"
for s in "${SUBJECTS[@]}"; do ENTRY+="
 * $s"; done
ENTRY+="

 -- $NAME <$EMAIL>  $(date -R)
"

echo ">> $CURRENT -> $VERSION (changes since ${BASE_DESC:-the first commit})"
echo ">> debian/changelog entry:"
printf '%s\n' "$ENTRY" | sed 's/^/    /'

if [[ "$DRY_RUN" == 1 ]]; then
    echo ">> dry run: would update Cargo.toml, Cargo.lock, debian/changelog,"
    echo "   commit \"release $TAG\" and create annotated tag $TAG"
    exit 0
fi

# --- apply -------------------------------------------------------------------
sed -i "/^\[package\]/,/^\[/{s/^version *= *\".*\"/version = \"$VERSION\"/}" Cargo.toml
grep -q "^version = \"$VERSION\"" Cargo.toml || die "failed to update Cargo.toml"
# refresh only this package's entry in Cargo.lock (dependencies stay pinned)
cargo update --workspace --offline >/dev/null 2>&1 || cargo update --workspace
grep -A1 '^name = "netscanner"$' Cargo.lock | grep -q "^version = \"$VERSION\"" \
    || die "Cargo.lock was not updated"

{ printf '%s\n' "$ENTRY"; cat debian/changelog; } > debian/changelog.new
mv debian/changelog.new debian/changelog

git add Cargo.toml Cargo.lock debian/changelog
git commit -q -m "release $TAG"
git tag -a "$TAG" -m "netscanner $TAG" -m "$(printf ' * %s\n' "${SUBJECTS[@]}")"

echo ">> committed \"release $TAG\" and tagged $TAG (nothing pushed)."
echo ">> review with: git show $TAG"
echo ">> publish with:"
echo "     git push --atomic origin $BRANCH $TAG"
