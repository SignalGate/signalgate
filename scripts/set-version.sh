#!/bin/sh
# The release version: written into every declaration (make set-version), or
# checked against a release tag at HEAD (make release-check).
#
#   scripts/set-version.sh X.Y.Z            write X.Y.Z
#   scripts/set-version.sh --check vX.Y.Z   the release gate
#   scripts/set-version.sh --list           each declaration's file and version
#
# A declaration is the one line of its file that carries the comment "set by
# make set-version", or a package.json's version, which npm version writes
# with its lockfile, or a client README's release tag: the one version of all
# its github.com/SignalGate/signalgate/blob/v<version>/ links, which a package
# registry shows. compose.yml and .env.example name the image once each, with
# the release version as its tag.
set -eu
cd "$(dirname "$0")/.."

marker='set by make set-version'
marked='clients/python/pyproject.toml clients/python/signalgate_oss/_constants.py
  clients/node/src/useragent.ts clients/go/signalgate.go clients/java/pom.xml
  clients/java/src/main/java/ai/signalgate/oss/Constants.java
  clients/php/src/Constants.php clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj
  clients/dotnet/src/SignalGate.Oss/Constants.cs'
packages='clients/node/package.json collector/browser/package.json'
readmes='clients/python/README.md clients/node/README.md clients/go/README.md
  clients/java/README.md clients/php/README.md clients/dotnet/README.md'
pinned='github\.com/SignalGate/signalgate/blob/v'
image='ghcr\.io/signalgate/signalgate:'
semver='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'

fail() { echo "set-version: $*" >&2; exit 1; }

# value FILE PATTERN sets v to the version on the one line of FILE that the
# extended regular expression PATTERN matches: its first word that starts
# with a digit.
value() {
	n=$(grep -cE -- "$2" "$1") || :
	[ "$n" = 1 ] || fail "$1: ${n:-no} lines match '$2', want one"
	v=$(grep -E -- "$2" "$1" | grep -oE '[0-9][0-9A-Za-z.+-]*' | head -n 1)
}

# list prints the seventeen declarations, one "file version" line each.
list() {
	for f in $marked; do value "$f" "$marker"; echo "$f $v"; done
	for f in $packages; do value "$f" '^  "version": '; echo "$f $v"; done
	for f in $readmes; do
		v=$(grep -oE "$pinned[^/]*/" "$f" | sort -u)
		n=$(printf '%s' "$v" | grep -c .) || :
		[ "$n" = 1 ] || fail "$f: its github.com/SignalGate/signalgate/blob/ links carry $n versions, want one"
		v=${v#*blob/v}; echo "$f ${v%/}"
	done
}

# agree VERSION prints the seventeen declarations and compose.yml's image tag,
# and fails naming each that is not VERSION.
agree() {
	got=$(list; value compose.yml "$image"; echo "compose.yml $v")
	differ=$(printf '%s\n' "$got" | awk -v want="$1" '$2 != want ""')
	[ -z "$differ" ] || fail "these files do not say $1 (make set-version VERSION=$1 writes it; commit, then tag):
$differ"
	printf '%s\n' "$got"
}

# rewrite FILE SCRIPT applies the sed SCRIPT to FILE in place.
rewrite() { sed -E "$2" "$1" > "$1.tmp" && cat "$1.tmp" > "$1" && rm -f "$1.tmp"; }

case ${1-} in
--list) list ;;
--check)
	printf '%s\n' "${2-}" | grep -qxE "v$semver" ||
		fail "the tag is not v followed by MAJOR.MINOR.PATCH with an optional pre-release (v0.1.0, v0.2.0-rc.1)"
	[ "$(git rev-parse --verify --quiet "refs/tags/$2^{commit}")" = "$(git rev-parse HEAD)" ] ||
		fail "tag $2 does not point at HEAD: check out the tag"
	git diff --quiet HEAD -- $marked $packages $readmes compose.yml ||
		fail "the checkout's release files differ from HEAD: check out the tag clean"
	agree "${2#v}"
	echo "release-check: tag $2 is at HEAD, and the seventeen declarations and compose.yml's image tag say ${2#v}"
	;;
*)
	printf '%s\n' "${1-}" | grep -qxE "$semver" ||
		fail "usage: scripts/set-version.sh X.Y.Z (no leading v) | --check vX.Y.Z | --list"
	command -v npm > /dev/null || fail "npm writes the package.json files and their lockfiles; install Node and npm"
	list > /dev/null && value compose.yml "$image" && value .env.example "$image"
	for f in $marked; do rewrite "$f" "/$marker/s/[0-9][0-9A-Za-z.+-]*/$1/"; done
	for f in compose.yml .env.example; do rewrite "$f" "s|($image)[^}[:space:]]*|\\1$1|"; done
	for f in $readmes; do rewrite "$f" "s|($pinned)[^/]*/|\\1$1/|g"; done
	for f in $packages; do (cd "${f%/package.json}" && npm version "$1" --no-git-tag-version --allow-same-version --ignore-scripts > /dev/null); done
	agree "$1"
	value .env.example "$image"
	[ "$v" = "$1" ] || fail ".env.example: the SG_IMAGE line says $v, want $1"
	echo "set-version: the seventeen declarations, compose.yml, .env.example and the two npm lockfiles say $1"
	;;
esac
