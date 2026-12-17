#!/bin/sh
# The Java client's release on Maven Central: signs the files make
# release-packages-java wrote, writes their checksums, bundles them in the
# Maven repository layout and uploads the bundle to the Central Publisher
# API, then waits until Central has published it. release.yml's maven job
# runs it; --dry-run does all but the network calls.
#
#   scripts/maven-central.sh [--dry-run] X.Y.Z DIR OUT
#
# DIR holds exactly signalgate-oss-X.Y.Z.jar, -sources.jar, -javadoc.jar and
# .pom. OUT, new or empty, receives ai/signalgate/signalgate-oss/X.Y.Z/ with
# each file, its ASCII-armored detached signature (.asc) and its MD5 and
# SHA-1 checksums (.md5, .sha1), which is what Central requires (a signature
# needs no checksum), and central-bundle.zip of that tree. Each signature is
# checked with gpg --verify and each checksum computed again before the
# upload.
#
# The environment:
#   MAVEN_GPG_PRIVATE_KEY   the signing key, ASCII-armored, imported into a
#                           GnuPG home of this run alone, removed on exit
#   MAVEN_GPG_PASSPHRASE    its passphrase
#   MAVEN_GPG_KEY_ID        its primary key's long id or fingerprint: Central
#                           checks signatures against a primary key only, so
#                           the primary key signs, never a subkey
#   MAVEN_CENTRAL_USERNAME  a Central Portal user token's username and
#   MAVEN_CENTRAL_PASSWORD  password (not read with --dry-run)
#   MAVEN_CENTRAL_WAIT      seconds to wait for PUBLISHED (default 10800:
#                           Central can take over an hour to publish)
#   MAVEN_CENTRAL_POLL      seconds between two status requests (default 20)
#
# No secret is an argument of a command or a file outside that private
# directory: gpg reads the passphrase on its standard input and curl reads
# the Authorization header from a file of mode 0600 there.
#
# A release already on Maven Central with the same jar is not uploaded
# again, so a re-run of the job after a publish succeeds; with another jar
# it fails.
set -eu

central=https://central.sonatype.com/api/v1/publisher
repo1=https://repo1.maven.org/maven2
group=ai.signalgate
artifact=signalgate-oss
semver='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'

fail() { echo "maven-central: $*" >&2; exit 1; }
say() { echo "maven-central: $*"; }

dry=false
if [ "${1-}" = --dry-run ]; then
	dry=true
	shift
fi
[ $# -eq 3 ] || fail "usage: scripts/maven-central.sh [--dry-run] X.Y.Z DIR OUT"
version=$1 dir=$2 out=$3
printf '%s\n' "$version" | grep -qxE "$semver" ||
	fail "the version is not MAJOR.MINOR.PATCH with an optional pre-release (no leading v)"

base=$artifact-$version
files="$base.jar $base-sources.jar $base-javadoc.jar $base.pom"
for f in $files; do
	[ -f "$dir/$f" ] || fail "$dir has no $f (make release-packages-java writes it)"
done
n=$(ls -A "$dir" | wc -l | tr -d ' ')
[ "$n" = 4 ] || fail "$dir holds $n entries, want exactly the four files of $base"
for line in "  <groupId>$group</groupId>" "  <artifactId>$artifact</artifactId>" \
	"  <version>$version</version> <!-- set by make set-version -->"; do
	grep -qxF -- "$line" "$dir/$base.pom" || fail "$base.pom is not the pom of $group:$artifact:$version"
done

# given NAME: whether the environment variable NAME is set and not empty.
given() { eval "[ -n \"\${$1-}\" ]"; }
tools="gpg gpgconf zip unzip"
vars="MAVEN_GPG_PRIVATE_KEY MAVEN_GPG_PASSPHRASE MAVEN_GPG_KEY_ID"
if ! $dry; then
	tools="$tools curl base64"
	vars="$vars MAVEN_CENTRAL_USERNAME MAVEN_CENTRAL_PASSWORD"
fi
for t in $tools; do
	command -v "$t" > /dev/null 2>&1 || fail "$t is not installed"
done
for v in $vars; do
	given "$v" || fail "$v is not set"
done
printf '%s\n' "$MAVEN_GPG_KEY_ID" | grep -qxE '(0x)?([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})' ||
	fail "MAVEN_GPG_KEY_ID is not a long key id (16 hex digits) or a fingerprint (40)"
wait=${MAVEN_CENTRAL_WAIT:-10800} poll=${MAVEN_CENTRAL_POLL:-20}
if printf '%s\n' "$wait" "$poll" | grep -qvxE '[0-9]+'; then
	fail "MAVEN_CENTRAL_WAIT and MAVEN_CENTRAL_POLL are whole seconds"
fi

mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || fail "$out is not empty"
out=$(cd "$out" && pwd)

# The private directory: the GnuPG home and the Authorization header.
umask 077
private=$(mktemp -d)
cleanup() {
	GNUPGHOME="$private/gnupg" gpgconf --kill all > /dev/null 2>&1 || :
	rm -rf "$private"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$private/gnupg"
GNUPGHOME="$private/gnupg"
export GNUPGHOME

printf '%s\n' "$MAVEN_GPG_PRIVATE_KEY" | gpg --batch --quiet --import 2> "$private/import.log" ||
	fail "MAVEN_GPG_PRIVATE_KEY does not import: $(cat "$private/import.log")"
# The primary key's fingerprint, of the one secret key MAVEN_GPG_KEY_ID names.
fpr=$(gpg --batch --with-colons --list-secret-keys -- "$MAVEN_GPG_KEY_ID" 2> /dev/null |
	awk -F: '$1 == "sec" { n++; want = 1; next } want && $1 == "fpr" { print $10; want = 0 } END { if (n != 1) exit 1 }') ||
	fail "MAVEN_GPG_KEY_ID names no secret key of MAVEN_GPG_PRIVATE_KEY, or more than one"

digest() {
	if command -v "${1}sum" > /dev/null 2>&1; then
		"${1}sum" < "$2" | cut -d' ' -f1
	else
		openssl dgst "-$1" -r < "$2" | cut -d' ' -f1
	fi
}

layout=$(printf '%s' "$group" | tr . /)/$artifact/$version
mkdir -p "$out/$layout"
expected=""
for f in $files; do
	file=$out/$layout/$f
	cp "$dir/$f" "$file"
	printf '%s' "$MAVEN_GPG_PASSPHRASE" | gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-fd 0 \
		--local-user "$fpr!" --armor --detach-sign --output "$file.asc" "$file" ||
		fail "gpg could not sign $f with the primary key $fpr"
	signer=$(gpg --batch --status-fd 1 --verify "$file.asc" "$file" 2> /dev/null | awk '$2 == "VALIDSIG" { print $3 }')
	[ "$signer" = "$fpr" ] || fail "the signature of $f does not verify as the primary key's ($fpr)"
	for algo in md5 sha1; do
		digest "$algo" "$file" | tr -d '\n' > "$file.$algo"
		case $algo in md5) len=32 ;; sha1) len=40 ;; esac
		grep -qxE "[0-9a-f]{$len}" "$file.$algo" || fail "the $algo of $f is not $len hex digits"
		[ "$(cat "$file.$algo")" = "$(digest "$algo" "$dir/$f")" ] || fail "the $algo of $f differs from its source's"
	done
	expected="$expected$layout/$f
$layout/$f.asc
$layout/$f.md5
$layout/$f.sha1
"
done

bundle=$out/central-bundle.zip
(cd "$out" && zip -q -X -D -r "$bundle" "${layout%%/*}")
got=$(unzip -Z1 "$bundle" | LC_ALL=C sort)
want=$(printf '%s' "$expected" | LC_ALL=C sort)
[ "$got" = "$want" ] || fail "the bundle holds
$got
want
$want"
say "the bundle $bundle holds, signed by $fpr:"
printf '%s\n' "$got"

name=$group:$artifact:$version
upload="$central/upload?publishingType=AUTOMATIC&name=$(printf '%s' "$name" | sed 's/:/%3A/g')"
if $dry; then
	say "dry run: nothing uploaded (the upload is POST $upload)"
	exit 0
fi

# Already published: a re-run after a publish uploads nothing.
code=$(curl --silent --show-error --output "$private/published.sha1" --write-out '%{http_code}' \
	"$repo1/$layout/$base.jar.sha1") || fail "Maven Central does not answer"
case $code in
200)
	published=$(tr -d ' \r\n' < "$private/published.sha1" | cut -c1-40)
	[ "$published" = "$(cat "$out/$layout/$base.jar.sha1")" ] ||
		fail "$name is on Maven Central already, with another jar (SHA-1 $published)"
	say "$name is on Maven Central already, with this jar: nothing to upload"
	exit 0
	;;
404) ;;
*) fail "Maven Central answers $code for $base.jar.sha1" ;;
esac

printf 'Authorization: Bearer %s\n' \
	"$(printf '%s:%s' "$MAVEN_CENTRAL_USERNAME" "$MAVEN_CENTRAL_PASSWORD" | base64 | tr -d '\n')" > "$private/auth"
id=$(curl --silent --show-error --fail-with-body --header @"$private/auth" --request POST \
	--form "bundle=@$bundle;type=application/octet-stream" "$upload") || fail "the upload failed: $id"
printf '%s\n' "$id" | grep -qxE '[0-9A-Za-z-]+' || fail "the upload answered no deployment id"
say "uploaded as deployment $id; waiting up to $wait s for Central to publish it"

waited=0 last=""
while :; do
	status=$(curl --silent --show-error --fail-with-body --header @"$private/auth" --request POST \
		"$central/status?id=$id") || status=""
	state=$(printf '%s\n' "$status" | sed -n 's/.*"deploymentState"[[:space:]]*:[[:space:]]*"\([A-Z_]*\)".*/\1/p' | head -n 1)
	if [ -n "$state" ] && [ "$state" != "$last" ]; then
		say "deployment $id: $state"
		last=$state
	fi
	case $state in
	PUBLISHED)
		say "$name is published on Maven Central"
		exit 0
		;;
	FAILED)
		printf '%s\n' "$status" >&2
		fail "Central refused deployment $id"
		;;
	esac
	[ "$waited" -lt "$wait" ] ||
		fail "deployment $id is ${last:-of no known state} after $wait s; Central may still publish it (a re-run then uploads nothing)"
	sleep "$poll"
	waited=$((waited + poll))
done
