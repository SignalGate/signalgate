#!/bin/sh
# The PHP client's release: Packagist follows the mirror repository
# SignalGate/signalgate-oss-php, whose root is clients/php. This pushes
# clients/php of the release commit (HEAD) to the mirror's main and tags it
# vX.Y.Z there. release.yml's php-mirror job runs it; --dry-run does all
# but the push.
#
#   scripts/php-mirror.sh [--dry-run] MIRROR X.Y.Z
#
# The mirror's history is clients/php's own: each commit of HEAD's
# first-parent history whose clients/php differs from the one before becomes
# a commit whose tree is clients/php, with the original author, committer,
# dates and message. That split comes out the same on every run, so the next
# release's split extends this one's and its push is a fast-forward. Nothing
# is forced: a mirror whose main holds a commit the split lacks has
# diverged (unless main is a later release's split, which that release
# tagged), and a vX.Y.Z tag of the mirror at another commit is never moved;
# either fails the run before anything is pushed, and git refuses a push
# that is not a fast-forward anyway. A run for a release the mirror holds
# already pushes nothing. The split needs HEAD's whole history (a full
# clone).
#
# PHP_MIRROR_TOKEN, when set, is the token git pushes with (as
# x-access-token), read by a credential helper of this run alone: it is in
# no URL, argument or file.
set -eu

semver='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'
prefix=clients/php

fail() { echo "php-mirror: $*" >&2; exit 1; }
say() { echo "php-mirror: $*"; }

dry=false
if [ "${1-}" = --dry-run ]; then
	dry=true
	shift
fi
[ $# -eq 2 ] || fail "usage: scripts/php-mirror.sh [--dry-run] MIRROR X.Y.Z"
mirror=$1 version=$2
printf '%s\n' "$version" | grep -qxE "$semver" ||
	fail "the version is not MAJOR.MINOR.PATCH with an optional pre-release (no leading v)"
tag=v$version

cd "$(git rev-parse --show-toplevel)"
[ "$(git rev-parse --is-shallow-repository)" = false ] ||
	fail "the clone is shallow; the split needs the whole history (actions/checkout with fetch-depth: 0)"
head=$(git rev-parse --verify HEAD^{commit})
want=$(git rev-parse --verify --quiet "$head:$prefix") && [ "$(git cat-file -t "$want")" = tree ] ||
	fail "HEAD has no directory $prefix"

# The split: one commit per change of clients/php along the first parents.
# commit-tree signs nothing and records no encoding, whatever the git
# configuration says, so the same history gives the same commits.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
git rev-list --first-parent --reverse "$head" | sed "s|.*|&:$prefix &|" |
	git cat-file --batch-check='%(objectname) %(objecttype) %(rest)' > "$work/trees"
split="" last=""
while read -r tree type commit; do
	[ "$type" = tree ] && [ "$tree" != "$last" ] || continue
	git log -1 --date=raw --format='%an%n%ae%n%ad%n%cn%n%ce%n%cd' "$commit" > "$work/ident"
	{
		IFS= read -r an
		IFS= read -r ae
		IFS= read -r ad
		IFS= read -r cn
		IFS= read -r ce
		IFS= read -r cd
	} < "$work/ident"
	git cat-file commit "$commit" | sed '1,/^$/d' > "$work/message"
	split=$(GIT_AUTHOR_NAME=$an GIT_AUTHOR_EMAIL=$ae GIT_AUTHOR_DATE=$ad \
		GIT_COMMITTER_NAME=$cn GIT_COMMITTER_EMAIL=$ce GIT_COMMITTER_DATE=$cd \
		git -c i18n.commitEncoding=UTF-8 commit-tree --no-gpg-sign "$tree" ${split:+-p "$split"} < "$work/message")
	last=$tree
done < "$work/trees"
[ -n "$split" ] && [ "$(git rev-parse "$split^{tree}")" = "$want" ] ||
	fail "the split of $prefix does not end at HEAD's $prefix"
say "$prefix of $head is $split on the mirror"

# The token, when there is one, through a helper of this run alone; no
# helper of the user's or the machine's answers, and git never prompts.
if [ -n "${PHP_MIRROR_TOKEN-}" ]; then
	set -- -c credential.helper= \
		-c 'credential.helper=!f() { test "$1" = get || return 0; echo username=x-access-token; echo "password=$PHP_MIRROR_TOKEN"; }; f'
else
	set --
fi
GIT_TERMINAL_PROMPT=0
export GIT_TERMINAL_PROMPT

refs=$(git "$@" ls-remote "$mirror" refs/heads/main "refs/tags/$tag") || fail "cannot read the mirror's refs"
remote_main=$(printf '%s\n' "$refs" | awk '$2 == "refs/heads/main" { print $1 }')
remote_tag=$(printf '%s\n' "$refs" | awk -v r="refs/tags/$tag" '$2 == r { print $1 }')

if [ -n "$remote_tag" ] && [ "$remote_tag" != "$split" ]; then
	fail "the mirror's tag $tag is $remote_tag, not $split: a tag is never moved"
fi
push=""
if [ -z "$remote_main" ]; then
	push="$split:refs/heads/main"
elif [ "$remote_main" != "$split" ]; then
	git "$@" fetch --quiet --no-tags "$mirror" refs/heads/main || fail "cannot fetch the mirror's main"
	remote_main=$(git rev-parse --verify FETCH_HEAD^{commit})
	if git merge-base --is-ancestor "$remote_main" "$split"; then
		push="$split:refs/heads/main"
	elif ! git merge-base --is-ancestor "$split" "$remote_main"; then
		fail "the mirror's main ($remote_main) holds commits the split of $prefix lacks: it has diverged, and nothing is forced"
	else
		# main is ahead: a later release's split, which that release tagged.
		git "$@" ls-remote --tags "$mirror" 'refs/tags/v*' | awk '{ print $1 }' | grep -qxF "$remote_main" ||
			fail "the mirror's main ($remote_main) is ahead of this split at a commit no release tag names: it has diverged, and nothing is forced"
	fi
fi
[ -n "$remote_tag" ] || push="${push:+$push }$split:refs/tags/$tag"

if [ -z "$push" ]; then
	say "the mirror holds $tag already: nothing to push"
	exit 0
fi
if $dry; then
	say "dry run: nothing pushed (the push is $push)"
	exit 0
fi
# shellcheck disable=SC2086 # $push is one or two refspecs
git "$@" push --atomic "$mirror" $push
say "pushed $push"
