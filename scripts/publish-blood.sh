#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: scripts/publish-blood.sh <version> <package-dir> <source-sha>
       scripts/publish-blood.sh --verify <version> <source-sha>

Publish a staged Blood package to deepso7/minip2p-blood as `main` and the tag
v<version>, or check a published tag without credentials. Published tags never
change: publishing one again succeeds if it came from the same source commit
and fails otherwise.

Environment:
  BLOOD_DEPLOY_KEY      SSH private key with write access to the package
                        repository (required to publish to GitHub)
  MINIP2P_BLOOD_REMOTE  Another Git remote, such as a scratch bare repository
USAGE
}

die() {
  echo "publish-blood: $*" >&2
  exit 1
}

deploy_key="${BLOOD_DEPLOY_KEY:-}"
unset BLOOD_DEPLOY_KEY

verify=false
if [[ "${1:-}" == "--verify" ]]; then
  verify=true
  shift
fi
if [[ "$verify" == true && $# -eq 2 ]]; then
  version="$1" package_dir="" source_sha="$2"
elif [[ "$verify" == false && $# -eq 3 ]]; then
  version="$1" package_dir="$2" source_sha="$3"
else
  usage >&2
  exit 2
fi

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must look like 0.17.0, without a v"
[[ "$source_sha" =~ ^[0-9a-f]{40}$ ]] || die "source SHA must be a full lowercase commit SHA"

tag="v$version"
archives=(lib/{linux-x86_64,macos-arm64}/libminip2p_blood_cabi.a)
github_ssh=git@github.com:deepso7/minip2p-blood.git
github_https=https://github.com/deepso7/minip2p-blood.git

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
git init --quiet --bare --initial-branch=main "$work/repo"

pkg_git() {
  git --git-dir="$work/repo" "$@"
}

trailer() {
  pkg_git log -1 --format="%(trailers:key=$2,valueonly,separator=%x2C)" "$1"
}

check_published_tag() {
  local published size archive
  pkg_git fetch --quiet --depth=1 --no-tags "$remote" "+refs/tags/$tag:refs/tags/$tag" ||
    die "could not fetch $tag from $remote"
  published="$(trailer "refs/tags/$tag" Package-Version)"
  [[ "$published" == "$version" ]] ||
    die "$tag in $remote says it is version '${published:-unknown}', expected $version"
  published="$(trailer "refs/tags/$tag" Source-Commit)"
  [[ "$published" == "$source_sha" ]] ||
    die "$tag in $remote was built from '${published:-unknown}', expected $source_sha"
  pkg_git cat-file -e "refs/tags/$tag:package.blood" 2>/dev/null || die "$tag has no package.blood"
  for archive in "${archives[@]}"; do
    size="$(pkg_git cat-file -s "refs/tags/$tag:$archive" 2>/dev/null)" || die "$tag has no $archive"
    ((size > 0)) || die "$archive is empty in $tag"
  done
}

if [[ "$verify" == true ]]; then
  remote="${MINIP2P_BLOOD_REMOTE:-$github_https}"
  check_published_tag
  echo "publish-blood: $tag is published from $source_sha"
  exit 0
fi

[[ -d "$package_dir" ]] || die "no such package directory: $package_dir"
package_dir="$(cd "$package_dir" && pwd)"
for file in package.blood README.md LICENSE NOTICE "${archives[@]}"; do
  [[ -s "$package_dir/$file" ]] || die "missing or empty in the package: $file"
done
for archive in "${archives[@]}"; do
  [[ "$(head -c 7 "$package_dir/$archive")" == '!<arch>' ]] || die "$archive is not a static library"
done
unexpected="$(find "$package_dir" -mindepth 1 \( -name .git -o ! -type f ! -type d \) -print)"
[[ -z "$unexpected" ]] || die "the package may hold only regular files, found: $unexpected"
oversized="$(find "$package_dir" -type f -size +104857600c -print)"
[[ -z "$oversized" ]] || die "over GitHub's 100 MiB file limit: $oversized"

remote="${MINIP2P_BLOOD_REMOTE:-$github_ssh}"
if [[ -n "$deploy_key" ]]; then
  printf '%s\n' "$deploy_key" >"$work/key"
  echo "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" \
    >"$work/known_hosts"
  ssh_command=(
    ssh -F /dev/null -i "$work/key"
    -o BatchMode=yes
    -o IdentitiesOnly=yes
    -o IdentityAgent=none
    -o StrictHostKeyChecking=yes
    -o "UserKnownHostsFile=$work/known_hosts"
    -o GlobalKnownHostsFile=/dev/null
    -o HostKeyAlgorithms=ssh-ed25519
  )
  GIT_SSH_COMMAND="$(printf '%q ' "${ssh_command[@]}")"
  export GIT_SSH_COMMAND
elif [[ "$remote" == "$github_ssh" ]]; then
  die "BLOOD_DEPLOY_KEY is not set"
fi
unset deploy_key

refs="$(pkg_git ls-remote "$remote")" || die "could not read $remote"
remote_ref() {
  awk -v ref="$1" '$2 == ref { print $1 }' <<<"$refs"
}

if [[ -n "$(remote_ref "refs/tags/$tag")" ]]; then
  check_published_tag
  echo "publish-blood: $tag is already published from $source_sha; skipping"
  exit 0
fi

parent=()
if [[ -n "$(remote_ref refs/heads/main)" ]]; then
  pkg_git fetch --quiet --depth=1 --no-tags "$remote" refs/heads/main
  main_sha="$(pkg_git rev-parse FETCH_HEAD)"
  main_version="$(trailer "$main_sha" Package-Version)"
  [[ -n "$main_version" ]] || die "main in $remote was not published by this script"
  [[ "$main_version" != "$version" &&
    "$(printf '%s\n' "$main_version" "$version" | sort -V | tail -n 1)" == "$version" ]] ||
    die "main in $remote is already at $main_version; refusing to publish $version"
  parent=(-p "$main_sha")
elif [[ -n "$refs" ]]; then
  die "$remote has refs but no main branch"
fi

pkg_git --work-tree="$package_dir" add --all --force -- "$package_dir"
tree="$(pkg_git write-tree)"
export GIT_AUTHOR_NAME="github-actions[bot]"
export GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
commit="$(pkg_git commit-tree "$tree" "${parent[@]}" <<MESSAGE
minip2p for Blood $tag

Source-Repository: https://github.com/deepso7/minip2p
Source-Commit: $source_sha
Package-Version: $version
MESSAGE
)"
pkg_git update-ref "refs/tags/$tag" "$commit"

pkg_git push --atomic "$remote" "$commit:refs/heads/main" "refs/tags/$tag:refs/tags/$tag"
check_published_tag
echo "publish-blood: published $tag from $source_sha as $commit"
