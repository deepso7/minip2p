#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 VERSION OUTDIR|--published" >&2
  exit 2
fi

version="$1"
package="$2"
repository="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/minip2p-blood-package.XXXXXX")"
trap 'rm -rf "$work"' EXIT

unset LIBRARY_PATH
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export BLOOD_PKG_CACHE="$work/cache"

mkdir "$work/bin" "$work/consumer"
for tool in cargo rustc; do
  printf '#!/bin/sh\necho "a consumer must not need %s" >&2\nexit 1\n' "$tool" >"$work/bin/$tool"
  chmod 0755 "$work/bin/$tool"
done
export PATH="$work/bin:$PATH"

if [[ "$package" == --published ]]; then
  source=("github:deepso7/minip2p-blood@v$version")
else
  mkdir "$work/package"
  cp -R "$package/." "$work/package"
  git -C "$work/package" init --quiet
  git -C "$work/package" add --all --force
  git -C "$work/package" -c user.name=test -c user.email=test@localhost \
    commit --quiet --message "v$version"
  git -C "$work/package" tag "v$version"
  source=("file://$work/package" --tag "v$version")
fi

cp "$repository"/bindings/blood/echo/*.blood "$work/consumer"
cat >"$work/consumer/package.blood" <<'MANIFEST'
Package {
    name: "echo"
    entry: "echo.main"
}
MANIFEST

cd "$work/consumer"
blood pkg add "${source[@]}" --name minip2p --allow-ffi
cat package.blood package.lock
blood build echo.main -o "$work/echo"
output="$("$work/echo")"
echo "$output"
[[ "$output" == *"every byte checked"* ]]
blood test
