#!/usr/bin/env bash
set -euo pipefail

BLOOD_VERSION=0.0.22
BLOOD_SHA256=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b
LLVM_VERSION=1:21.1.8-6ubuntu1
DEBS="
clang-21 792701d9c82e5f237879cc0bda552d8a127ea24b0c7d520e815aff14bd314b03
libclang-cpp21 53687c45a0a4d9eac7dc1f70b2c098a9b4994f2c12d66518b26fc7f7a09bba49
libclang-common-21-dev c7188f593d77017a4ebb6fea76bb4b5180a3e5a1e7b9f0e3dbd5f5abf7e7183e
llvm-21-linker-tools 51e9cecdb44252d9fed8209ce8d3194455210905068fbbf7c08dd016e3ed4b8f
libllvm21 9e758998dcb4aa27abbe64f2dee7bc490d9eb0721afa334a82a2b1bf6c7648f9
lld-21 eb4f4208329364938c91d958fcdc3226db032c88ae3529adce13c4f3983c0603
"
RUNTIME_PACKAGES="libedit2 libffi8 libxml2-16"

here=$(CDPATH='' cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pointer=$here/.toolchain

if [[ $(uname -sm) != "Linux x86_64" ]]; then
  echo "setup.sh: only Linux x86_64 is supported" >&2
  exit 1
fi

check_clang() {
  local libs=$1/clang/usr/lib/x86_64-linux-gnu tool output
  for tool in clang ld.lld; do
    if ! output=$(LD_LIBRARY_PATH=$libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} \
      "$1/clang/usr/lib/llvm-21/bin/$tool" --version 2>&1); then
      echo "setup.sh: $tool in $1 does not run:" >&2
      echo "$output" >&2
      echo "If a shared library is missing, run 'sudo apt-get install $RUNTIME_PACKAGES', then setup.sh again." >&2
      return 1
    fi
  done
}

if [[ -f $pointer && -f $(<"$pointer")/.complete ]]; then
  check_clang "$(<"$pointer")"
  echo "already set up: $(<"$pointer")"
  exit 0
fi

mkdir -p "$HOME/tmp"
root=$(mktemp -d "$HOME/tmp/minip2p-blood-toolchain.XXXXXX")
trap 'echo "setup.sh: failed, partial files left in $root" >&2' ERR
trap 'kill %1 2>/dev/null || true' EXIT
mkdir "$root/debs" "$root/clang" "$root/blood"

archive=blood-$BLOOD_VERSION-linux-x86_64.tar.gz
curl -fsSL --retry 3 -o "$root/$archive" \
  "https://github.com/anomalyco/blood/releases/download/v$BLOOD_VERSION/$archive" &
blood_download=$!
packages=()
while read -r package _; do
  [[ -z $package ]] || packages+=("$package=$LLVM_VERSION")
done <<<"$DEBS"
(cd "$root/debs" && apt-get download "${packages[@]}")
wait "$blood_download"

echo "$BLOOD_SHA256  $root/$archive" | sha256sum -c --quiet -
tar -xzf "$root/$archive" -C "$root/blood"
while read -r package sha256; do
  [[ -n $package ]] || continue
  deb=$(find "$root/debs" -name "${package}_*.deb")
  echo "$sha256  $deb" | sha256sum -c --quiet -
  dpkg -x "$deb" "$root/clang"
done <<<"$DEBS"

rm -r "${root:?}/debs" "${root:?}/${archive:?}"
check_clang "$root"
touch "$root/.complete"
echo "$root" >"$pointer"
echo "ready: $root"
