#!/usr/bin/env bash
set -euo pipefail

BLOOD_VERSION=0.0.26
BLOOD_SHA256=48d8559540831112ae35d5699db990eec5176566eee8e3ac29505fd34e62c1e6
BLOOD_MACOS_SHA256=d057a989731a975d68da322a5cee546b72dff5a0553ae9a7df0bf3cdbe2bf028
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

case $(uname -sm) in
  "Linux x86_64") blood_platform=linux-x86_64 ;;
  "Darwin arm64")
    blood_platform=macos-arm64
    BLOOD_SHA256=$BLOOD_MACOS_SHA256
    ;;
  *)
    echo "setup.sh: only Linux x86_64 and macOS arm64 are supported" >&2
    exit 1
    ;;
esac

check_sha256() {
  if [[ $blood_platform == macos-arm64 ]]; then
    shasum -a 256 -c - >/dev/null
  else
    sha256sum -c --quiet -
  fi
}

check_clang() {
  if [[ $blood_platform == macos-arm64 ]]; then
    xcrun clang --version >/dev/null || {
      echo "setup.sh: install Apple's command line tools with 'xcode-select --install'" >&2
      return 1
    }
    return 0
  fi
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

if [[ -f $pointer ]]; then
  cached=$(<"$pointer")
  if [[ -f $cached/.complete && $(<"$cached/.complete") == "$BLOOD_VERSION" ]]; then
    check_clang "$cached"
    echo "already set up: $cached"
    exit 0
  fi
fi

mkdir -p "$HOME/tmp"
root=$(mktemp -d "$HOME/tmp/minip2p-blood-toolchain.XXXXXX")
trap 'echo "setup.sh: failed, partial files left in $root" >&2' ERR
trap 'kill %1 2>/dev/null || true' EXIT
mkdir "$root/blood"

archive=blood-$BLOOD_VERSION-$blood_platform.tar.gz
curl -fsSL --retry 3 -o "$root/$archive" \
  "https://github.com/anomalyco/blood/releases/download/v$BLOOD_VERSION/$archive" &
blood_download=$!
if [[ $blood_platform == linux-x86_64 ]]; then
  mkdir "$root/debs" "$root/clang"
  packages=()
  while read -r package _; do
    [[ -z $package ]] || packages+=("$package=$LLVM_VERSION")
  done <<<"$DEBS"
  (cd "$root/debs" && apt-get download "${packages[@]}")
  while read -r package sha256; do
    [[ -n $package ]] || continue
    deb=$(find "$root/debs" -name "${package}_*.deb")
    echo "$sha256  $deb" | check_sha256
    dpkg -x "$deb" "$root/clang"
  done <<<"$DEBS"
  rm -r "${root:?}/debs"
fi
wait "$blood_download"

echo "$BLOOD_SHA256  $root/$archive" | check_sha256
tar -xzf "$root/$archive" -C "$root/blood"

rm "${root:?}/${archive:?}"
check_clang "$root"
printf '%s\n' "$BLOOD_VERSION" >"$root/.complete"
echo "$root" >"$pointer"
echo "ready: $root"
