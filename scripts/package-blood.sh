#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 VERSION OUTDIR MACOS_LIBRARY" >&2
  exit 2
fi

version="$1"
outdir="$(realpath -m "$2")"
macos_library="$(realpath -m "$3")"
target=x86_64-unknown-linux-gnu
macos_target=aarch64-apple-darwin
repository="$(cd "$(dirname "$0")/.." && pwd)"
binding="$repository/bindings/blood"

die() {
  echo "package-blood: $*" >&2
  exit 1
}

[[ "$(uname -sm)" == "Linux x86_64" ]] || die "only Linux x86_64 is supported"
os_name="$(. /etc/os-release && [[ "$ID" == ubuntu ]] && echo "$PRETTY_NAME")" ||
  die "only Ubuntu is supported"
glibc="$(getconf GNU_LIBC_VERSION)" || die "glibc is required"
[[ ! -e "$outdir" || (-d "$outdir" && -z "$(ls -A "$outdir")") ]] ||
  die "output directory is not empty: $outdir"
[[ -s "$macos_library" ]] || die "no macOS library (see build-blood-macos.sh): $macos_library"

cd "$repository"
crate_version="$(cargo metadata --locked --no-deps --format-version 1 \
  | jq -r '.packages[] | select(.name == "minip2p-blood-cabi") | .version')"
[[ "$version" == "$crate_version" ]] ||
  die "version $version does not match the workspace version $crate_version"

blood_version="$(sed -n 's/^ *toolchain: "\(.*\)"$/\1/p' "$binding/workspace.blood")"
[[ -n "$blood_version" ]] || die "no toolchain version in workspace.blood"
commit="$(git rev-parse HEAD)"
[[ -z "$(git status --porcelain)" ]] ||
  echo "package-blood: warning: uncommitted changes are packaged as $commit" >&2

cargo build --release --locked --target "$target" -p minip2p-blood-cabi >&2

mkdir -p "$outdir/lib/linux-x86_64" "$outdir/lib/macos-arm64"
library="$outdir/lib/linux-x86_64/libminip2p_blood_cabi.a"
packaged_macos_library="$outdir/lib/macos-arm64/libminip2p_blood_cabi.a"
install -m 0644 "$macos_library" "$packaged_macos_library"
strip --strip-debug -o "$library" \
  "${CARGO_TARGET_DIR:-target}/$target/release/libminip2p_blood_cabi.a"
chmod 0644 "$library"
install -m 0644 LICENSE "$outdir/LICENSE"

mit_body() {
  sed -n '/^Permission is hereby granted/,$p' "$1" | tr -s '[:space:]' ' '
}

mit="$(mit_body LICENSE)"
declare -A manifests
while IFS=$'\t' read -r crate manifest; do
  manifests[$crate]="$manifest"
done < <(cargo metadata --locked --format-version 1 --filter-platform "$target" \
    --filter-platform "$macos_target" \
  | jq -r '.packages[] | select(.source != null) | "\(.name) v\(.version)\t\(.manifest_path)"')
crates="$(cargo tree --locked -p minip2p-blood-cabi --target "$target" --target "$macos_target" \
  -e normal,no-proc-macro --prefix none --no-dedupe -f '{p}' | grep -v -e ' (/' -e '^$' | LC_ALL=C sort -u)"
mit_notices="" other_notices=""
while read -r crate; do
  root="$(dirname "${manifests[$crate]:?no manifest for $crate}")"
  files="$(find "$root" -type f \( -iname 'LICENSE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) \
    | LC_ALL=C sort)"
  [[ -n "$files" ]] || die "$crate has no license file"
  while read -r file; do
    chosen="$(find "$(dirname "$file")" -maxdepth 1 -iname 'LICENSE-MIT*' -print -quit)"
    [[ -z "$chosen" || "$file" == "$chosen" || "${file##*/}" == NOTICE* ]] || continue
    name="${crate/ v/ } (${file#"$root/"})"
    if [[ "$(mit_body "$file")" == "$mit" ]]; then
      copyright="$(sed -e '/^Permission is hereby granted/,$d' \
        -e 's/\r$//' -e '/^[[:space:]]*$/d' -e 's/^[[:space:]]*/  /' "$file")"
      mit_notices+="$name"$'\n'"${copyright:-  (no copyright notice in the license)}"$'\n'
    else
      other_notices+=$'\n'"$name"$'\n'"${name//?/-}"$'\n\n'"$(tr -d '\r' <"$file")"$'\n'
    fi
  done <<<"$files"
done <<<"$crates"
{
  cat "$binding/dist/NOTICE"
  printf '\n%s%s' "$mit_notices" "$other_notices"
} >"$outdir/NOTICE"

for source in "$binding"/minip2p/*.blood; do
  name="$(basename "$source")"
  case "$name" in
    *_tests.blood) ;;
    package.blood)
      {
        echo '/// `minip2p`: experimental libp2p endpoints over loopback QUIC, with a prebuilt native library.'
        sed -e '/^\/\/\//d' \
          -e "s/^    name: \"minip2p\"\$/&\n    version: \"$version\"/" \
          -e '/^ *linux:/s|Link {|& lib_dirs: ["lib/linux-x86_64"],|' \
          -e '/^ *macos:/s|Link {|& lib_dirs: ["lib/macos-arm64"],|' "$source"
      } >"$outdir/$name"
      ;;
    *)
      sed -e '/^ *\/\/ /d' -e 's/, described in `bindings\/blood\/ABI.md`//' \
        "$source" >"$outdir/$name"
      ;;
  esac
done
grep -qF "version: \"$version\"" "$outdir/package.blood" || die "package.blood has no version"
for platform in linux-x86_64 macos-arm64; do
  grep -qF "lib_dirs: [\"lib/$platform\"]" "$outdir/package.blood" ||
    die "package.blood has no lib_dirs for $platform"
done
if grep -nE 'bindings/|LIBRARY_PATH' "$outdir"/*.blood >&2; then
  die "the packaged sources mention paths of the source repository"
fi

sed -e "s|@VERSION@|$version|g" \
  -e "s|@BLOOD@|$blood_version|g" \
  -e "s|@BUILD_OS@|$os_name|g" \
  -e "s|@GLIBC@|${glibc#glibc }|g" \
  -e "s|@COMMIT@|$commit|g" \
  -e "s|@RUSTC@|$(rustc --version)|g" \
  -e "s|@SHA256@|$(sha256sum "$library" | cut -d' ' -f1)|g" \
  -e "s|@MACOS_SHA256@|$(sha256sum "$packaged_macos_library" | cut -d' ' -f1)|g" \
  "$binding/dist/README.md" >"$outdir/README.md"

echo "$outdir"
