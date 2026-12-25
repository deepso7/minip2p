_blood_here=$(CDPATH='' cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
_blood_repo=$(cd "$_blood_here/../.." && pwd)
_blood_root=${MINIP2P_BLOOD_TOOLCHAIN:-$(cat "$_blood_here/.toolchain" 2>/dev/null || true)}
if [[ -z $_blood_root || ! -f $_blood_root/.complete ]]; then
  echo "env.sh: no Blood toolchain; run bindings/blood/setup.sh first" >&2
  unset _blood_here _blood_repo _blood_root
  return 1
fi

if [[ $(uname -s) == Darwin ]]; then
  BLOOD_CC=$(xcrun --find clang)
else
  BLOOD_CC=$_blood_root/clang/usr/lib/llvm-21/bin/clang
fi
export BLOOD_CC
export BLOOD_TOOLCHAIN=local
export BLOOD_TOOLCHAIN_AUTO=0
_blood_prepend() {
  case ":${!1:-}:" in
    *":$2:"*) ;;
    *) export "$1=$2${!1:+:${!1}}" ;;
  esac
}
if [[ -d $_blood_root/clang ]]; then
  _blood_prepend PATH "$_blood_root/clang/usr/lib/llvm-21/bin"
  _blood_prepend LD_LIBRARY_PATH "$_blood_root/clang/usr/lib/x86_64-linux-gnu"
fi
_blood_prepend PATH "$_blood_root/blood"
_blood_target=${CARGO_TARGET_DIR:-target}
[[ $_blood_target == /* ]] || _blood_target=$_blood_repo/$_blood_target
_blood_prepend LIBRARY_PATH "$_blood_target/release"
unset -f _blood_prepend
unset _blood_here _blood_repo _blood_root _blood_target
