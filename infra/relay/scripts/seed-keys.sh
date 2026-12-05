#!/usr/bin/env bash
set -euo pipefail

HUB_REGION="${HUB_REGION:-ap-south-1}"
SSM_PREFIX="${SSM_PREFIX:-/minip2p/relay}"
IDENTITY_FILE=""
IDENTITY_SSH=""
REGIONS=()

usage() {
  cat <<'EOF'
Usage: seed-keys.sh [options] [region ...]

Seeds the shared public identity key and per-region mesh backbone keys into
AWS SSM Parameter Store in HUB_REGION (default: ap-south-1). Existing keys are
never overwritten; missing or mismatched public mesh-peer-id parameters are
repaired from the stored backbone key.

Options:
  --identity-file PATH   Upload local identity.key (64-hex seed or 136-hex PrivateKey) to SSM
  --from-ssh TARGET      Read /var/lib/minip2p-relay/identity.key via ssh TARGET
  --hub-region REGION    SSM hub region (default: ap-south-1)
  --ssm-prefix PREFIX    SSM path prefix (default: /minip2p/relay)
  -h, --help             Show this help

Default regions when none are passed: ap-south-1 eu-central-1 us-east-1
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --identity-file)
      IDENTITY_FILE="$2"
      shift 2
      ;;
    --from-ssh)
      IDENTITY_SSH="$2"
      shift 2
      ;;
    --hub-region)
      HUB_REGION="$2"
      shift 2
      ;;
    --ssm-prefix)
      SSM_PREFIX="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      REGIONS+=("$1")
      shift
      ;;
  esac
done

if [ "${#REGIONS[@]}" -eq 0 ]; then
  REGIONS=(ap-south-1 eu-central-1 us-east-1)
fi

if [ -n "$IDENTITY_FILE" ] && [ -n "$IDENTITY_SSH" ]; then
  echo "pass at most one of --identity-file or --from-ssh" >&2
  exit 2
fi

for cmd in aws python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

tmp_dir="$(mktemp -d)"
chmod 700 "$tmp_dir"
trap 'rm -rf "$tmp_dir"' EXIT

derive_peer_id_from_file() {
  python3 - "$1" "${2:-}" <<'PY'
import hashlib, sys

P = (1 << 255) - 19
D = (-121665 * pow(121666, P - 2, P)) % P
K = (2 * D) % P

def recover_x(y):
    x2 = ((y * y - 1) * pow(D * y * y + 1, P - 2, P)) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if x & 1:
        x = P - x
    return x

BY = (4 * pow(5, P - 2, P)) % P
BX = recover_x(BY)
B = (BX, BY, 1, (BX * BY) % P)

def add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * K * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)

def scalarmult(pt, scalar):
    acc = (0, 1, 1, 0)
    cur = pt
    while scalar > 0:
        if scalar & 1:
            acc = add(acc, cur)
        cur = add(cur, cur)
        scalar >>= 1
    return acc

def encode_point(pt):
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x = (x * zi) % P
    y = (y * zi) % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def base58btc(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(data, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(alphabet[rem])
    for b in data:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    raw = handle.read().strip()
seed = bytes.fromhex(raw)
expected_pub = None
if len(seed) == 68 and seed[:4] == bytes([0x08, 0x01, 0x12, 0x40]):
    expected_pub = seed[36:68]
    seed = seed[4:36]
if len(seed) != 32:
    raise SystemExit("expected an Ed25519 key: a 64-hex seed or a 136-hex libp2p PrivateKey protobuf")
digest = bytearray(hashlib.sha512(seed).digest())
digest[0] &= 248
digest[31] = (digest[31] & 63) | 64
scalar = int.from_bytes(digest[:32], "little")
pub = encode_point(scalarmult(B, scalar))
if expected_pub is not None and pub != expected_pub:
    raise SystemExit("Ed25519 PrivateKey protobuf public key does not match seed")
if len(sys.argv) > 2 and sys.argv[2]:
    import os
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(seed.hex())
multihash = bytes([0x00, 0x24, 0x08, 0x01, 0x12, 0x20]) + pub
print(base58btc(multihash))
PY
}

generate_secret_to_file() {
  local dest="$1"
  python3 - "$dest" <<'PY'
import os, secrets, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    handle.write(secrets.token_bytes(32).hex())
PY
}

ssm_exists() {
  local err_file="$tmp_dir/ssm-exists.err"
  if aws ssm get-parameter --region "$HUB_REGION" --name "$1" --query 'Parameter.Name' --output text >/dev/null 2>"$err_file"; then
    return 0
  fi
  if grep -q 'ParameterNotFound' "$err_file"; then
    return 1
  fi
  cat "$err_file" >&2
  exit 1
}

ssm_get_secret_to_file() {
  local name="$1"
  local dest="$2"
  (
    umask 077
    aws ssm get-parameter --region "$HUB_REGION" --name "$name" --with-decryption --query 'Parameter.Value' --output text | tr -d '[:space:]' > "$dest"
  )
}

ssm_put_secret_file() {
  local name="$1"
  local src="$2"
  aws ssm put-parameter --region "$HUB_REGION" --name "$name" --type SecureString --value "file://${src}" >/dev/null
}

seed_identity() {
  local param="${SSM_PREFIX}/identity-key"
  local secret_file="$tmp_dir/identity.key"
  local peer_id

  if ssm_exists "$param"; then
    ssm_get_secret_to_file "$param" "$secret_file"
    peer_id="$(derive_peer_id_from_file "$secret_file")"
    rm -f "$secret_file"
    printf 'identity-key: kept existing (%s)\n' "$peer_id"
    return
  fi

  if [ -n "$IDENTITY_FILE" ]; then
    (
      umask 077
      tr -d '[:space:]' < "$IDENTITY_FILE" > "$secret_file"
    )
  elif [ -n "$IDENTITY_SSH" ]; then
    (
      umask 077
      ssh "$IDENTITY_SSH" 'sudo cat /var/lib/minip2p-relay/identity.key' | tr -d '[:space:]' > "$secret_file"
    )
  else
    echo "identity key not in SSM at $param; pass --identity-file PATH or --from-ssh TARGET" >&2
    exit 1
  fi

  local normalized_file="$tmp_dir/identity.seed"
  peer_id="$(derive_peer_id_from_file "$secret_file" "$normalized_file")"
  ssm_put_secret_file "$param" "$normalized_file"
  rm -f "$secret_file" "$normalized_file"
  printf 'identity-key: stored in %s (%s)\n' "$param" "$peer_id"
}

sync_peer_id_param() {
  local id_param="$1"
  local expected_id="$2"
  PEER_ID_ACTION="kept"
  if ssm_exists "$id_param"; then
    local raw
    raw="$(aws ssm get-parameter --region "$HUB_REGION" --name "$id_param" --output json)"
    if python3 -c 'import json, sys; raise SystemExit(0 if json.loads(sys.argv[1])["Parameter"]["Value"] == sys.argv[2] else 1)' "$raw" "$expected_id"; then
      return 0
    fi
    aws ssm put-parameter --region "$HUB_REGION" --name "$id_param" --type String --value "$expected_id" --overwrite >/dev/null
    PEER_ID_ACTION="synced"
    return 0
  fi
  aws ssm put-parameter --region "$HUB_REGION" --name "$id_param" --type String --value "$expected_id" >/dev/null
  PEER_ID_ACTION="created"
}

seed_mesh_region() {
  local region="$1"
  local key_param="${SSM_PREFIX}/mesh-key/${region}"
  local id_param="${SSM_PREFIX}/mesh-peer-id/${region}"
  local secret_file="$tmp_dir/mesh-${region}.key"
  local peer_id

  if ssm_exists "$key_param"; then
    ssm_get_secret_to_file "$key_param" "$secret_file"
    peer_id="$(derive_peer_id_from_file "$secret_file")"
    rm -f "$secret_file"
    sync_peer_id_param "$id_param" "$peer_id"
    if [ "$PEER_ID_ACTION" = "kept" ]; then
      printf 'mesh-key[%s]: kept existing (%s)\n' "$region" "$peer_id"
    else
      printf 'mesh-key[%s]: kept existing, %s %s (%s)\n' "$region" "$PEER_ID_ACTION" "$id_param" "$peer_id"
    fi
    return
  fi

  generate_secret_to_file "$secret_file"
  peer_id="$(derive_peer_id_from_file "$secret_file")"
  ssm_put_secret_file "$key_param" "$secret_file"
  rm -f "$secret_file"
  sync_peer_id_param "$id_param" "$peer_id"
  printf 'mesh-key[%s]: generated and stored (%s)\n' "$region" "$peer_id"
}

seed_identity
for region in "${REGIONS[@]}"; do
  seed_mesh_region "$region"
done
