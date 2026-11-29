#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOFU_DIR="$(cd "$SCRIPT_DIR/../tofu" && pwd)"

usage() {
  cat <<'EOF'
Usage: deploy.sh <command> [args]

Manages the OpenTofu-provisioned relay mesh over AWS SSM (no SSH required).

Commands:
  status              Show version, service state, TLS expiry, and mesh links on every node
  upgrade VERSION     Rolling upgrade one region at a time, waiting for mesh sync
  sync-config         Push OpenTofu-rendered relay.toml one region at a time
  shell REGION        Open an interactive SSM Session Manager shell on REGION
  logs REGION [N]     Print the last N (default 80) minip2p-relay journal lines on REGION
EOF
}

for cmd in aws tofu jq base64 python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

tmp_dir="$(mktemp -d)"
chmod 700 "$tmp_dir"
trap 'rm -rf "$tmp_dir"' EXIT

run_with_timeout() {
  local seconds="$1"
  shift
  python3 - "$seconds" "$@" <<'PY'
import subprocess, sys
timeout = int(sys.argv[1])
try:
    completed = subprocess.run(sys.argv[2:], timeout=timeout)
    raise SystemExit(completed.returncode)
except subprocess.TimeoutExpired:
    raise SystemExit(124)
PY
}

load_fleet_json() {
  tofu -chdir="$TOFU_DIR" output -json
}

read_regions() {
  local fleet="$1"
  local regions_text r
  regions_text="$(printf '%s' "$fleet" | jq -er '.nodes.value | keys[]')"
  REGIONS=()
  while IFS= read -r r; do
    [ -n "$r" ] && REGIONS+=("$r")
  done <<< "$regions_text"
  if [ "${#REGIONS[@]}" -eq 0 ]; then
    echo "no relay nodes found in OpenTofu outputs" >&2
    exit 1
  fi
}

peer_backbone_ids_for_region() {
  local fleet="$1"
  local self_region="$2"
  printf '%s' "$fleet" | jq -er --arg self "$self_region" '[.nodes.value | to_entries[] | select(.key != $self) | .value.backbone_peer_id] | join(" ")'
}

run_ssm_shell() {
  local region="$1"
  local instance_id="$2"
  local body="$3"
  local script params_json command_id now deadline not_found_deadline remaining read_timeout
  local inv_json inv_err status stdout stderr

  script="$(printf '#!/usr/bin/env bash\nset -euo pipefail\n%s\n' "$body")"
  params_json="$(jq -nc --arg cmd "$script" '{commands: [$cmd], executionTimeout: ["240"]}')"
  command_id="$(aws ssm send-command \
    --region "$region" \
    --cli-connect-timeout 10 \
    --cli-read-timeout 30 \
    --timeout-seconds 300 \
    --instance-ids "$instance_id" \
    --document-name AWS-RunShellScript \
    --parameters "$params_json" \
    --query 'Command.CommandId' \
    --output text)"

  now="$(date +%s)"
  not_found_deadline="$(( now + 30 ))"
  deadline="$(( now + 300 ))"

  inv_err="$tmp_dir/ssm-${region}-${instance_id}.err"

  while true; do
    now="$(date +%s)"
    remaining="$(( deadline - now ))"
    if [ "$remaining" -le 0 ]; then
      echo "SSM command timed out on $region ($instance_id): command_id=$command_id" >&2
      return 1
    fi
    read_timeout="$remaining"
    if [ "$read_timeout" -gt 30 ]; then
      read_timeout=30
    fi

    local rc=0
    inv_json="$(run_with_timeout "$read_timeout" aws ssm get-command-invocation \
      --region "$region" \
      --cli-connect-timeout 10 \
      --cli-read-timeout "$read_timeout" \
      --command-id "$command_id" \
      --instance-id "$instance_id" \
      --output json 2>"$inv_err")" || rc="$?"
    if [ "$rc" -ne 0 ]; then
      if [ "$rc" -eq 124 ]; then
        echo "SSM poll timed out on $region ($instance_id): command_id=$command_id" >&2
        return 1
      fi
      now="$(date +%s)"
      if grep -q 'InvocationDoesNotExist' "$inv_err" && [ "$now" -le "$not_found_deadline" ]; then
        sleep 2
        continue
      fi
      echo "SSM get-command-invocation failed on $region ($instance_id) command_id=$command_id:" >&2
      cat "$inv_err" >&2
      return 1
    fi

    status="$(printf '%s' "$inv_json" | jq -r '.Status')"
    case "$status" in
      Pending|InProgress|Delayed)
        sleep 2
        ;;
      Success)
        printf '%s' "$inv_json" | jq -r '.StandardOutputContent'
        return 0
        ;;
      *)
        stdout="$(printf '%s' "$inv_json" | jq -r '.StandardOutputContent // empty')"
        stderr="$(printf '%s' "$inv_json" | jq -r '.StandardErrorContent // empty')"
        echo "SSM command failed on $region ($instance_id) command_id=$command_id: status=$status" >&2
        [ -n "$stdout" ] && printf '%s\n' "$stdout" >&2
        [ -n "$stderr" ] && printf '%s\n' "$stderr" >&2
        return 1
        ;;
    esac
  done
}

wait_for_sync_script() {
  local expected_ids="$1"
  local expected_count="$2"
  cat <<EOF
expected_ids='${expected_ids}'
expected_count=${expected_count}
synced=0
inv=""
for _ in \$(seq 1 30); do
  if systemctl is-active --quiet minip2p-relay; then
    inv="\$(systemctl show -p InvocationID --value minip2p-relay)"
    if [ "\$expected_count" -eq 0 ]; then
      echo "service active (standalone)"
      exit 0
    fi
    if [ -n "\$inv" ]; then
      synced=\$(journalctl _SYSTEMD_INVOCATION_ID="\$inv" --no-pager -o cat | awk -v expected="\$expected_ids" '
        BEGIN { n = split(expected, list, " ") }
        /\[relay\] mesh member=[^ ]+ (up|down|synced)/ {
          for (i = 1; i <= NF; i++) {
            if (substr(\$i, 1, 7) == "member=") {
              peer = substr(\$i, 8)
              state[peer] = \$(i + 1)
              break
            }
          }
        }
        END {
          ok = 0
          for (i = 1; i <= n; i++) {
            if (state[list[i]] == "synced") ok++
          }
          print ok
        }
      ')
      if [ "\$synced" -ge "\$expected_count" ] && [ "\$(systemctl show -p InvocationID --value minip2p-relay)" = "\$inv" ]; then
        echo "synced \$synced/\$expected_count peers"
        exit 0
      fi
    fi
  fi
  sleep 2
done
echo "timed out waiting for \$expected_count synced mesh peers (saw \$synced)" >&2
if [ -n "\$inv" ]; then
  journalctl _SYSTEMD_INVOCATION_ID="\$inv" -n 40 --no-pager >&2
fi
exit 1
EOF
}

cmd_status() {
  local fleet region instance_id
  fleet="$(load_fleet_json)"
  read_regions "$fleet"

  for region in "${REGIONS[@]}"; do
    instance_id="$(printf '%s' "$fleet" | jq -er --arg r "$region" '.nodes.value[$r].instance_id')"
    printf '=== %s (%s) ===\n' "$region" "$instance_id"
    run_ssm_shell "$region" "$instance_id" '
printf "service: %s\n" "$(systemctl is-active minip2p-relay || true)"
printf "binary:  %s\n" "$(/usr/local/bin/minip2p-relay --version 2>/dev/null || echo unknown)"
if [ -f /etc/minip2p-relay/tls/fullchain.pem ]; then
  printf "tls:     %s\n" "$(openssl x509 -noout -enddate -in /etc/minip2p-relay/tls/fullchain.pem)"
else
  printf "tls:     missing\n"
fi
inv="$(systemctl show -p InvocationID --value minip2p-relay)"
if [ -n "$inv" ]; then
  journalctl _SYSTEMD_INVOCATION_ID="$inv" --no-pager -o cat | { grep -E "peer=|webtransport=|mesh (listening|member=)" || true; } | tail -n 12
fi
'
  done
}

cmd_upgrade() {
  local version="${1:?usage: deploy.sh upgrade VERSION}"
  version="${version#v}"
  local fleet region instance_id expected_peers expected_ids sync_check
  fleet="$(load_fleet_json)"
  read_regions "$fleet"
  expected_peers="$(( ${#REGIONS[@]} - 1 ))"

  for region in "${REGIONS[@]}"; do
    instance_id="$(printf '%s' "$fleet" | jq -er --arg r "$region" '.nodes.value[$r].instance_id')"
    expected_ids="$(peer_backbone_ids_for_region "$fleet" "$region")"
    sync_check="$(wait_for_sync_script "$expected_ids" "$expected_peers")"
    printf '==> upgrading %s (%s) to v%s\n' "$region" "$instance_id" "$version"
    run_ssm_shell "$region" "$instance_id" "
curl -fsSL https://minip2p.com/install/relay.sh | MINIP2P_VERSION='${version}' sh
minip2p-relay service restart
${sync_check}
"
  done
}

cmd_sync_config() {
  local fleet region instance_id expected_peers expected_ids relay_toml_b64 sync_check
  fleet="$(load_fleet_json)"
  read_regions "$fleet"
  expected_peers="$(( ${#REGIONS[@]} - 1 ))"
  relay_toml_b64="$(printf '%s' "$fleet" | jq -er '.relay_toml.value' | base64 | tr -d '\n')"

  for region in "${REGIONS[@]}"; do
    instance_id="$(printf '%s' "$fleet" | jq -er --arg r "$region" '.nodes.value[$r].instance_id')"
    expected_ids="$(peer_backbone_ids_for_region "$fleet" "$region")"
    sync_check="$(wait_for_sync_script "$expected_ids" "$expected_peers")"
    printf '==> syncing relay.toml to %s (%s)\n' "$region" "$instance_id"
    run_ssm_shell "$region" "$instance_id" "
tmp_cfg=\$(mktemp /tmp/relay.toml.XXXXXX)
trap 'rm -f \"\$tmp_cfg\"' EXIT
printf '%s' '${relay_toml_b64}' | base64 -d > \"\$tmp_cfg\"
minip2p-relay service install --config \"\$tmp_cfg\"
${sync_check}
"
  done
}

cmd_shell() {
  local region="${1:?usage: deploy.sh shell REGION}"
  local fleet instance_id
  fleet="$(load_fleet_json)"
  instance_id="$(printf '%s' "$fleet" | jq -r --arg r "$region" '.nodes.value[$r].instance_id // empty')"
  [ -n "$instance_id" ] || { echo "unknown region: $region" >&2; exit 1; }
  exec aws ssm start-session --region "$region" --target "$instance_id"
}

cmd_logs() {
  local region="${1:?usage: deploy.sh logs REGION [N]}"
  local lines="${2:-80}"
  local fleet instance_id
  fleet="$(load_fleet_json)"
  instance_id="$(printf '%s' "$fleet" | jq -r --arg r "$region" '.nodes.value[$r].instance_id // empty')"
  [ -n "$instance_id" ] || { echo "unknown region: $region" >&2; exit 1; }
  run_ssm_shell "$region" "$instance_id" "journalctl -u minip2p-relay -n '${lines}' --no-pager -o cat"
}

case "${1:-}" in
  status)
    cmd_status
    ;;
  upgrade)
    shift
    cmd_upgrade "$@"
    ;;
  sync-config)
    cmd_sync_config
    ;;
  shell)
    shift
    cmd_shell "$@"
    ;;
  logs)
    shift
    cmd_logs "$@"
    ;;
  -h|--help|"")
    usage
    ;;
  *)
    echo "unknown command: $1" >&2
    usage >&2
    exit 2
    ;;
esac
