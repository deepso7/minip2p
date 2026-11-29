# Relay infrastructure

This directory holds the relay container image (`Dockerfile`, published as `ghcr.io/deepso7/minip2p-relay`), the OpenTofu stack (`tofu/`) for the multi-region public relay mesh behind `relay.minip2p.com`, and the helper scripts (`scripts/`) for key seeding and rolling SSM deploys. User-facing addresses live on the docs site at [Public relay](../../docs/md/docs/reference/public-relay.mdx).

## Architecture

`relay.minip2p.com` runs as a multi-region relay mesh ([plan](../../docs/plans/relay-mesh.md), [ADR 0027](../../docs/adr/0027-relay-mesh-two-identities-and-single-hop-forwarding.md), [ADR 0028](../../docs/adr/0028-relay-mesh-identity-signed-membership.md)):

- **Default regions:** `ap-south-1` (Mumbai), `eu-central-1` (Frankfurt), `us-east-1` (N. Virginia), defined in `tofu/variables.tf`.
- **Single public identity:** every node loads the same Ed25519 key (`12D3KooWNAHhp6rp11SvCDA84zua3hhEYTLNjgKmEDmt1BddtLdf`) from SSM Parameter Store (`/minip2p/relay/identity-key` in `ap-south-1`).
- **Stable backbone identities:** each region has its own backbone key in SSM (`/minip2p/relay/mesh-key/<region>`, SecureString) and its public backbone Peer ID in `/minip2p/relay/mesh-peer-id/<region>` (String). Private keys never enter git or OpenTofu state, and replacing an EC2 instance keeps both its Elastic IP and backbone Peer ID.
- **Shared config:** every node runs the same `relay.toml` (`minip2p-relay` skips its own entry in `[mesh] members`).
- **Networking:** each region gets a dedicated dual-stack VPC, Elastic IP (IPv4), auto-assigned public IPv6, TCP/UDP `19876` open publicly, UDP `19877` open only to the other regions' Elastic IPs, and no SSH or HTTP ports.
- **Least-privilege IAM:** each region gets its own instance role with SSM Session Manager / Run Command transport actions without wildcard `ssm:GetParameter*`, read-only `ssm:GetParameter` scoped to `/minip2p/relay/identity-key` and `/minip2p/relay/mesh-key/<region>`, and Route 53 DNS-01 access scoped to `_acme-challenge.relay.minip2p.com` (`TXT` only).
- **DNS & TLS:** `relay.minip2p.com` is delegated from Cloudflare to a Route 53 hosted zone with latency-routed `A` and `AAAA` records and independent IPv4 and IPv6 TCP `19876` health checks per region. Each node issues and renews its own Let's Encrypt ECDSA certificate via `certbot-dns-route53` on a per-region staggered schedule (`certbot.timer.d/stagger.conf`), and `minip2p-relay` live-reloads it without restarting.
- **Operations:** AWS SSM handles shell access (`deploy.sh shell`) and rolling upgrades/config pushes (`deploy.sh upgrade`, `deploy.sh sync-config`).

## First-time setup (fresh multi-region deployment)

Prerequisites: `tofu` (>= 1.10), `aws` CLI with admin credentials, `jq`, `python3`, and the AWS Session Manager plugin (for `deploy.sh shell`). Self-hosters can override `domain`, `regions`, `hub_region`, and other defaults in `tofu/variables.tf` via `terraform.tfvars` or `TF_VAR_*` environment variables.

### 1. Seed keys in SSM Parameter Store

Upload your 64-hex Ed25519 `identity.key` into SSM and generate per-region backbone keys:

```bash
infra/relay/scripts/seed-keys.sh --identity-file /path/to/identity.key ap-south-1 eu-central-1 us-east-1
```

Or pull an existing server's `/var/lib/minip2p-relay/identity.key` directly over SSH with `--from-ssh <user@host>`. Existing keys are never overwritten; rerunning checks that every public `mesh-peer-id` parameter matches its stored backbone key.

### 2. Configure the remote state bucket

`tofu/backend.tf` stores OpenTofu state in S3 with native lockfiles (`use_lockfile = true`, no DynamoDB table required) and reads the bucket name from `TF_VAR_state_bucket`.

Export `TF_VAR_state_bucket` directly (or inject it from Infisical / CI secrets, e.g. `infisical run --env=prod -- …`) before running any `tofu` or `deploy.sh` command. If the bucket does not exist yet:

```bash
aws s3api create-bucket --bucket "$TF_VAR_state_bucket" --region ap-south-1 \
  --create-bucket-configuration LocationConstraint=ap-south-1
aws s3api put-public-access-block --bucket "$TF_VAR_state_bucket" --region ap-south-1 \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$TF_VAR_state_bucket" --region ap-south-1 \
  --versioning-configuration Status=Enabled
aws s3api put-bucket-encryption --bucket "$TF_VAR_state_bucket" --region ap-south-1 \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
```

### 3. Create the Route 53 zone and delegate DNS

Create the hosted zone first so `certbot-dns-route53` can pass Let's Encrypt DNS-01 on first boot:

```bash
tofu -chdir=infra/relay/tofu init
tofu -chdir=infra/relay/tofu apply -target=aws_route53_zone.relay
tofu -chdir=infra/relay/tofu output route53_name_servers
```

In your parent DNS zone (for example Cloudflare):

1. Add four `NS` records for the relay subdomain pointing to the four name servers printed above (DNS only / unproxied).
2. Remove any prior `A` and `AAAA` records for that subdomain once the `NS` delegation is in place.
3. Wait until `dig +short NS <your-relay-domain>` returns the Route 53 name servers.

### 4. Provision all regions and verify the mesh

```bash
tofu -chdir=infra/relay/tofu apply
```

Cloud-init staggers initial Certbot issuance by 90 seconds per region (and assigns each region its explicit unique UTC renewal hour from `regions.<name>.renew_hour` in `certbot.timer.d/stagger.conf`), pulls the keys from SSM, installs `minip2p-relay`, and starts the full mesh. After ~4–5 minutes, verify every node is up and synced:

```bash
infra/relay/scripts/deploy.sh status
```

Each node should report `active`, the shared public Peer ID, `webtransport=/dns/<domain>/…`, and `mesh member=<id> synced` for every other region.

## Day-to-day operations

### Check fleet status and logs

```bash
infra/relay/scripts/deploy.sh status
infra/relay/scripts/deploy.sh logs ap-south-1 100
infra/relay/scripts/deploy.sh shell eu-central-1
```

### Rolling binary upgrade

Upgrades one region at a time via SSM, restarting `minip2p-relay` and waiting for every peer link to reach `synced` before moving to the next region:

```bash
infra/relay/scripts/deploy.sh upgrade 0.15.0
```

Also bump `relay_version` in `tofu/variables.tf` so newly launched or replaced instances install the new version on first boot (existing instances ignore `user_data` changes and are not replaced).

### Add or remove a region

1. **Adding a region** (for example `ap-northeast-1`):
   - Seed its backbone key: `infra/relay/scripts/seed-keys.sh ap-northeast-1`
   - Add `"ap-northeast-1" = { vpc_cidr = "10.84.0.0/24", renew_hour = 6 }` to `regions` in `tofu/variables.tf`
   - Run `tofu -chdir=infra/relay/tofu apply` (opens UDP `19877` on existing nodes, boots the new node with the full member list, and adds its Route 53 latency records)
   - Sync the updated `relay.toml` to existing nodes: `infra/relay/scripts/deploy.sh sync-config`
2. **Removing a region:**
   - Remove the region from `regions` in `tofu/variables.tf`, run `tofu -chdir=infra/relay/tofu apply`, then run `infra/relay/scripts/deploy.sh sync-config` so remaining nodes stop dialing the removed member.

### Replace a single instance

Instances ignore AMI and `user_data` drift by default so routine `tofu apply` runs never replace live relays. To intentionally rebuild one node (for example for a newer Ubuntu AMI) while keeping its Elastic IP and backbone Peer ID:

```bash
tofu -chdir=infra/relay/tofu apply -replace='aws_instance.relay["ap-south-1"]'
```

Note Let's Encrypt allows at most 5 duplicate certificates for the same hostname per week; avoid rebuilding all regions repeatedly in the same week (set `certbot_staging = true` when testing provisioning).

### Certificate renewal

Ubuntu's `certbot.timer` (staggered per region via `/etc/systemd/system/certbot.timer.d/stagger.conf`) renews automatically over DNS-01 about 30 days before expiry. The deploy hook `/usr/local/sbin/minip2p-relay-cert-hook` atomically copies `fullchain.pem` and `privkey.pem` into `/etc/minip2p-relay/tls/`, and `minip2p-relay` reloads them within 30 seconds without restarting (`[relay] webtransport certificate reloaded not_after=…`).

To test renewal on one node (without consuming duplicate-cert quota):

```bash
infra/relay/scripts/deploy.sh shell ap-south-1
sudo certbot renew --cert-name relay.minip2p.com --dry-run
```
