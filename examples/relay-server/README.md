# Relay-server host

The default application path is the same three calls as any other endpoint:

```rust
let endpoint = Endpoint::builder()
    .relay_server()
    .listen_on("/ip4/0.0.0.0/udp/19876/quic-v1")?
    .bind()?;
```

Run the included operational host to serve QUIC and TCP on both address families with production defaults:

```bash
cargo run -p minip2p-relay-server-example
```

Linux release archives are also available for x86-64 and ARM64 from the [GitHub Releases page](https://github.com/deepso7/minip2p/releases). Download the archive for your machine together with `SHA256SUMS`, verify it, and install the executable:

```bash
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf minip2p-relay-server-v*-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 \
  minip2p-relay-server-v*-x86_64-unknown-linux-musl/minip2p-relay \
  /usr/local/bin/
minip2p-relay --version
```

Use `aarch64-unknown-linux-musl` instead on an ARM64 host. Running `minip2p-relay` with no options starts the same dual-stack listener as the Cargo command above.

The release binaries are statically linked against musl, so they run on any x86-64 or ARM64 Linux, whatever its glibc, and need no libc in a container. Names they resolve, hostname `--quic`/`--tcp` binds and any `/dns*` address the relay dials (it does not resolve `--announce` addresses), go through musl's resolver: it reads `/etc/hosts` and `/etc/resolv.conf` but no NSS modules, treats `search`/`ndots` differently from glibc, and in the musl 1.2.3 that Rust 1.91 links has no DNS-over-TCP fallback for truncated answers. Bind IP addresses, or build with `cargo` on the host, if you depend on glibc resolution.

On a Linux systemd host with standard administration tools under `/usr/bin` and `/usr/sbin`, install and start the service with one command:

```bash
sudo minip2p-relay service install --hostname relay.example.com
```

The command keeps the identity under `/var/lib/minip2p-relay` (and, with `[mesh]`, the backbone key: see [Relay mesh](#relay-mesh)), writes the relay's options to `/etc/minip2p-relay/relay.toml` (root:minip2p-relay, 0640), and installs a unit that runs `minip2p-relay --config /etc/minip2p-relay/relay.toml`. Run `minip2p-relay service status` or `minip2p-relay service logs` to inspect it.

## Config file

`minip2p-relay --config PATH` reads every option from a TOML file whose fields mirror the flags, and takes no other flag. Change an installed relay by editing its file and restarting it:

```bash
sudoedit /etc/minip2p-relay/relay.toml && sudo minip2p-relay service restart
```

```toml
hostname = "relay.example.com" # announces /dns/<hostname>/tcp/19876 and /udp/19876/quic-v1
key = "/var/lib/minip2p-relay/identity.key" # --key
# quic = ["0.0.0.0:4101"]       # --quic (tcp = [...] for --tcp); not with hostname
# announce = ["/dns4/relay.example.com/tcp/4001"]   # --announce, after hostname's
paused = false # --paused

[webtransport] # present = --webtransport
cert = "/etc/minip2p-relay/tls/fullchain.pem" # --webtransport-cert
key = "/etc/minip2p-relay/tls/privkey.pem" # --webtransport-key
reload_secs = 30 # --webtransport-reload-secs

[limits] # each limit flag without its dashes
max_circuits = 1024 # --max-circuits
circuit_ip_rate = "off" # --circuit-ip-rate

[mesh] # present = the mesh is on
key = "/var/lib/minip2p-relay/mesh.key" # --mesh-key
listen = ["0.0.0.0:19877"] # --mesh-listen
members = [] # --mesh-member: "/ip4/<ip>/udp/19877/quic-v1/p2p/<backbone id>"
```

Omitted fields keep the binary's defaults; an unknown field is an error. `hostname` needs the default ports, so it can't be combined with `quic` or `tcp` (list `announce` addresses instead), and announces the hashless WebTransport address `/dns/<hostname>/udp/19876/quic-v1/webtransport` only with a CA certificate. `[mesh]` needs its `key`, so the backbone key is never ephemeral.

`service install (--hostname HOSTNAME | --config FILE) [--import-key PATH] [--hybrid-identity] [--pq-kex-policy POLICY] [--pq-auth-policy POLICY]` writes that file; the post-quantum flags are written into it as `hybrid_identity`, `pq_kex_policy` and `pq_auth_policy`, and must agree with any value the file already sets. `--hostname` writes a minimal one when none exists, keeps an existing one naming the same hostname, and refuses one naming another. `--config` checks `FILE` and installs it, replacing the existing one. Either way the installed file names the service's keys, `key = "/var/lib/minip2p-relay/identity.key"` and `[mesh] key = "/var/lib/minip2p-relay/mesh.key"`: install adds them when absent and refuses other paths, so a copied config can't bypass `--import-key`. Certificate paths must be absolute. Before it creates the service user or touches a file, install checks the post-quantum settings (see [Post-quantum policy](#post-quantum-policy)) and that the imported key and any `identity.key` or `mesh.key` already installed match `hybrid_identity`; a mismatched key is refused, never replaced. With `[mesh]`, install creates the backbone key if it is missing (service-owned, 0600, never replaced), refuses a backbone listen port of `0`, and prints `mesh_member_candidate=` lines before starting the relay.

The executable expands the same builder when composing all four listeners:

```rust
let endpoint = Endpoint::builder()
    .relay_server()
    .listen_on("/ip4/0.0.0.0/udp/19876/quic-v1")?
    .listen_on("/ip6/::/udp/19876/quic-v1")?
    .listen_on("/ip4/0.0.0.0/tcp/19876")?
    .listen_on("/ip6/::/tcp/19876")?
    .bind()?;
```

The executable tries both transports on IPv4 and IPv6 port `19876`, falling back to whichever address family is available. It prints dialable addresses with its peer identity and renders typed reservation/circuit lifecycle events, directional byte totals, denial statuses, close causes, and operational errors, including an address refresh it rejected (`AddrsRejected`, after which it keeps advertising the previous addresses) and the refresh that restores it (`AddrsRestored`). Type `pause` or `resume` on stdin to change admission without removing HOP from Identify or terminating existing reservations and circuits.

Use repeatable `--quic` and `--tcp` flags to replace automatic binds with exact `HOST:PORT` socket addresses. A hostname binds its first resolved address; repeat the flag with each family's address to bind both. The relay turns each address into its `listen_on` multiaddr:

```bash
cargo run -p minip2p-relay-server-example -- \
  --quic 192.0.2.10:4101 --quic '[2001:db8::10]:4101' \
  --tcp 192.0.2.10:4201 --tcp '[2001:db8::10]:4201'
```

Add `--webtransport` to serve browsers too: each QUIC socket also listens on `…/quic-v1/webtransport`, and the relay prints the address a browser dials, certhash included, as `[relay] webtransport=/ip4/…/udp/19876/quic-v1/webtransport/certhash/u…/p2p/…`. The certhash pins the relay's current WebTransport certificate. That certificate is derived from the relay's key, so it survives restarts with `--key`, but it rotates every 13 days, so an address with a certhash goes stale within about 26 days. For one permanent address, give the relay a CA-signed certificate (see [Browsers with a stable address](#browsers-with-a-stable-address)).

For a stable public identity and explicit advertised addresses:

```bash
cargo run -p minip2p-relay-server-example -- \
  --key var/relay.ed25519 \
  --announce /dns4/relay.example.com/tcp/19876 \
  --announce /dns4/relay.example.com/udp/19876/quic-v1
```

The key file is created owner-only on Unix and never overwritten. Configuration and address errors are reported before transport binding where possible. Run with `--help` for capacity (overall, per peer, and per IPv4 address or IPv6 /64), duration, byte, pending-control, timeout, and fixed peer/IP token-bucket flags, plus `--max-rate-limit-entries` for the keys each token-bucket map tracks. A rate flag accepts `CAPACITY/REFILL_MS` or `off`. Zero circuit duration/bytes mean unlimited; zero capacities deny new work.

Explicit announce addresses are trusted operator input and take precedence over AutoNAT-confirmed direct addresses and concrete listeners. TCP, QUIC-v1 and WebTransport shapes are accepted. Without `--webtransport-cert`, a WebTransport one must carry its `/certhash` (copy it from the `webtransport=` line); with it, a WebTransport one must not. Wildcards, circuit addresses, other shapes, and conflicting `/p2p` identities are rejected.

## Post-quantum policy

Key files (`--key`, `--mesh-key`, `--import-key`) hold a hex-encoded libp2p `PrivateKey` protobuf and a newline, owner-only (0600): 136 hex characters for Ed25519, 140 for a hybrid (ML-DSA-65 + Ed25519) key. A 64-character Ed25519 seed file from an earlier release still loads as the same identity.

- `--hybrid-identity` (`hybrid_identity = true`) creates the `--key` and `--mesh-key` identities hybrid when missing and refuses an existing Ed25519 one (and, without the flag, an existing hybrid one) rather than replacing it. A hybrid peer ID is understood only by minip2p peers, and a mesh shares one public key, so moving a mesh to hybrid keys is a coordinated key rotation.
- `--pq-kex-policy prefer|require|classical` (`pq_kex_policy`) sets the key exchange: `prefer` (the default) offers hybrid ML-KEM first and falls back for classical peers; `require` refuses classical key exchange, so `--webtransport` then serves only browsers that negotiate `X25519MLKEM768`.
- `--pq-auth-policy prefer|require` (`pq_auth_policy`): `require` makes every client and backbone peer prove a post-quantum identity before it connects. It needs `--pq-kex-policy require` and `--hybrid-identity`, and refuses `--webtransport` (browsers cannot prove one).

```bash
minip2p-relay --key var/relay.key --hybrid-identity \
  --pq-kex-policy require --pq-auth-policy require
```

## Relay mesh

Several relays can serve one relay address from different regions, behind geo DNS. Every node runs with the same `--key`, so the peer ID in the address is valid wherever a client lands, and links to the other nodes over a QUIC backbone under a backbone key of its own. A node that gets a CONNECT for a peer reserved on another node forwards the circuit there. Clients need no changes.

```bash
minip2p-relay --key var/relay.ed25519 \
  --announce /dns/relay.example.com/udp/19876/quic-v1 \
  --mesh-key var/mesh.ed25519 \
  --mesh-member /ip4/198.51.100.7/udp/19877/quic-v1/p2p/12D3KooW… \
  --mesh-member /ip4/203.0.113.10/udp/19877/quic-v1/p2p/12D3KooW…
```

- `--mesh-key PATH` turns the mesh on. The backbone key is loaded or created like `--key`, with the same owner-only checks, and must differ from it. The mesh needs a persistent `--key`, since the other nodes load the same one.
- `--mesh-listen HOST:PORT` replaces the default backbone binds, UDP `19877` on `0.0.0.0` and `[::]` (falling back to the available family). Repeat it for both families.
- `--mesh-member PEER_ADDR` names one member to dial by its backbone address and backbone peer ID, `/ip4|ip6/<ip>/udp/<port>/quic-v1/p2p/<backbone peer ID>`. Repeat it for every existing node. A node skips its own entry, so every node can take the same list. A node also accepts members it doesn't list: any backbone peer that proves the shared `--key` signed its backbone peer ID is a member, so a link forms when either side lists the other.

At startup the relay prints `[relay] mesh listening=/ip4/…/udp/19877/quic-v1/p2p/<backbone peer ID>`: that line, with a wildcard IP replaced by the node's public one, is the node's member entry. It logs `[relay] mesh member=<backbone peer ID> up` and `down` as members join and leave, `[relay] mesh peer=<backbone peer ID> rejected: <reason>` when a backbone peer's proof fails or doesn't come within 5 s (a node under another `--key`, say), `[relay] mesh member=<backbone peer ID> synced entries=<n>` when that member's directory snapshot completes (`n` is how many of its reservations this node knows about), and circuits forwarded across the backbone get ` via=<backbone peer ID>` (the other node) on their `circuit opened` and `circuit closed` lines. Without `--mesh-key` the relay runs and logs exactly as a standalone relay.

Nodes need synced clocks (NTP), and the backbone port open only to the other members. In the config file the mesh is the `[mesh]` section (see [Config file](#config-file)). `service install` with a `[mesh]` section creates the backbone key at `/var/lib/minip2p-relay/mesh.key` and prints this node's entry before the relay first starts, one per backbone bind (the defaults when `listen` is empty):

```text
mesh_member_candidate=/ip4/0.0.0.0/udp/19877/quic-v1/p2p/12D3KooW…
mesh_member_candidate=/ip6/::/udp/19877/quic-v1/p2p/12D3KooW…
```

Replace a wildcard IP with the node's public one, and confirm the entry against the `mesh listening=` startup log, which shows what actually bound (automatic binds can fall back to one family). A new node lists every existing node's entry in `members` and installs once with `--import-key`; the existing nodes need no change. `service uninstall` keeps the config and both keys.

## Browsers with a stable address

With a domain and a CA-signed certificate, browsers dial a permanent address with no `/certhash`, such as `/dns/relay.example.com/udp/19876/quic-v1/webtransport/p2p/12D3KooW…`, and check the certificate the way they check any HTTPS page:

```bash
minip2p-relay --key var/relay.ed25519 \
  --webtransport-cert fullchain.pem --webtransport-key privkey.pem \
  --announce /dns/relay.example.com/udp/19876/quic-v1/webtransport
```

`--webtransport-cert` (the PEM chain, leaf first) and `--webtransport-key` (its PEM private key) come together and imply `--webtransport`. The relay reads both files before binding, refuses a key that doesn't match the leaf or a leaf that has expired, and prints each announced `[relay] webtransport=/dns/…` address and the leaf's `webtransport_certificate_not_after=`. The certificate names a domain, so the listener's IP addresses are not printed as `webtransport=` lines. It checks both files' modification times every 30 seconds (`--webtransport-reload-secs`) and serves a renewed certificate to new connections without a restart, so reservations and circuits survive a renewal; it logs `[relay] webtransport certificate reloaded not_after=…`. If the new files don't load (unreadable, a key that doesn't match the leaf, an expired leaf), it logs why on stderr and keeps serving the previous certificate until either file changes again. At startup, after each reload, and then daily, it logs `[relay] warning: the WebTransport certificate expires in N days` once the leaf has fewer than 14 days left; point log alerting at that line, because Let's Encrypt no longer emails expiry notices.

On a systemd host with certbot, for `relay.example.com` (also on the docs site as [Stable browser addresses](https://minip2p.com/docs/rust/webtransport-certificates)):

1. Open TCP port 80 for the HTTP-01 challenge, or use a DNS-01 certbot plugin for your DNS provider to avoid the port.
2. Create the group and the root-owned certificate directory the deploy hook installs into. `service install` reuses an existing group. The relay's state directory is writable by the service, so it can't hold the certificate.

   ```bash
   sudo groupadd --system --force minip2p-relay
   sudo install -d -o root -g minip2p-relay -m 0750 /etc/minip2p-relay/tls
   ```

3. Install this deploy hook as `/usr/local/sbin/minip2p-relay-cert-hook` (owned by root, mode `0755`). It copies the renewed files under temporary names, then moves them into place, so the relay never reads a half-written file. The relay picks them up within about a minute, so the hook doesn't restart it:

   ```sh
   #!/bin/sh
   set -eu
   [ "${RENEWED_LINEAGE:-}" = /etc/letsencrypt/live/relay.example.com ] || exit 0
   dir=/etc/minip2p-relay/tls
   for file in fullchain.pem privkey.pem; do
     install -o root -g minip2p-relay -m 0640 "$RENEWED_LINEAGE/$file" "$dir/.$file.tmp"
     mv "$dir/.$file.tmp" "$dir/$file"
   done
   ```

4. Issue the certificate. Certbot runs the hook now and saves it for every renewal. This first issuance comes before `service install`, so the relay starts with the certificate and needs no restart either. Then confirm `/etc/minip2p-relay/tls/fullchain.pem` and `privkey.pem` exist.

   ```bash
   sudo certbot certonly --standalone -d relay.example.com --key-type ecdsa \
     --deploy-hook /usr/local/sbin/minip2p-relay-cert-hook
   ```

5. Install the service with the certificate. With a CA certificate, `hostname` also announces `/dns/relay.example.com/udp/19876/quic-v1/webtransport`:

   ```toml
   # relay.toml
   hostname = "relay.example.com"
   
   [webtransport]
   cert = "/etc/minip2p-relay/tls/fullchain.pem"
   key = "/etc/minip2p-relay/tls/privkey.pem"
   ```

   ```bash
   sudo minip2p-relay service install --config relay.toml
   ```

6. Check renewal end to end once: run `sudo certbot renew --cert-name relay.example.com --force-renewal`, then confirm within a minute that `minip2p-relay service logs` shows `[relay] webtransport certificate reloaded not_after=…` with the new date. The relay keeps running, with its reservations and circuits.

Use an empty `[webtransport]` section to serve browsers with the rotating self-signed certificates instead. `hostname` then announces no WebTransport address: an announced certhash would go stale within 26 days, and explicit announces replace listener addresses in reservation replies. Browsers must get the current `webtransport=` address from the logs.
