//! Helpers shared by the peer, chat, and relay-server example binaries: key
//! persistence, child-process cleanup, NAT-event rendering, and address
//! shaping. Living in one place keeps the demos' security behavior and CLI
//! output from drifting apart.

use std::error::Error;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path as FsPath;
use std::process::Child;

use minip2p::{Ed25519Keypair, Keypair, Multiaddr, NatEvent, Path, PeerAddr, PeerId, Protocol};

/// CLI parse error surfaced back to the examples' `main` so the binary
/// exits with a readable message rather than a panic.
#[derive(Clone, Debug)]
pub struct CliError(pub String);

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

/// Returns the value following the flag at index `i`, or a "requires a
/// value" [`CliError`] naming `key`.
pub fn flag_value<'a>(args: &'a [String], i: usize, key: &str) -> Result<&'a String, CliError> {
    args.get(i + 1)
        .ok_or_else(|| CliError(format!("flag '{key}' requires a value")))
}

/// Rejects peer addresses the endpoint could never dial: everything the
/// examples connect to is QUIC, and catching the shape here turns an
/// asynchronous dial failure into an immediate input error.
pub fn require_quic_transport(what: &str, raw: &str, addr: &PeerAddr) -> Result<(), CliError> {
    if addr.transport().is_quic_transport() {
        Ok(())
    } else {
        Err(CliError(format!(
            "{what} must be on a /ip4|ip6|dns|dns4|dns6/<host>/udp/<port>/quic-v1 transport, got '{raw}'"
        )))
    }
}

/// Child process that is killed on drop so a panicking test assertion
/// doesn't leak a bound UDP socket.
pub struct KillOnDrop(pub Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        match self.0.kill() {
            Ok(()) | Err(_) => {}
        }
        match self.0.wait() {
            Ok(_) | Err(_) => {}
        }
    }
}

/// The longest key file [`load_keypair`] reads: a hybrid key's 140 hex
/// characters and a newline. An Ed25519 key is 136 hex characters.
pub const MAX_KEY_FILE_LEN: usize = 141;

/// Loads a persistent key from `key_path`, or generates one (writing it
/// back when a path was given): hybrid (ML-DSA-65 + Ed25519) when `hybrid`,
/// else Ed25519. An existing key of the other type is refused, never
/// replaced. Prints the identity line the examples' machine-readable output
/// starts with.
pub fn load_keypair(
    key_path: Option<&FsPath>,
    role: &str,
    hybrid: bool,
) -> Result<Keypair, Box<dyn Error>> {
    let Some(path) = key_path else {
        let keypair = generate_keypair(hybrid)?;
        println!("[{role}] peer={} identity=ephemeral", keypair.peer_id());
        return Ok(keypair);
    };

    if path.exists() {
        #[cfg(unix)]
        let keypair = read_keypair_owned_by(path, rustix::process::geteuid().as_raw())?;
        #[cfg(not(unix))]
        let keypair = decode_key_file(&read_secret(path)?, path)?;
        check_key_type(&keypair, hybrid, path)?;
        println!(
            "[{role}] peer={} identity={} persisted=loaded",
            keypair.peer_id(),
            path.display()
        );
        return Ok(keypair);
    }

    let keypair = generate_keypair(hybrid)?;
    write_secret(path, &encode_key_file(&keypair))?;
    println!(
        "[{role}] peer={} identity={} persisted=created",
        keypair.peer_id(),
        path.display()
    );
    Ok(keypair)
}

/// A fresh keypair of the requested type.
pub fn generate_keypair(hybrid: bool) -> Result<Keypair, Box<dyn Error>> {
    if !hybrid {
        return Ok(Keypair::generate_ed25519());
    }
    #[cfg(feature = "pq")]
    return Ok(Keypair::generate_hybrid());
    #[cfg(not(feature = "pq"))]
    Err("a hybrid identity needs the `pq` feature".into())
}

/// Refuses a key whose type is not the one asked for: the key file at
/// `path` is never replaced or rotated behind the operator's back.
pub fn check_key_type(keypair: &Keypair, hybrid: bool, path: &FsPath) -> Result<(), String> {
    match (keypair.is_pq(), hybrid) {
        (false, true) => Err(format!(
            "key file {} holds an Ed25519 identity, but a hybrid one was requested \
             (--hybrid-identity); refusing to replace it: move it aside to create a hybrid key",
            path.display()
        )),
        (true, false) => Err(format!(
            "key file {} holds a hybrid identity; pass --hybrid-identity to use it",
            path.display()
        )),
        _ => Ok(()),
    }
}

/// Reads an existing key file without checking its owner or mode: refuses
/// symlinks, non-regular files (including FIFOs via `O_NONBLOCK`), and files
/// larger than [`MAX_KEY_FILE_LEN`] bytes.
pub fn read_regular_keypair(path: &FsPath) -> Result<Keypair, Box<dyn Error>> {
    let mut file = open_regular_key_file(path)?;
    decode_key_file(&read_secret_contents(&mut file, path)?, path)
}

/// Reads an existing key file that `owner_uid` owns with mode 0600, as
/// [`load_keypair`] requires of the running uid's keys. `minip2p-relay
/// service install` reads the service user's backbone key with it.
#[cfg(unix)]
pub fn read_keypair_owned_by(path: &FsPath, owner_uid: u32) -> Result<Keypair, Box<dyn Error>> {
    decode_key_file(&read_secret(path, owner_uid)?, path)
}

/// The key file contents [`load_keypair`] writes and reads back: the
/// keypair's canonical libp2p `PrivateKey` protobuf in hex (136 characters
/// for Ed25519, 140 for hybrid) and a newline.
pub fn encode_key_file(keypair: &Keypair) -> String {
    format!("{}\n", encode_hex(&keypair.to_protobuf_bytes()))
}

/// Decodes [`encode_key_file`]'s contents (an optional trailing newline
/// and surrounding whitespace allowed), naming `path` in errors.
///
/// A bare 32-byte Ed25519 seed (64 hex characters), the format earlier
/// releases wrote, still reads as that Ed25519 identity, so existing relays
/// and imported keys keep their peer ids; new key files are always written
/// in the canonical form.
pub fn decode_key_file(raw: &str, path: &FsPath) -> Result<Keypair, Box<dyn Error>> {
    let invalid = |detail: String| {
        format!(
            "invalid key file {}: {detail} (expected a hex-encoded libp2p PrivateKey protobuf: \
             136 hex chars for Ed25519, 140 for hybrid)",
            path.display()
        )
    };
    let bytes = decode_hex(raw.trim()).map_err(invalid)?;
    if let Ok(seed) = <[u8; LEGACY_SEED_LEN]>::try_from(bytes.as_slice()) {
        return Ok(Ed25519Keypair::from_secret_key_bytes(seed).into());
    }
    Ok(Keypair::from_protobuf_bytes(&bytes).map_err(|error| invalid(error.to_string()))?)
}

/// The bare Ed25519 seed length earlier releases wrote key files with.
const LEGACY_SEED_LEN: usize = 32;

/// Opens an existing regular key file without following symlinks or blocking
/// on a FIFO, checking both the path and the opened handle's metadata.
#[cfg(unix)]
fn open_regular_key_file(path: &FsPath) -> Result<fs::File, Box<dyn Error>> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let path_metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect key file {}: {e}", path.display()))?;
    if !path_metadata.file_type().is_file() {
        return Err(format!("refusing key file {}: not a regular file", path.display()).into());
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| format!("failed to open key file {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to inspect key file {}: {e}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!("refusing key file {}: not a regular file", path.display()).into());
    }
    if metadata.len() > MAX_KEY_FILE_LEN as u64 {
        return Err(format!(
            "invalid key file {}: too large (expected at most 140 hex chars and an optional newline)",
            path.display()
        )
        .into());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular_key_file(path: &FsPath) -> Result<fs::File, Box<dyn Error>> {
    let path_metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect key file {}: {e}", path.display()))?;
    if !path_metadata.file_type().is_file() {
        return Err(format!("refusing key file {}: not a regular file", path.display()).into());
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open key file {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to inspect key file {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("refusing key file {}: not a regular file", path.display()).into());
    }
    if metadata.len() > MAX_KEY_FILE_LEN as u64 {
        return Err(format!(
            "invalid key file {}: too large (expected at most 140 hex chars and an optional newline)",
            path.display()
        )
        .into());
    }
    Ok(file)
}

/// Opens and validates an existing key before reading at most one encoded
/// secret plus its optional newline. Non-blocking open avoids hanging on a
/// FIFO substituted for the requested path; metadata from the opened handle
/// prevents a pathname replacement from bypassing the checks.
#[cfg(unix)]
fn read_secret(path: &FsPath, expected_uid: u32) -> Result<String, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let mut file = open_regular_key_file(path)?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to inspect key file {}: {e}", path.display()))?;

    if metadata.uid() != expected_uid {
        return Err(format!(
            "refusing key file {}: owned by uid {}, expected uid {expected_uid}",
            path.display(),
            metadata.uid()
        )
        .into());
    }
    if metadata.mode() & 0o7777 != 0o600 {
        return Err(format!("refusing key file {}: mode must be 0600", path.display()).into());
    }

    read_secret_contents(&mut file, path)
}

#[cfg(not(unix))]
fn read_secret(path: &FsPath) -> Result<String, Box<dyn Error>> {
    let mut file = open_regular_key_file(path)?;
    read_secret_contents(&mut file, path)
}

fn read_secret_contents(file: &mut fs::File, path: &FsPath) -> Result<String, Box<dyn Error>> {
    let mut bytes = Vec::with_capacity(MAX_KEY_FILE_LEN + 1);
    file.take(MAX_KEY_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read key file {}: {e}", path.display()))?;
    if bytes.len() > MAX_KEY_FILE_LEN {
        return Err(format!(
            "invalid key file {}: too large (expected at most 140 hex chars and an optional newline)",
            path.display()
        )
        .into());
    }
    String::from_utf8(bytes).map_err(|e| format!("invalid key file {}: {e}", path.display()).into())
}

/// Writes the encoded key into a file that is `0o600` from the moment it
/// exists: creating it world-readable and chmodding afterwards would leave
/// a window where a permissive umask exposes the key. `create_new` also
/// closes the check-then-write race — losing that race is an error, never
/// an overwrite.
#[cfg(unix)]
fn write_secret(path: &FsPath, encoded: &str) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create key directory {}: {e}", parent.display()))?;
    }

    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to create key file {}: {e}", path.display()))?;
    file.write_all(encoded.as_bytes())
        .map_err(|e| format!("failed to write key file {}: {e}", path.display()))?;
    Ok(())
}

/// Only unix permissions give the owner-only guarantee a raw secret needs;
/// refusing beats silently writing a key other principals may read.
#[cfg(not(unix))]
fn write_secret(path: &FsPath, _encoded: &str) -> Result<(), Box<dyn Error>> {
    Err(format!(
        "refusing to create key file {}: persistent keys require unix file permissions \
         (owner-only access cannot be guaranteed on this platform)",
        path.display()
    )
    .into())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

fn hex_digit(nibble: u8) -> char {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    *HEX.get(nibble as usize)
        .expect("hex digit input is a four-bit nibble") as char
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("odd number of hex chars ({})", input.len()));
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Ok((hex_value(hi)? << 4) | hex_value(lo)?))
        .collect()
}

fn hex_value(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("non-hex byte 0x{byte:02x}")),
    }
}

/// Short stable name for a [`Path`] variant, used in CLI event lines.
pub fn path_name(path: &Path) -> &'static str {
    match path {
        Path::Direct => "direct",
        Path::Punched => "punched",
        Path::Relayed { .. } => "relayed",
        _ => "other",
    }
}

/// Prints a [`NatEvent`] in the examples' one-event-per-line format.
pub fn print_nat_event(role: &str, event: &NatEvent) {
    match event {
        NatEvent::ReachabilityChanged {
            old,
            new,
            confirmed_addrs,
        } => {
            let addrs = format_addrs(confirmed_addrs);
            println!("[{role}] nat-reachability old={old:?} new={new:?} confirmed=[{addrs}]");
        }
        NatEvent::PublicAddressesChanged { addrs } => {
            println!("[{role}] nat-public-addrs addrs=[{}]", format_addrs(addrs));
        }
        NatEvent::RelayReserved {
            relay,
            expires_unix_secs,
            ..
        } => {
            let expires = expires_unix_secs
                .map(|secs| secs.to_string())
                .unwrap_or_else(|| "?".into());
            println!("[{role}] nat-relay-reserved relay={relay} expires-unix={expires}");
        }
        NatEvent::RelayReservationLost { relay } => {
            println!("[{role}] nat-relay-reservation-lost relay={relay}");
        }
        NatEvent::PathEstablished { peer, path, .. } => {
            println!(
                "[{role}] nat-path-established peer={peer} path={}",
                path_name(path)
            );
        }
        NatEvent::InboundPathEstablished { peer, path, .. } => {
            println!(
                "[{role}] nat-inbound-path-established peer={peer} path={}",
                path_name(path)
            );
        }
        NatEvent::PathUpgraded { peer, from, to, .. } => {
            println!(
                "[{role}] nat-path-upgraded peer={peer} from={} to={}",
                path_name(from),
                path_name(to)
            );
        }
        NatEvent::HolePunchFailed {
            attempt, reason, ..
        } => {
            println!("[{role}] nat-holepunch-failed attempt={attempt} reason={reason}");
        }
        NatEvent::FellBackToRelay { peer, .. } => {
            println!("[{role}] nat-fell-back-to-relay peer={peer}");
        }
        NatEvent::ConnectFailed { peer, error, .. } => {
            println!("[{role}] nat-connect-failed peer={peer} error={error}");
        }
        NatEvent::InboundDirectUpgrade { peer, .. } => {
            println!("[{role}] nat-inbound-direct-upgrade peer={peer}");
        }
        other => println!("[{role}] nat-event {other:?}"),
    }
}

fn format_addrs(addrs: &[Multiaddr]) -> String {
    addrs
        .iter()
        .map(|addr| addr.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Rewrites a wildcard-bound peer-addr (`0.0.0.0` / `::`) to loopback so
/// the printed `bound=` line is directly dialable on the same host.
pub fn local_dialable_peer_addr(peer_addr: &PeerAddr) -> PeerAddr {
    let protocols = peer_addr.transport().protocols();
    let Some((first, rest)) = protocols.split_first() else {
        return peer_addr.clone();
    };

    let replacement = match first {
        Protocol::Ip4(bytes) if *bytes == [0, 0, 0, 0] => {
            Some(Protocol::Ip4(Ipv4Addr::LOCALHOST.octets()))
        }
        Protocol::Ip6(bytes) if *bytes == [0; 16] => {
            Some(Protocol::Ip6(Ipv6Addr::LOCALHOST.octets()))
        }
        _ => None,
    };

    let Some(replacement) = replacement else {
        return peer_addr.clone();
    };

    let mut rewritten = Vec::with_capacity(protocols.len());
    rewritten.push(replacement);
    rewritten.extend_from_slice(rest);
    PeerAddr::new(Multiaddr::from_protocols(rewritten), *peer_addr.peer_id())
        .unwrap_or_else(|_| peer_addr.clone())
}

/// The circuit address a dialer pastes to reach `us` through `relay`.
pub fn circuit_addr(relay: &PeerAddr, us: &PeerId) -> Multiaddr {
    let mut protocols = relay.transport().protocols().to_vec();
    protocols.push(Protocol::P2p(*relay.peer_id()));
    protocols.push(Protocol::P2pCircuit);
    protocols.push(Protocol::P2p(*us));
    Multiaddr::from_protocols(protocols)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "minip2p-example-common-{}-{}-{name}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn existing_key_must_be_owner_only() {
        let path = temp_path("permissive-key");
        fs::write(&path, encode_key_file(&Keypair::generate_ed25519())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let error = load_keypair(Some(&path), "test", false)
            .unwrap_err()
            .to_string();

        fs::remove_file(path).expect("remove permissive test key");
        assert!(error.contains("0600"), "{error}");
    }

    #[test]
    fn existing_key_must_be_a_regular_file() {
        let path = temp_path("key-directory");
        fs::create_dir(&path).unwrap();

        let error = load_keypair(Some(&path), "test", false)
            .unwrap_err()
            .to_string();

        fs::remove_dir(path).expect("remove test key directory");
        assert!(error.contains("regular file"), "{error}");
    }

    #[test]
    fn existing_key_read_is_bounded() {
        let path = temp_path("oversized-key");
        fs::write(&path, "00".repeat(1024)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = load_keypair(Some(&path), "test", false)
            .unwrap_err()
            .to_string();

        fs::remove_file(path).expect("remove oversized test key");
        assert!(error.contains("too large"), "{error}");
    }

    #[test]
    fn a_created_ed25519_key_reloads_as_a_136_char_protobuf() {
        let path = temp_path("ed25519-key");
        let created = load_keypair(Some(&path), "test", false).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let reloaded = load_keypair(Some(&path), "test", false).unwrap();
        let mismatch = load_keypair(Some(&path), "test", true)
            .unwrap_err()
            .to_string();
        let after = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).expect("remove test key");

        assert_eq!(text.len(), 137, "{text:?}");
        assert!(text.starts_with("08011240"), "{text:?}");
        assert!(text.ends_with('\n'));
        assert_eq!(mode, 0o600);
        assert_eq!(reloaded.peer_id(), created.peer_id());
        assert!(mismatch.contains("refusing to replace it"), "{mismatch}");
        assert_eq!(after, text, "a refused key file is left as it was");
    }

    #[cfg(feature = "pq")]
    #[test]
    fn a_created_hybrid_key_reloads_as_a_140_char_protobuf() {
        let path = temp_path("hybrid-key");
        let created = load_keypair(Some(&path), "test", true).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let reloaded = load_keypair(Some(&path), "test", true).unwrap();
        let mismatch = load_keypair(Some(&path), "test", false)
            .unwrap_err()
            .to_string();
        let after = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).expect("remove test key");

        assert!(created.is_pq());
        assert_eq!(text.len(), 141, "{text:?}");
        assert_eq!(reloaded.peer_id(), created.peer_id());
        assert!(mismatch.contains("--hybrid-identity"), "{mismatch}");
        assert_eq!(after, text);
    }

    #[test]
    fn a_legacy_raw_seed_file_still_loads_as_its_ed25519_identity() {
        let path = temp_path("raw-seed");
        fs::write(&path, format!("{}\n", "07".repeat(32))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let loaded = load_keypair(Some(&path), "test", false).unwrap();
        let mismatch = load_keypair(Some(&path), "test", true)
            .unwrap_err()
            .to_string();

        fs::remove_file(path).expect("remove raw test key");
        assert_eq!(
            loaded.peer_id(),
            Ed25519Keypair::from_secret_key_bytes([7; 32]).peer_id()
        );
        assert!(mismatch.contains("refusing to replace it"), "{mismatch}");
    }

    #[test]
    fn a_malformed_key_file_is_refused() {
        let path = temp_path("malformed");
        fs::write(&path, format!("{}\n", "00".repeat(40))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = load_keypair(Some(&path), "test", false)
            .unwrap_err()
            .to_string();

        fs::remove_file(path).expect("remove malformed test key");
        assert!(error.contains("PrivateKey protobuf"), "{error}");
    }
}
