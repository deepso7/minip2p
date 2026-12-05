use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Arg, ArgGroup, Command as ClapCommand, value_parser};
use minip2p::{Keypair, PeerId};
#[cfg(unix)]
use minip2p_example_common::read_keypair_owned_by;
use minip2p_example_common::{
    check_key_type, encode_key_file, generate_keypair, read_regular_keypair,
};

use crate::{cli, config};

const SERVICE_NAME: &str = "minip2p-relay";
const SERVICE_USER: &str = "minip2p-relay";
const STATE_DIR: &str = "/var/lib/minip2p-relay";
const IDENTITY_PATH: &str = "/var/lib/minip2p-relay/identity.key";
const MESH_KEY_PATH: &str = "/var/lib/minip2p-relay/mesh.key";
const CONFIG_DIR: &str = "/etc/minip2p-relay";
const CONFIG_PATH: &str = "/etc/minip2p-relay/relay.toml";
const DEFAULT_MESH_PORT: u16 = 19877;
const IDENTITY_STAGING_DIR: &str = "/var/lib";
const EXECUTABLE_PATH: &str = "/usr/local/bin/minip2p-relay";
const UNIT_PATH: &str = "/etc/systemd/system/minip2p-relay.service";
const ENABLED_UNIT_PATH: &str = "/etc/systemd/system/multi-user.target.wants/minip2p-relay.service";
const CHOWN: &str = "/usr/bin/chown";
const GETENT: &str = "/usr/bin/getent";
const GROUPADD: &str = "/usr/sbin/groupadd";
const ID: &str = "/usr/bin/id";
const INSTALL: &str = "/usr/bin/install";
const JOURNALCTL: &str = "/usr/bin/journalctl";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const USERADD: &str = "/usr/sbin/useradd";

pub fn run(args: impl IntoIterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let matches = match command()
        .try_get_matches_from(std::iter::once("minip2p-relay service".to_string()).chain(args))
    {
        Ok(matches) => matches,
        Err(error) => error.exit(),
    };

    match matches.subcommand() {
        Some(("install", matches)) => {
            let import_key = matches.get_one::<String>("import-key").map(Path::new);
            let policy = PolicyFlags {
                pq_kex_policy: matches.get_one::<String>("pq-kex-policy").cloned(),
                pq_auth_policy: matches.get_one::<String>("pq-auth-policy").cloned(),
                hybrid_identity: matches.get_flag("hybrid-identity"),
            };
            let text;
            let source = match (
                matches.get_one::<String>("hostname"),
                matches.get_one::<PathBuf>("config"),
            ) {
                (Some(hostname), None) => {
                    config::validate_hostname(hostname)?;
                    match fs::read_to_string(CONFIG_PATH) {
                        Ok(existing) => {
                            prepare_config(Source::Hostname(hostname), Some(&existing), &policy)?;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            prepare_config(Source::Hostname(hostname), None, &policy)?;
                        }
                        Err(_) => {}
                    }
                    Source::Hostname(hostname)
                }
                (None, Some(path)) => {
                    text = fs::read_to_string(path).map_err(|error| {
                        format!("cannot read config {}: {error}", path.display())
                    })?;
                    prepare_config(Source::File(&text), None, &policy)
                        .map_err(|error| format!("config {}: {error}", path.display()))?;
                    Source::File(&text)
                }
                _ => return Err("pass --hostname or --config".into()),
            };
            install(source, import_key, &policy)
        }
        Some(("status", _)) => {
            require_linux()?;
            run_status(SYSTEMCTL, ["status", "--no-pager", SERVICE_NAME])
        }
        Some(("logs", _)) => {
            require_linux()?;
            run_status(JOURNALCTL, ["-u", SERVICE_NAME, "-f"])
        }
        Some(("restart", _)) => {
            require_linux()?;
            require_root()?;
            run_status(SYSTEMCTL, ["restart", SERVICE_NAME])
        }
        Some(("uninstall", _)) => uninstall(),
        _ => Err("a service subcommand is required".into()),
    }
}

/// Where the installed config comes from.
#[derive(Clone, Copy)]
enum Source<'a> {
    /// `--hostname`: a minimal config, or the existing one if it names the
    /// same hostname.
    Hostname(&'a str),
    /// `--config`: this file's text, replacing any existing config.
    File(&'a str),
}

/// `service install`'s post-quantum flags, written into the installed
/// config: each must agree with a value the config already sets.
#[derive(Clone, Debug, Default)]
struct PolicyFlags {
    pq_kex_policy: Option<String>,
    pq_auth_policy: Option<String>,
    hybrid_identity: bool,
}

/// The config `service install` writes to [`CONFIG_PATH`].
#[derive(Debug)]
struct Prepared {
    text: String,
    options: cli::Options,
}

/// Builds the config text the service runs with, given the config already
/// installed (if any): fills in the service's key paths and checks the
/// result as the relay would, so a bad config never replaces a working one.
fn prepare_config(
    source: Source<'_>,
    existing: Option<&str>,
    policy: &PolicyFlags,
) -> Result<Prepared, String> {
    let text = match (source, existing) {
        (Source::Hostname(hostname), None) => format!("hostname = \"{hostname}\"\n"),
        (Source::Hostname(hostname), Some(existing)) => {
            let installed =
                config::File::parse(existing).map_err(|error| format!("{CONFIG_PATH}: {error}"))?;
            if installed.hostname.as_deref() != Some(hostname) {
                return Err(format!(
                    "{CONFIG_PATH} names hostname {:?}, not {hostname:?}; edit it and run `minip2p-relay service restart`, or pass --config",
                    installed.hostname.unwrap_or_default()
                ));
            }
            existing.to_owned()
        }
        (Source::File(text), _) => text.to_owned(),
    };
    let text = fill_policy(fill_key_paths(text)?, policy)?;
    let file = config::File::parse(&text)?;
    if file.key.as_deref().map(Path::as_os_str) != Some(OsStr::new(IDENTITY_PATH)) {
        return Err(format!(
            "key must be {IDENTITY_PATH:?}, the service identity; use --import-key to install another key there"
        ));
    }
    if let Some(mesh) = &file.mesh
        && mesh.key.as_deref().map(Path::as_os_str) != Some(OsStr::new(MESH_KEY_PATH))
    {
        return Err(format!(
            "[mesh] key must be {MESH_KEY_PATH:?}, the service's backbone key"
        ));
    }
    if let Some(webtransport) = &file.webtransport
        && [&webtransport.cert, &webtransport.key]
            .into_iter()
            .flatten()
            .any(|path| !path.is_absolute())
    {
        return Err("[webtransport] cert and key must be absolute paths".into());
    }
    let options = file.options()?;
    if let Some(mesh) = &options.mesh
        && mesh.listen.iter().any(|bind| bind.port() == 0)
    {
        return Err(
            "[mesh] listen port 0 picks a new port on every start, so other members can't list this node; set a fixed port"
                .into(),
        );
    }
    Ok(Prepared { text, options })
}

/// Adds `key` and `[mesh] key` with the service's paths when the config
/// leaves them out, keeping the operator's formatting and comments.
fn fill_key_paths(mut text: String) -> Result<String, String> {
    let file = config::File::parse(&text)?;
    if file.mesh.as_ref().is_some_and(|mesh| mesh.key.is_none()) {
        let line = format!("key = \"{MESH_KEY_PATH}\"\n");
        let mut filled = String::with_capacity(text.len() + line.len() + 1);
        let mut inserted = false;
        for current in text.split_inclusive('\n') {
            filled.push_str(current);
            if !inserted && current.split('#').next().map(str::trim) == Some("[mesh]") {
                if !current.ends_with('\n') {
                    filled.push('\n');
                }
                filled.push_str(&line);
                inserted = true;
            }
        }
        if !inserted {
            return Err(format!("add {line:?} to [mesh]"));
        }
        text = filled;
    }
    if file.key.is_none() {
        text.insert_str(0, &format!("key = \"{IDENTITY_PATH}\"\n"));
    }
    Ok(text)
}

/// Adds the `service install` post-quantum flags to the config as
/// top-level keys, refusing one that contradicts the config.
fn fill_policy(mut text: String, policy: &PolicyFlags) -> Result<String, String> {
    let file = config::File::parse(&text)?;
    let mut lines = String::new();
    let mut set = |key: &str, flag: &str, given: Option<String>, current: Option<String>| match (
        given, current,
    ) {
        (Some(given), Some(current)) if given != current => Err(format!(
            "{flag} {given} contradicts {key} = {current} in the config; drop the flag or edit the config"
        )),
        (Some(given), None) => {
            lines.push_str(&format!("{key} = {given}\n"));
            Ok(())
        }
        _ => Ok(()),
    };
    let quoted = |value: &Option<String>| value.as_ref().map(|value| format!("{value:?}"));
    set(
        "pq_kex_policy",
        "--pq-kex-policy",
        quoted(&policy.pq_kex_policy),
        quoted(&file.pq_kex_policy),
    )?;
    set(
        "pq_auth_policy",
        "--pq-auth-policy",
        quoted(&policy.pq_auth_policy),
        quoted(&file.pq_auth_policy),
    )?;
    set(
        "hybrid_identity",
        "--hybrid-identity",
        policy.hybrid_identity.then(|| "true".to_owned()),
        file.hybrid_identity.map(|value| value.to_string()),
    )?;
    text.insert_str(0, &lines);
    Ok(text)
}

/// The `mesh_member_candidate=` addresses for this node: one per configured
/// backbone bind, or per default bind when none are configured.
fn mesh_member_candidates(listen: &[SocketAddr], backbone: &PeerId) -> Vec<String> {
    let defaults: [SocketAddr; 2] = [
        SocketAddr::from(([0, 0, 0, 0], DEFAULT_MESH_PORT)),
        SocketAddr::from(([0_u16; 8], DEFAULT_MESH_PORT)),
    ];
    let binds = if listen.is_empty() {
        &defaults[..]
    } else {
        listen
    };
    binds
        .iter()
        .map(|bind| {
            let family = if bind.is_ipv4() { "ip4" } else { "ip6" };
            format!(
                "/{family}/{}/udp/{}/quic-v1/p2p/{backbone}",
                bind.ip(),
                bind.port()
            )
        })
        .collect()
}

/// Quotes one ExecStart path for systemd, naming `what` in errors. `%` and
/// `$` are doubled, because systemd expands specifiers and variables even
/// inside quotes.
fn quoted(path: &Path, what: &str) -> Result<String, Box<dyn Error>> {
    let path = path
        .to_str()
        .ok_or_else(|| format!("the {what} path is not valid UTF-8"))?;
    if path.chars().any(char::is_control) {
        return Err(format!("the {what} path contains a control character").into());
    }
    Ok(format!(
        "\"{}\"",
        path.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    ))
}

/// The unit never changes with the relay's options: they live in
/// [`CONFIG_PATH`].
fn unit_file(executable: &Path) -> Result<String, Box<dyn Error>> {
    let executable = quoted(executable, "relay executable")?;
    Ok(format!(
        "[Unit]\n\
Description=minip2p circuit relay\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
User=minip2p-relay\n\
Group=minip2p-relay\n\
ExecStart={executable} --config {CONFIG_PATH}\n\
Restart=on-failure\n\
RestartSec=5\n\
StandardInput=null\n\
UMask=0077\n\
NoNewPrivileges=true\n\
PrivateTmp=true\n\
ProtectHome=true\n\
ProtectSystem=strict\n\
ReadWritePaths=/var/lib/minip2p-relay\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    ))
}

fn install(
    source: Source<'_>,
    import_key: Option<&Path>,
    policy: &PolicyFlags,
) -> Result<(), Box<dyn Error>> {
    require_linux()?;
    require_root()?;
    let existing = match source {
        Source::File(_) => None,
        Source::Hostname(_) => match fs::read_to_string(CONFIG_PATH) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("cannot read {CONFIG_PATH}: {error}").into()),
        },
    };
    install_on(
        &mut SystemHost,
        &KeyPaths::service(),
        source,
        existing.as_deref(),
        import_key,
        policy,
    )
}

/// Where the service's keys live: [`IDENTITY_PATH`] and [`MESH_KEY_PATH`],
/// or a scratch directory in tests.
struct KeyPaths {
    identity: PathBuf,
    mesh: PathBuf,
}

impl KeyPaths {
    fn service() -> Self {
        Self {
            identity: IDENTITY_PATH.into(),
            mesh: MESH_KEY_PATH.into(),
        }
    }
}

/// Every change `service install` makes to the host, so the checks before
/// them can be shown to run first.
trait ServiceHost {
    /// Whether the service group exists.
    fn group_exists(&mut self) -> Result<bool, Box<dyn Error>>;
    /// Whether the service user exists.
    fn user_exists(&mut self) -> Result<bool, Box<dyn Error>>;
    /// Runs a host-changing command.
    fn run(&mut self, program: &str, args: &[&str]) -> Result<(), Box<dyn Error>>;
    /// Installs this executable at [`EXECUTABLE_PATH`].
    fn install_executable(&mut self) -> Result<(), Box<dyn Error>>;
    /// Installs a service-owned 0600 key file, never replacing one.
    fn install_key(&mut self, encoded: &[u8], destination: &Path) -> Result<(), Box<dyn Error>>;
    /// The service user's uid.
    fn service_uid(&mut self) -> Result<u32, Box<dyn Error>>;
    /// Replaces `path` atomically.
    fn write_file(
        &mut self,
        path: &Path,
        contents: &str,
        mode: u32,
        owner: Option<&str>,
    ) -> Result<(), Box<dyn Error>>;
}

/// The real host.
struct SystemHost;

impl ServiceHost for SystemHost {
    fn group_exists(&mut self) -> Result<bool, Box<dyn Error>> {
        group_exists(SERVICE_USER)
    }

    fn user_exists(&mut self) -> Result<bool, Box<dyn Error>> {
        user_exists(SERVICE_USER)
    }

    fn run(&mut self, program: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
        run_status(program, args)
    }

    fn install_executable(&mut self) -> Result<(), Box<dyn Error>> {
        install_executable()
    }

    fn install_key(&mut self, encoded: &[u8], destination: &Path) -> Result<(), Box<dyn Error>> {
        install_key(encoded, destination)
    }

    fn service_uid(&mut self) -> Result<u32, Box<dyn Error>> {
        service_uid()
    }

    fn write_file(
        &mut self,
        path: &Path,
        contents: &str,
        mode: u32,
        owner: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        write_atomically(path, contents, mode, owner)
    }
}

/// `service install` over `host`: every check first (the config, the
/// post-quantum policy, the imported key and the keys already installed),
/// then the changes.
fn install_on(
    host: &mut impl ServiceHost,
    paths: &KeyPaths,
    source: Source<'_>,
    existing: Option<&str>,
    import_key: Option<&Path>,
    policy: &PolicyFlags,
) -> Result<(), Box<dyn Error>> {
    let prepared = prepare_config(source, existing, policy)?;
    let unit = unit_file(Path::new(EXECUTABLE_PATH))?;
    let imported_identity = import_key.map(read_import_identity).transpose()?;
    if imported_identity.is_some() {
        match fs::symlink_metadata(&paths.identity) {
            Ok(_) => {
                return Err(format!(
                    "refusing to replace existing identity at {}; omit --import-key",
                    paths.identity.display()
                )
                .into());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("cannot inspect {}: {error}", paths.identity.display()).into());
            }
        }
    }
    preflight_keys(&prepared.options, imported_identity.as_ref(), paths)?;

    if !host.group_exists()? {
        host.run(GROUPADD, &["--system", SERVICE_USER])?;
    }
    if !host.user_exists()? {
        host.run(
            USERADD,
            &[
                "--system",
                "--gid",
                SERVICE_USER,
                "--home",
                STATE_DIR,
                "--shell",
                "/usr/sbin/nologin",
                SERVICE_USER,
            ],
        )?;
    }
    host.run(
        INSTALL,
        &[
            "-d",
            "-m",
            "0700",
            "-o",
            SERVICE_USER,
            "-g",
            SERVICE_USER,
            STATE_DIR,
        ],
    )?;

    host.install_executable()?;
    if let Some(identity) = imported_identity {
        host.install_key(identity.encoded.as_bytes(), &paths.identity)?;
    }
    let candidates = match &prepared.options.mesh {
        Some(mesh) => {
            let uid = host.service_uid()?;
            let backbone =
                ensure_backbone_key(host, &paths.mesh, uid, prepared.options.hybrid_identity)?;
            mesh_member_candidates(&mesh.listen, &backbone)
        }
        None => Vec::new(),
    };
    host.run(
        INSTALL,
        &[
            "-d",
            "-m",
            "0750",
            "-o",
            "root",
            "-g",
            SERVICE_USER,
            CONFIG_DIR,
        ],
    )?;
    host.write_file(
        Path::new(CONFIG_PATH),
        &prepared.text,
        0o640,
        Some(&format!("root:{SERVICE_USER}")),
    )?;
    host.write_file(Path::new(UNIT_PATH), &unit, 0o644, None)?;

    println!("config={CONFIG_PATH}");
    println!("identity={}", paths.identity.display());
    if !candidates.is_empty() {
        println!("mesh_key={}", paths.mesh.display());
        for candidate in &candidates {
            println!("mesh_member_candidate={candidate}");
        }
        println!(
            "nodes installed later list a candidate in [mesh] members, with a wildcard IP replaced by this node's public IP; confirm it against the `[relay] mesh listening=` startup log, which shows what actually bound"
        );
    }
    host.run(SYSTEMCTL, &["daemon-reload"])?;
    host.run(SYSTEMCTL, &["enable", SERVICE_NAME])?;
    host.run(SYSTEMCTL, &["restart", SERVICE_NAME])?;
    println!("installed and started {SERVICE_NAME}.service");
    println!("open inbound TCP and UDP port 19876 for IPv4 and IPv6");
    if !candidates.is_empty() {
        println!("open the backbone port (UDP 19877 by default) to the other members only");
    }
    println!("change options: sudoedit {CONFIG_PATH} && sudo minip2p-relay service restart");
    println!("logs: minip2p-relay service logs");
    Ok(())
}

/// Checks, before the host changes, that the imported key and the keys
/// already installed match `--hybrid-identity` (the type only: the service
/// user that must own them may not exist yet). A mismatched key is refused,
/// never replaced or rotated.
fn preflight_keys(
    options: &cli::Options,
    imported: Option<&ImportedIdentity>,
    paths: &KeyPaths,
) -> Result<(), Box<dyn Error>> {
    let hybrid = options.hybrid_identity;
    if let Some(imported) = imported {
        check_key_type(&imported.keypair, hybrid, &imported.source)?;
    }
    for path in [&paths.identity, &paths.mesh] {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                let installed = read_regular_keypair(path)?;
                check_key_type(&installed, hybrid, path)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect {}: {error}", path.display()).into()),
        }
    }
    Ok(())
}

/// Returns the service's backbone peer ID, creating its key at `path`
/// (service-owned, 0600; hybrid when `hybrid`) when missing and never
/// replacing an existing one.
fn ensure_backbone_key(
    host: &mut impl ServiceHost,
    path: &Path,
    service_uid: u32,
    hybrid: bool,
) -> Result<PeerId, Box<dyn Error>> {
    if let Some(peer_id) = existing_backbone(path, service_uid)? {
        return Ok(peer_id);
    }
    let keypair = generate_keypair(hybrid)?;
    host.install_key(encode_key_file(&keypair).as_bytes(), path)?;
    Ok(keypair.peer_id())
}

/// The peer ID of the backbone key at `path`, if one exists: a regular
/// 0600 file that `owner_uid` owns, as the relay will require at start.
#[cfg(not(unix))]
fn existing_backbone(_: &Path, _: u32) -> Result<Option<PeerId>, Box<dyn Error>> {
    Err("service management currently supports Linux systemd hosts only".into())
}

#[cfg(unix)]
fn existing_backbone(path: &Path, owner_uid: u32) -> Result<Option<PeerId>, Box<dyn Error>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_keypair_owned_by(path, owner_uid)?.peer_id())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot inspect {}: {error}", path.display()).into()),
    }
}

fn uninstall() -> Result<(), Box<dyn Error>> {
    require_linux()?;
    require_root()?;
    let unit_exists = Path::new(UNIT_PATH).exists();
    let stop_status = ProcessCommand::new(SYSTEMCTL)
        .args(["stop", SERVICE_NAME])
        .status()
        .map_err(|error| format!("cannot run {SYSTEMCTL}: {error}"))?;
    if !stop_status.success() && service_is_loaded()? {
        return Err(format!("{SYSTEMCTL} stop {SERVICE_NAME} failed: {stop_status}").into());
    }

    if unit_exists {
        run_status(SYSTEMCTL, ["disable", SERVICE_NAME])?;
    }
    remove_enable_link(Path::new(ENABLED_UNIT_PATH))?;

    if unit_exists {
        fs::remove_file(UNIT_PATH)?;
    }
    run_status(SYSTEMCTL, ["daemon-reload"])?;
    if unit_exists {
        println!("removed {SERVICE_NAME}.service");
    } else {
        println!("{SERVICE_NAME}.service is not installed");
    }
    if Path::new(CONFIG_PATH).exists() {
        println!("config preserved at {CONFIG_PATH}");
    }
    println!("identity preserved at {IDENTITY_PATH}");
    if Path::new(MESH_KEY_PATH).exists() {
        println!("mesh key preserved at {MESH_KEY_PATH}");
    }
    Ok(())
}

fn service_is_loaded() -> Result<bool, Box<dyn Error>> {
    let output = ProcessCommand::new(SYSTEMCTL)
        .args(["show", "--property=LoadState", "--value", SERVICE_NAME])
        .output()
        .map_err(|error| format!("cannot run {SYSTEMCTL}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{SYSTEMCTL} show LoadState for {SERVICE_NAME} failed: {}",
            output.status
        )
        .into());
    }
    let state = std::str::from_utf8(&output.stdout)?.trim();
    Ok(state != "not-found")
}

fn remove_enable_link(path: &Path) -> Result<(), Box<dyn Error>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            fs::remove_file(path)?;
            Ok(())
        }
        Ok(_) => Err(format!(
            "refusing to remove non-symlink systemd enable path {}",
            path.display()
        )
        .into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn install_executable() -> Result<(), Box<dyn Error>> {
    let current = std::env::current_exe()?;
    let destination = Path::new(EXECUTABLE_PATH);
    if let (Ok(current), Ok(destination)) = (current.canonicalize(), destination.canonicalize())
        && current == destination
    {
        return Ok(());
    }
    run_status(
        INSTALL,
        [
            OsStr::new("-m"),
            OsStr::new("0755"),
            current.as_os_str(),
            destination.as_os_str(),
        ],
    )
}

/// A key file read for `--import-key`, or an installed key checked before
/// install: the keypair, and the canonical key file to install for it.
#[derive(Debug)]
struct ImportedIdentity {
    source: PathBuf,
    keypair: Keypair,
    encoded: String,
}

/// Reads a regular key file of at most 141 bytes (a hybrid key's 140 hex
/// characters and a newline) without following symlinks or blocking on a FIFO,
/// and decodes it as the relay would.
fn read_import_identity(source: &Path) -> Result<ImportedIdentity, Box<dyn Error>> {
    let keypair = read_regular_keypair(source)?;
    Ok(ImportedIdentity {
        source: source.to_path_buf(),
        encoded: encode_key_file(&keypair),
        keypair,
    })
}

/// Installs a service-owned 0600 key file at `destination`, never
/// replacing an existing one.
fn install_key(encoded: &[u8], destination: &Path) -> Result<(), Box<dyn Error>> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = Path::new(IDENTITY_STAGING_DIR).join(format!(
        ".minip2p-relay.key.tmp-{}-{nonce}",
        std::process::id()
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut staged = options.open(&temporary)?;
    let result = (|| -> Result<(), Box<dyn Error>> {
        staged.write_all(encoded)?;
        staged.sync_all()?;
        run_status(CHOWN, [OsStr::new(SERVICE_USER), temporary.as_os_str()])?;
        publish_identity(&temporary, destination)
    })();
    if result.is_err() {
        match fs::remove_file(&temporary) {
            Ok(()) | Err(_) => {}
        }
    }
    result
}

fn publish_identity(staged: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    fs::hard_link(staged, destination)?;
    fs::remove_file(staged)?;
    Ok(())
}

/// Replaces `path` atomically with a `mode` file, owned by `owner`
/// (`user:group`) when given.
fn write_atomically(
    path: &Path,
    contents: &str,
    mode: u32,
    owner: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));
    let result = (|| -> Result<(), Box<dyn Error>> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(mode);
        }
        let mut file = options.open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        if let Some(owner) = owner {
            run_status(CHOWN, [OsStr::new(owner), temporary.as_os_str()])?;
        }
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        match fs::remove_file(&temporary) {
            Ok(()) | Err(_) => {}
        }
    }
    result
}

fn user_exists(user: &str) -> Result<bool, Box<dyn Error>> {
    let output = ProcessCommand::new(ID)
        .args(["-u", user])
        .output()
        .map_err(|error| format!("cannot run {ID}: {error}"))?;
    Ok(output.status.success())
}

/// The service user's uid, which owns its key files.
fn service_uid() -> Result<u32, Box<dyn Error>> {
    let output = ProcessCommand::new(ID)
        .args(["-u", SERVICE_USER])
        .output()
        .map_err(|error| format!("cannot run {ID}: {error}"))?;
    if !output.status.success() {
        return Err(format!("{ID} -u {SERVICE_USER} failed: {}", output.status).into());
    }
    Ok(std::str::from_utf8(&output.stdout)?.trim().parse()?)
}

fn group_exists(group: &str) -> Result<bool, Box<dyn Error>> {
    let output = ProcessCommand::new(GETENT)
        .args(["group", group])
        .output()
        .map_err(|error| format!("cannot run {GETENT}: {error}"))?;
    Ok(output.status.success())
}

fn require_linux() -> Result<(), Box<dyn Error>> {
    if cfg!(target_os = "linux") {
        Ok(())
    } else {
        Err("service management currently supports Linux systemd hosts only".into())
    }
}

fn require_root() -> Result<(), Box<dyn Error>> {
    let output = ProcessCommand::new(ID)
        .arg("-u")
        .output()
        .map_err(|error| format!("cannot run {ID}: {error}"))?;
    if output.status.success() && matches!(output.stdout.as_slice(), b"0" | b"0\n") {
        Ok(())
    } else {
        Err("run this command with sudo".into())
    }
}

fn run_status<I, S>(program: &str, args: I) -> Result<(), Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let status = ProcessCommand::new(program)
        .args(args)
        .status()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} exited with {status}").into())
    }
}

fn command() -> ClapCommand {
    ClapCommand::new("minip2p-relay service")
        .about("Manage the Linux systemd service")
        .subcommand_required(true)
        .subcommand(
            ClapCommand::new("install")
                .about("Install and start a systemd service")
                .arg(
                    Arg::new("hostname")
                        .long("hostname")
                        .value_name("HOSTNAME")
                        .help("Install a minimal config announcing /dns/HOSTNAME, or keep the installed one if it names HOSTNAME"),
                )
                .arg(
                    Arg::new("config")
                        .long("config")
                        .value_name("FILE")
                        .value_parser(value_parser!(PathBuf))
                        .help("Install this relay.toml, replacing the installed one"),
                )
                .group(
                    ArgGroup::new("source")
                        .args(["hostname", "config"])
                        .required(true),
                )
                .arg(
                    Arg::new("import-key")
                        .long("import-key")
                        .value_name("PATH")
                        .help("Install this identity key; refuses to replace an existing one"),
                )
                .arg(
                    Arg::new("hybrid-identity")
                        .long("hybrid-identity")
                        .action(clap::ArgAction::SetTrue)
                        .help("Use hybrid (ML-DSA-65 + Ed25519) public and backbone keys: created so when missing, refused when an existing or imported key is Ed25519"),
                )
                .arg(
                    Arg::new("pq-kex-policy")
                        .long("pq-kex-policy")
                        .value_name("POLICY")
                        .value_parser(["prefer", "require", "classical"])
                        .help("Post-quantum key-exchange policy, written to the config"),
                )
                .arg(
                    Arg::new("pq-auth-policy")
                        .long("pq-auth-policy")
                        .value_name("POLICY")
                        .value_parser(["prefer", "require"])
                        .help("Post-quantum authentication policy, written to the config; require needs --pq-kex-policy require and --hybrid-identity, and refuses [webtransport]"),
                ),
        )
        .subcommand(ClapCommand::new("status").about("Show the systemd service status"))
        .subcommand(ClapCommand::new("logs").about("Follow the systemd service logs"))
        .subcommand(ClapCommand::new("restart").about("Restart the systemd service"))
        .subcommand(
            ClapCommand::new("uninstall")
                .about("Remove the systemd service and preserve its identity"),
        )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use minip2p_example_common::MAX_KEY_FILE_LEN;

    const MEMBER: &str = "/ip4/203.0.113.10/udp/19877/quic-v1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

    #[test]
    fn unit_runs_the_relay_from_the_installed_config() {
        let unit = unit_file(Path::new("/opt/minip2p relay/%h")).unwrap();

        assert_eq!(
            unit,
            "[Unit]\n\
Description=minip2p circuit relay\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
User=minip2p-relay\n\
Group=minip2p-relay\n\
ExecStart=\"/opt/minip2p relay/%%h\" --config /etc/minip2p-relay/relay.toml\n\
Restart=on-failure\n\
RestartSec=5\n\
StandardInput=null\n\
UMask=0077\n\
NoNewPrivileges=true\n\
PrivateTmp=true\n\
ProtectHome=true\n\
ProtectSystem=strict\n\
ReadWritePaths=/var/lib/minip2p-relay\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
        );
    }

    #[test]
    fn a_hostname_install_writes_a_persistent_identity() {
        let prepared = prepare_config(
            Source::Hostname("relay.example.com"),
            None,
            &PolicyFlags::default(),
        )
        .unwrap();
        assert_eq!(
            prepared.text,
            "key = \"/var/lib/minip2p-relay/identity.key\"\nhostname = \"relay.example.com\"\n"
        );
        assert_eq!(
            prepared.options.key_path.as_deref(),
            Some(Path::new(IDENTITY_PATH))
        );
        assert_eq!(prepared.options.announce_addrs.len(), 2);
    }

    #[test]
    fn a_hostname_install_keeps_the_existing_config() {
        let existing = "# tuned by hand\nkey = \"/var/lib/minip2p-relay/identity.key\"\nhostname = \"relay.example.com\"\n\n[limits]\nmax_circuits = 7\n";
        let prepared = prepare_config(
            Source::Hostname("relay.example.com"),
            Some(existing),
            &PolicyFlags::default(),
        )
        .unwrap();
        assert_eq!(prepared.text, existing);
        assert_eq!(prepared.options.config.max_circuits, 7);

        let error = prepare_config(
            Source::Hostname("other.example.com"),
            Some(existing),
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(
            error.contains("names hostname \"relay.example.com\""),
            "{error}"
        );
    }

    #[test]
    fn a_config_install_replaces_the_existing_one() {
        let prepared = prepare_config(
            Source::File("[limits]\nmax_circuits = 3\n"),
            None,
            &PolicyFlags::default(),
        )
        .unwrap();
        assert_eq!(
            prepared.text,
            "key = \"/var/lib/minip2p-relay/identity.key\"\n[limits]\nmax_circuits = 3\n"
        );
    }

    #[test]
    fn a_config_install_requires_the_service_key_paths() {
        let error = prepare_config(
            Source::File("key = \"/root/identity.key\""),
            None,
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(error.contains("use --import-key"), "{error}");
        let error = prepare_config(
            Source::File("key = \"/var/lib/minip2p-relay/identity.key/\""),
            None,
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(error.contains("use --import-key"), "{error}");
        let error = prepare_config(
            Source::File("[mesh]\nkey = \"/var/lib/minip2p-relay/identity.key\""),
            None,
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(error.contains("[mesh] key must be"), "{error}");
        let error = prepare_config(
            Source::File("[webtransport]\ncert = \"fullchain.pem\"\nkey = \"/k.pem\""),
            None,
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(error.contains("absolute paths"), "{error}");
    }

    #[test]
    fn a_bare_mesh_section_gets_the_service_backbone_key() {
        let source =
            format!("hostname = \"relay.example.com\"\n\n[mesh] # on\nmembers = [\"{MEMBER}\"]\n");
        let prepared =
            prepare_config(Source::File(&source), None, &PolicyFlags::default()).unwrap();
        assert_eq!(
            prepared.text,
            format!(
                "key = \"/var/lib/minip2p-relay/identity.key\"\nhostname = \"relay.example.com\"\n\n[mesh] # on\nkey = \"/var/lib/minip2p-relay/mesh.key\"\nmembers = [\"{MEMBER}\"]\n"
            )
        );
        let mesh = prepared.options.mesh.unwrap();
        assert_eq!(mesh.key_path, Path::new(MESH_KEY_PATH));
        assert_eq!(mesh.members, [MEMBER.parse().unwrap()]);
        let prepared =
            prepare_config(Source::File("[mesh]"), None, &PolicyFlags::default()).unwrap();
        assert!(
            prepared
                .text
                .ends_with("[mesh]\nkey = \"/var/lib/minip2p-relay/mesh.key\"\n")
        );
    }

    #[test]
    fn a_mesh_listen_port_of_zero_is_rejected() {
        let error = prepare_config(
            Source::File("[mesh]\nlisten = [\"0.0.0.0:0\"]"),
            None,
            &PolicyFlags::default(),
        )
        .unwrap_err();
        assert!(error.contains("set a fixed port"), "{error}");
    }

    #[test]
    fn mesh_member_candidates_cover_each_bind() {
        let peer = Keypair::generate_ed25519().peer_id();
        assert_eq!(
            mesh_member_candidates(&[], &peer),
            [
                format!("/ip4/0.0.0.0/udp/19877/quic-v1/p2p/{peer}"),
                format!("/ip6/::/udp/19877/quic-v1/p2p/{peer}"),
            ]
        );
        let bind: SocketAddr = "[2001:db8::7]:4301".parse().unwrap();
        assert_eq!(
            mesh_member_candidates(&[bind], &peer),
            [format!("/ip6/2001:db8::7/udp/4301/quic-v1/p2p/{peer}")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_repeat_mesh_install_reads_the_existing_backbone_key() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mesh.key");
        let uid = rustix::process::geteuid().as_raw();
        assert_eq!(existing_backbone(&path, uid).unwrap(), None);

        let keypair = Keypair::generate_ed25519();
        std::fs::write(&path, encode_key_file(&keypair)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = existing_backbone(&path, uid).unwrap_err().to_string();
        assert!(error.contains("mode must be 0600"), "{error}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            existing_backbone(&path, uid).unwrap(),
            Some(keypair.peer_id())
        );
        let error = existing_backbone(&path, uid + 1).unwrap_err().to_string();
        assert!(error.contains("owned by uid"), "{error}");
    }

    #[test]
    fn identity_import_rejects_a_malformed_secret() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("identity.key");
        std::fs::write(&source, b"not-an-ed25519-secret\n").unwrap();

        let error = read_import_identity(&source).unwrap_err();

        assert!(error.to_string().contains("PrivateKey protobuf"), "{error}");

        std::fs::write(&source, "0".repeat(MAX_KEY_FILE_LEN + 1)).unwrap();
        let error = read_import_identity(&source).unwrap_err();
        assert!(error.to_string().contains("too large"), "{error}");
    }

    #[test]
    fn identity_import_reads_canonical_and_legacy_keys() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("identity.key");
        let ed25519 = Keypair::generate_ed25519();
        std::fs::write(&source, encode_key_file(&ed25519)).unwrap();
        let imported = read_import_identity(&source).unwrap();
        assert_eq!(imported.keypair.peer_id(), ed25519.peer_id());
        assert_eq!(imported.encoded.len(), 137);

        std::fs::write(&source, "07".repeat(32)).unwrap();
        let imported = read_import_identity(&source).unwrap();
        assert_eq!(
            imported.keypair.peer_id(),
            minip2p::Ed25519Keypair::from_secret_key_bytes([7; 32]).peer_id()
        );
        assert_eq!(
            imported.encoded,
            encode_key_file(&imported.keypair),
            "a legacy key is installed in the canonical form"
        );
    }

    #[test]
    fn identity_import_never_removes_an_existing_identity() {
        let directory = tempfile::tempdir().unwrap();
        let staged = directory.path().join("staged.key");
        let destination = directory.path().join("identity.key");
        std::fs::write(&staged, b"replacement identity").unwrap();
        std::fs::write(&destination, b"existing identity").unwrap();

        let error = publish_identity(&staged, &destination).unwrap_err();

        assert_eq!(std::fs::read(destination).unwrap(), b"existing identity");
        assert_eq!(std::fs::read(staged).unwrap(), b"replacement identity");
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }

    #[cfg(unix)]
    #[test]
    fn written_files_take_the_requested_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640] {
            let path = directory.path().join(format!("file-{mode:o}"));
            write_atomically(&path, "contents", mode, None).unwrap();
            let actual = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(actual, mode);
        }
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_removes_a_dangling_enable_link() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let link = directory.path().join("minip2p-relay.service");
        symlink("../missing/minip2p-relay.service", &link).unwrap();

        remove_enable_link(&link).unwrap();

        std::fs::symlink_metadata(link).expect_err("failed install must remove the temporary link");
    }

    /// A host that records what `service install` asks of it, and keeps the
    /// key files it installs in memory.
    #[derive(Default)]
    struct RecordingHost {
        calls: Vec<String>,
        keys: Vec<(PathBuf, Vec<u8>)>,
        files: Vec<(PathBuf, String)>,
    }

    impl ServiceHost for RecordingHost {
        fn group_exists(&mut self) -> Result<bool, Box<dyn Error>> {
            self.calls.push("group_exists".into());
            Ok(false)
        }

        fn user_exists(&mut self) -> Result<bool, Box<dyn Error>> {
            self.calls.push("user_exists".into());
            Ok(false)
        }

        fn run(&mut self, program: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
            self.calls.push(format!("{program} {}", args.join(" ")));
            Ok(())
        }

        fn install_executable(&mut self) -> Result<(), Box<dyn Error>> {
            self.calls.push("install_executable".into());
            Ok(())
        }

        fn install_key(
            &mut self,
            encoded: &[u8],
            destination: &Path,
        ) -> Result<(), Box<dyn Error>> {
            self.calls
                .push(format!("install_key {}", destination.display()));
            self.keys
                .push((destination.to_path_buf(), encoded.to_vec()));
            Ok(())
        }

        fn service_uid(&mut self) -> Result<u32, Box<dyn Error>> {
            self.calls.push("service_uid".into());
            #[cfg(unix)]
            {
                Ok(rustix::process::geteuid().as_raw())
            }
            #[cfg(not(unix))]
            {
                Ok(0)
            }
        }

        fn write_file(
            &mut self,
            path: &Path,
            contents: &str,
            _mode: u32,
            _owner: Option<&str>,
        ) -> Result<(), Box<dyn Error>> {
            self.calls.push(format!("write_file {}", path.display()));
            self.files.push((path.to_path_buf(), contents.to_owned()));
            Ok(())
        }
    }

    fn scratch_paths(directory: &tempfile::TempDir) -> KeyPaths {
        KeyPaths {
            identity: directory.path().join("identity.key"),
            mesh: directory.path().join("mesh.key"),
        }
    }

    fn strict() -> PolicyFlags {
        PolicyFlags {
            pq_kex_policy: Some("require".into()),
            pq_auth_policy: Some("require".into()),
            hybrid_identity: true,
        }
    }

    #[test]
    fn install_flags_are_written_into_the_config() {
        let classical = prepare_config(
            Source::Hostname("relay.example.com"),
            None,
            &PolicyFlags {
                pq_kex_policy: Some("classical".into()),
                ..PolicyFlags::default()
            },
        )
        .unwrap();
        assert_eq!(
            classical.options.pq_kex_policy,
            minip2p::PqKexPolicy::Classical
        );
        let error = prepare_config(
            Source::File("pq_kex_policy = \"classical\"\n"),
            None,
            &PolicyFlags {
                pq_kex_policy: Some("prefer".into()),
                ..PolicyFlags::default()
            },
        )
        .unwrap_err();
        assert!(error.contains("contradicts"), "{error}");

        #[cfg(feature = "pq")]
        {
            let prepared =
                prepare_config(Source::Hostname("relay.example.com"), None, &strict()).unwrap();
            assert_eq!(
                prepared.text,
                "pq_kex_policy = \"require\"\npq_auth_policy = \"require\"\nhybrid_identity = true\nkey = \"/var/lib/minip2p-relay/identity.key\"\nhostname = \"relay.example.com\"\n"
            );
            assert_eq!(
                prepared.options.pq_kex_policy,
                minip2p::PqKexPolicy::Require
            );
            assert_eq!(
                prepared.options.pq_auth_policy,
                minip2p::PqAuthPolicy::Require
            );
            assert!(prepared.options.hybrid_identity);

            let same = prepare_config(
                Source::File("pq_kex_policy = \"require\"\n"),
                None,
                &PolicyFlags {
                    pq_kex_policy: Some("require".into()),
                    ..PolicyFlags::default()
                },
            )
            .unwrap();
            assert_eq!(same.text.matches("pq_kex_policy").count(), 1);
            let error = prepare_config(
                Source::File("pq_kex_policy = \"classical\"\n"),
                None,
                &PolicyFlags {
                    pq_kex_policy: Some("require".into()),
                    ..PolicyFlags::default()
                },
            )
            .unwrap_err();
            assert!(error.contains("contradicts"), "{error}");
        }
    }

    #[cfg(all(feature = "pq", unix))]
    #[test]
    fn a_hybrid_key_import_installs_its_canonical_key_and_a_hybrid_backbone() {
        use minip2p_example_common::decode_key_file;

        let directory = tempfile::tempdir().unwrap();
        let paths = scratch_paths(&directory);
        let source = directory.path().join("import.key");
        let hybrid = Keypair::generate_hybrid();
        std::fs::write(&source, encode_key_file(&hybrid)).unwrap();
        let mut host = RecordingHost::default();

        install_on(
            &mut host,
            &paths,
            Source::File("hostname = \"relay.example.com\"\n\n[mesh]\n"),
            None,
            Some(&source),
            &strict(),
        )
        .unwrap();

        let (identity_path, identity) = &host.keys[0];
        assert_eq!(identity_path, &paths.identity);
        assert_eq!(identity, encode_key_file(&hybrid).as_bytes());
        assert_eq!(identity.len(), 141);
        let (mesh_path, mesh) = &host.keys[1];
        assert_eq!(mesh_path, &paths.mesh);
        let backbone = decode_key_file(std::str::from_utf8(mesh).unwrap(), &paths.mesh).unwrap();
        assert!(backbone.is_pq(), "the generated backbone key is hybrid");
        let config = &host
            .files
            .iter()
            .find(|(path, _)| path == Path::new(CONFIG_PATH))
            .unwrap()
            .1;
        assert!(config.contains("hybrid_identity = true"), "{config}");
        assert!(
            host.calls
                .iter()
                .position(|call| call.starts_with(GROUPADD))
                < host
                    .calls
                    .iter()
                    .position(|call| call.starts_with("install_key")),
            "{:?}",
            host.calls
        );
    }

    #[cfg(feature = "pq")]
    #[test]
    fn hostname_install_merges_existing_config_before_validating_policy() {
        let directory = tempfile::tempdir().unwrap();
        let paths = scratch_paths(&directory);
        let existing = "\
hostname = \"relay.example.com\"
pq_kex_policy = \"require\"
hybrid_identity = true
";
        let mut host = RecordingHost::default();
        install_on(
            &mut host,
            &paths,
            Source::Hostname("relay.example.com"),
            Some(existing),
            None,
            &PolicyFlags {
                pq_auth_policy: Some("require".into()),
                ..PolicyFlags::default()
            },
        )
        .unwrap();
        let config = &host
            .files
            .iter()
            .find(|(path, _)| path == Path::new(CONFIG_PATH))
            .unwrap()
            .1;
        assert!(config.contains("pq_kex_policy = \"require\""), "{config}");
        assert!(config.contains("pq_auth_policy = \"require\""), "{config}");
        assert!(config.contains("hybrid_identity = true"), "{config}");
    }

    /// Runs `install_on` expecting a refusal, and checks the host was never
    /// asked anything: the refusal came before the first change.
    fn refused_before_the_host(
        paths: &KeyPaths,
        source: Source<'_>,
        import_key: Option<&Path>,
        policy: &PolicyFlags,
    ) -> String {
        let mut host = RecordingHost::default();
        let error = install_on(&mut host, paths, source, None, import_key, policy)
            .unwrap_err()
            .to_string();
        assert!(host.calls.is_empty(), "{error}: {:?}", host.calls);
        error
    }

    #[test]
    fn install_refuses_an_invalid_policy_before_touching_the_host() {
        let directory = tempfile::tempdir().unwrap();
        let paths = scratch_paths(&directory);
        let hostname = Source::Hostname("relay.example.com");

        let error = refused_before_the_host(
            &paths,
            hostname,
            None,
            &PolicyFlags {
                pq_auth_policy: Some("require".into()),
                hybrid_identity: true,
                ..PolicyFlags::default()
            },
        );
        assert!(error.contains("needs --pq-kex-policy require"), "{error}");

        let error = refused_before_the_host(
            &paths,
            hostname,
            None,
            &PolicyFlags {
                hybrid_identity: false,
                ..strict()
            },
        );
        #[cfg(feature = "pq")]
        assert!(error.contains("needs --hybrid-identity"), "{error}");
        #[cfg(not(feature = "pq"))]
        assert!(error.contains("`pq` feature"), "{error}");

        let error = refused_before_the_host(
            &paths,
            Source::File("hostname = \"relay.example.com\"\n\n[webtransport]\n"),
            None,
            &strict(),
        );
        #[cfg(feature = "pq")]
        assert!(error.contains("refuses --webtransport"), "{error}");
        #[cfg(not(feature = "pq"))]
        assert!(error.contains("`pq` feature"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_mismatched_and_symlinked_keys_before_touching_the_host() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let paths = scratch_paths(&directory);
        let ed25519 = encode_key_file(&Keypair::generate_ed25519());
        let hostname = Source::Hostname("relay.example.com");

        let target = directory.path().join("real.key");
        std::fs::write(&target, &ed25519).unwrap();
        symlink(&target, &paths.identity).unwrap();
        let error = refused_before_the_host(&paths, hostname, None, &PolicyFlags::default());
        assert!(error.contains("not a regular file"), "{error}");
        std::fs::remove_file(&paths.identity).unwrap();

        #[cfg(feature = "pq")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let source = directory.path().join("import.key");
            std::fs::write(&source, &ed25519).unwrap();
            let error = refused_before_the_host(&paths, hostname, Some(&source), &strict());
            assert!(error.contains("refusing to replace it"), "{error}");

            std::fs::write(&paths.identity, &ed25519).unwrap();
            std::fs::set_permissions(&paths.identity, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let error = refused_before_the_host(&paths, hostname, None, &strict());
            assert!(error.contains("holds an Ed25519 identity"), "{error}");
            assert_eq!(std::fs::read_to_string(&paths.identity).unwrap(), ed25519);
            std::fs::remove_file(&paths.identity).unwrap();

            std::fs::write(&paths.mesh, &ed25519).unwrap();
            let error = refused_before_the_host(&paths, hostname, None, &strict());
            assert!(error.contains("mesh.key holds an Ed25519"), "{error}");
            assert_eq!(std::fs::read_to_string(&paths.mesh).unwrap(), ed25519);
            std::fs::remove_file(&paths.mesh).unwrap();

            let hybrid = encode_key_file(&Keypair::generate_hybrid());
            std::fs::write(&paths.identity, &hybrid).unwrap();
            let error = refused_before_the_host(&paths, hostname, None, &PolicyFlags::default());
            assert!(error.contains("pass --hybrid-identity"), "{error}");
            std::fs::remove_file(&paths.identity).unwrap();

            std::fs::write(&paths.mesh, &hybrid).unwrap();
            let error = refused_before_the_host(&paths, hostname, None, &PolicyFlags::default());
            assert!(error.contains("pass --hybrid-identity"), "{error}");
        }
    }
}
