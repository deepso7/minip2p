//! Runs `MdnsSockets` between Linux network namespaces, where each host has a
//! link, a loopback interface and a port 5353 of its own.
//!
//! Two endpoints in one namespace hear each other on every interface they
//! share, which hides a datagram delivered to the wrong interface's socket.
//! Only separate namespaces show that.
//!
//! The tests need root for the namespaces, so they are ignored by default:
//!
//! ```text
//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" \
//!   cargo test -p minip2p-mdns --test netns -- --ignored
//! ```
//!
//! The mDNS nodes and the other programs beside them run without privileges.
//! Each is this same test binary, started inside a namespace with [`PROGRAM`]
//! naming a [`Program`], and reports to its test one line at a time on stderr.
//! A new scenario needs a [`Host`] or two, the programs to run on them, and the
//! reports to wait for.

#![cfg(all(target_os = "linux", feature = "std"))]

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, StdClock};
use minip2p_core::{Multiaddr, PeerId};
use minip2p_identity::{KeyType, PublicKey};
use minip2p_mdns::{MdnsAgent, MdnsConfig, MdnsDriver, MdnsError, MdnsEvent, MdnsSockets};
use socket2::{Domain, Protocol, Socket, Type};

/// The variable that tells a copy of this binary which program to be.
const PROGRAM: &str = "MINIP2P_NETNS_PROGRAM";

/// How long a test waits for a report that should come.
const PATIENCE: Duration = Duration::from_secs(10);

/// Fresh namespace pairs per family: enough that delivery which only works by
/// chance does not pass.
const TRIALS: usize = 8;

/// Datagrams of each kind sent to another program's listener.
const PACKETS: usize = 10;

/// The user the mDNS nodes run as.
const NODE_USER: u32 = 65_534;

/// Some other unprivileged user.
const OTHER_USER: u32 = 65_533;

/// The user that may capture packets.
const ROOT: u32 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    V4,
    V6,
}

impl Family {
    /// The address of the host numbered `host` on the link numbered `link`.
    fn address(self, link: u8, host: u8) -> IpAddr {
        match self {
            Self::V4 => Ipv4Addr::new(10, 77, link, host).into(),
            Self::V6 => Ipv6Addr::new(0xfd77, 0, 0, link.into(), 0, 0, 0, host.into()).into(),
        }
    }

    /// Where that host's mDNS packets on that link come from.
    fn source(self, link: u8, host: u8) -> IpAddr {
        match self {
            Self::V4 => self.address(link, host),
            Self::V6 => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, link.into(), host.into()).into(),
        }
    }

    fn group(self) -> IpAddr {
        match self {
            Self::V4 => Ipv4Addr::new(224, 0, 0, 251).into(),
            Self::V6 => Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb).into(),
        }
    }

    fn unspecified(self) -> IpAddr {
        match self {
            Self::V4 => Ipv4Addr::UNSPECIFIED.into(),
            Self::V6 => Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}

/// What a copy of this binary does inside a namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Program {
    /// An mDNS node with this identity. Reports `ready`, then
    /// `discovered <identity>` for each peer it observes.
    ///
    /// It listens on its family's wildcard address, which is announced only on
    /// interfaces of that family: loopback has both in every test.
    Node(u8),
    /// As [`Node`](Self::Node), using only the interface that holds `selected`
    /// if there is one, and doing in fractions of a second what takes others
    /// minutes. Also reports `goodbye <identity>`, `unavailable <address>` and
    /// `recovered`. After [`Host::dismiss_node`] it shuts down and reports
    /// `left`.
    Quick {
        identity: u8,
        selected: Option<IpAddr>,
    },
    /// Captures every packet to or from UDP port 5353 on any interface but
    /// loopback.
    /// Reports `ready`, then `heard <source>` for each, or its payload if that
    /// is a [`Sender`](Self::Sender)'s.
    Observer,
    /// Another program's wildcard listener on port 5353, with only
    /// `SO_REUSEPORT` or with `SO_REUSEADDR` too. Reports `ready`, then the
    /// payload of each text datagram.
    Listener { reuse_address: bool },
    /// Sends [`PACKETS`] datagrams reading `unicast` to host 1 on this link,
    /// and as many reading `multicast` to the group there, from the host with
    /// this number.
    Sender { link: u8, host: u8 },
}

impl Program {
    fn encode(self, family: Family) -> String {
        let family = match family {
            Family::V4 => "v4",
            Family::V6 => "v6",
        };
        match self {
            Self::Node(identity) => format!("{family} node {identity}"),
            Self::Quick {
                identity,
                selected: None,
            } => format!("{family} quick {identity}"),
            Self::Quick {
                identity,
                selected: Some(address),
            } => format!("{family} quick {identity} {address}"),
            Self::Observer => format!("{family} observer"),
            Self::Listener { reuse_address } => format!("{family} listener {reuse_address}"),
            Self::Sender { link, host } => format!("{family} sender {link} {host}"),
        }
    }

    fn decode(text: &str) -> Option<(Self, Family)> {
        let mut words = text.split(' ');
        let family = match words.next()? {
            "v4" => Family::V4,
            "v6" => Family::V6,
            _ => return None,
        };
        let program = match words.next()? {
            "node" => Self::Node(words.next()?.parse().ok()?),
            "quick" => Self::Quick {
                identity: words.next()?.parse().ok()?,
                selected: words.next().map(str::parse).transpose().ok()?,
            },
            "observer" => Self::Observer,
            "listener" => Self::Listener {
                reuse_address: words.next()?.parse().ok()?,
            },
            "sender" => Self::Sender {
                link: words.next()?.parse().ok()?,
                host: words.next()?.parse().ok()?,
            },
            _ => return None,
        };
        Some((program, family))
    }

    fn run(self, family: Family) {
        match self {
            Self::Node(identity) => run_node(family, identity, MdnsConfig::default()),
            Self::Quick { identity, selected } => {
                let config = MdnsConfig {
                    query_interval_ms: 100,
                    interface_refresh_ms: 100,
                    interfaces: selected.map(|address| vec![address]),
                    ..MdnsConfig::default()
                };
                run_node(family, identity, config);
            }
            Self::Observer => run_observer(),
            Self::Listener { reuse_address } => run_listener(family, reuse_address),
            Self::Sender { link, host } => run_sender(family, link, host),
        }
    }
}

fn peer(identity: u8) -> PeerId {
    PeerId::from_public_key(&PublicKey::new(KeyType::Ed25519, vec![identity; 32]))
}

fn run_node(family: Family, identity: u8, config: MdnsConfig) {
    let config = MdnsConfig {
        enable_ipv6: family == Family::V6,
        ..config
    };
    let agent = MdnsAgent::new(peer(identity), config.clone(), [identity; 32]).expect("agent");
    let sockets = MdnsSockets::new(&config).expect("mDNS sockets");
    let mut driver = MdnsDriver::new(agent, sockets, &config);
    let listen: Multiaddr = match family {
        Family::V4 => "/ip4/0.0.0.0/udp/4001/quic-v1",
        Family::V6 => "/ip6/::/udp/4001/quic-v1",
    }
    .parse()
    .expect("listen address");
    let mut clock = StdClock::new();
    eprintln!("ready");
    while !dismissed() {
        driver.tick(clock.now(), std::slice::from_ref(&listen));
        while let Some(event) = driver.poll_event() {
            match event {
                MdnsEvent::PeerObserved { peer: found, addrs } => {
                    let known = (1..=3).find(|identity| peer(*identity) == found);
                    let known = known.expect("a peer of this test");
                    if addrs.iter().all(|(_, ttl_ms)| *ttl_ms == 0) {
                        eprintln!("goodbye {known}");
                    } else {
                        eprintln!("discovered {known}");
                    }
                }
                MdnsEvent::Failed {
                    error: MdnsError::SelectedAddressUnavailable { address },
                } => eprintln!("unavailable {address}"),
                MdnsEvent::Recovered => eprintln!("recovered"),
                other => eprintln!("{other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    driver.shutdown(clock.now()).expect("say goodbye");
    eprintln!("left");
}

/// Whether [`Host::dismiss_node`] was called for this namespace.
fn dismissed() -> bool {
    std::fs::read_to_string("/sys/class/net/lo/ifalias").is_ok_and(|alias| alias.trim() == "leave")
}

fn run_observer() {
    let every_protocol = Protocol::from(i32::from(3u16.to_be()));
    let mut socket =
        Socket::new(Domain::PACKET, Type::DGRAM, Some(every_protocol)).expect("packet socket");
    eprintln!("ready");
    let mut buffer = [0u8; 9_000];
    loop {
        let len = socket.read(&mut buffer).expect("capture");
        match buffer.get(..len).and_then(mdns_packet) {
            Some((source, _)) if source.is_loopback() => {}
            Some((_, b"unicast")) => eprintln!("unicast"),
            Some((_, b"multicast")) => eprintln!("multicast"),
            Some((source, _)) => eprintln!("heard {source}"),
            None => {}
        }
    }
}

/// The source and payload of an IP packet without options that is to or from
/// UDP port 5353.
fn mdns_packet(packet: &[u8]) -> Option<(IpAddr, &[u8])> {
    let (protocol, source, udp): (_, IpAddr, _) = if packet.first()? >> 4 == 4 {
        let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
        (packet.get(9)?, source.into(), packet.get(20..)?)
    } else {
        let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
        (packet.get(6)?, source.into(), packet.get(40..)?)
    };
    let port = 5353u16.to_be_bytes();
    let ports = [udp.get(..2)?, udp.get(2..4)?];
    (*protocol == 17 && ports.contains(&&port[..])).then_some((source, udp.get(8..)?))
}

fn run_listener(family: Family, reuse_address: bool) {
    let domain = match family {
        Family::V4 => Domain::IPV4,
        Family::V6 => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, None).expect("socket");
    socket
        .set_reuse_address(reuse_address)
        .expect("SO_REUSEADDR");
    socket.set_reuse_port(true).expect("SO_REUSEPORT");
    if family == Family::V6 {
        socket.set_only_v6(true).expect("IPV6_V6ONLY");
    }
    socket
        .bind(&SocketAddr::new(family.unspecified(), 5353).into())
        .expect("another program shares port 5353");
    let socket = UdpSocket::from(socket);
    match (family.group(), family.address(0, 1)) {
        (IpAddr::V4(group), IpAddr::V4(address)) => socket.join_multicast_v4(&group, &address),
        (IpAddr::V6(group), _) => socket.join_multicast_v6(&group, link_index(0)),
        _ => return,
    }
    .expect("join the mDNS group");
    eprintln!("ready");
    let mut buffer = [0u8; 9_000];
    loop {
        let (len, _) = socket.recv_from(&mut buffer).expect("receive");
        let payload = buffer.get(..len).unwrap_or_default();
        if payload.is_ascii() {
            eprintln!("{}", String::from_utf8_lossy(payload));
        }
    }
}

fn run_sender(family: Family, link: u8, host: u8) {
    let socket = UdpSocket::bind((family.address(link, host), 0)).expect("socket");
    if family == Family::V6 {
        socket2::SockRef::from(&socket)
            .set_multicast_if_v6(link_index(link))
            .expect("IPV6_MULTICAST_IF");
    }
    for _ in 0..PACKETS {
        socket
            .send_to(b"unicast", (family.address(link, 1), 5353))
            .expect("send unicast");
        socket
            .send_to(b"multicast", (family.group(), 5353))
            .expect("send multicast");
    }
}

/// The interface index of the link numbered `link`.
fn link_index(link: u8) -> u32 {
    std::fs::read_to_string(format!("/sys/class/net/mdns{link}/ifindex"))
        .ok()
        .and_then(|index| index.trim().parse().ok())
        .expect("the link's index")
}

/// A network namespace, deleted on drop along with its links.
struct Host {
    name: String,
    /// Its number on every link, and the identity of the node it runs.
    number: u8,
}

impl Host {
    /// Two fresh hosts, numbered 1 and 2, joined by one link that carries only
    /// `family`.
    fn pair(family: Family) -> [Self; 2] {
        let hosts = [1, 2].map(Self::new);
        let [first, second] = &hosts;
        first.link(0, second, family, true);
        hosts
    }

    fn new(number: u8) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("minip2p-{}-{unique}", std::process::id());
        ip(&format!("netns add {name}"));
        let host = Self { name, number };
        host.ip("link set lo up");
        host
    }

    /// Joins this host and `other` by a link, which is down here unless `up`.
    fn link(&self, link: u8, other: &Self, family: Family, up: bool) {
        self.ip(&format!(
            "link add mdns{link} type veth peer name mdns{link} netns {}",
            other.name
        ));
        for host in [self, other] {
            host.ip(&format!("link set mdns{link} addrgenmode none"));
            if up || host.number == other.number {
                host.ip(&format!("link set mdns{link} up"));
            }
            host.address("add", family.address(link, host.number), link);
            if family == Family::V6 {
                host.address("add", family.source(link, host.number), link);
            }
        }
    }

    /// Adds `address` to the interface of the link numbered `link`, or deletes
    /// it with `change` as `del`.
    fn address(&self, change: &str, address: IpAddr, link: u8) {
        let prefix = if address.is_ipv4() { "24" } else { "64 nodad" };
        self.ip(&format!("addr {change} dev mdns{link} {address}/{prefix}"));
    }

    /// Runs `ip` inside this namespace.
    fn ip(&self, args: &str) {
        ip(&format!("-n {} {args}", self.name));
    }

    /// Starts `program` here as the unprivileged `user`.
    ///
    /// The binary goes along as an open file, because a build directory may sit
    /// under a home that only its owner can enter.
    fn start(&self, user: u32, program: Program, family: Family) -> Running {
        let mut child = Command::new("ip")
            .args(["netns", "exec", &self.name, "setpriv"])
            .args([format!("--reuid={user}"), format!("--regid={user}")])
            .arg("--clear-groups")
            .arg("/proc/self/fd/0")
            .args(["--ignored", "--exact", "--nocapture", "program"])
            .env(PROGRAM, program.encode(family))
            .current_dir("/")
            .stdin(File::open("/proc/self/exe").expect("open this binary"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start a program in the namespace");
        let output = child.stderr.take().expect("piped stderr");
        let (sender, reports) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Running {
            child,
            reports,
            log: RefCell::default(),
        }
    }

    /// Has this host's [`Program::Quick`] nodes shut down.
    fn dismiss_node(&self) {
        self.ip("link set lo alias leave");
    }

    /// Starts this host's mDNS node.
    fn start_node(&self, family: Family) -> Running {
        self.start(NODE_USER, Program::Node(self.number), family)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        drop(
            Command::new("ip")
                .args(["netns", "delete", &self.name])
                .status(),
        );
    }
}

fn ip(args: &str) {
    let output = Command::new("ip")
        .args(args.split(' '))
        .output()
        .expect("run ip");
    assert!(
        output.status.success(),
        "ip {args} (these tests need root): {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A program started in a namespace, killed on drop.
struct Running {
    child: Child,
    reports: Receiver<String>,
    /// Every report read so far.
    log: RefCell<Vec<String>>,
}

impl Running {
    /// Waits until each of `wanted` was reported `count` times, and returns how
    /// often each was. Gives up after [`PATIENCE`].
    fn count<const N: usize>(&self, wanted: [&str; N], count: usize) -> [usize; N] {
        let deadline = Instant::now() + PATIENCE;
        let mut seen = [0; N];
        while seen.iter().any(|seen| *seen < count) {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(report) = self.reports.recv_timeout(left) else {
                break;
            };
            match wanted.iter().position(|wanted| *wanted == report) {
                Some(index) => seen.iter_mut().skip(index).take(1).for_each(|n| *n += 1),
                None => println!("{report}"),
            }
            self.log.borrow_mut().push(report);
        }
        seen
    }

    fn wait_until_ready(&self) {
        assert_eq!(self.count(["ready"], 1), [1], "the program starts");
    }

    fn discovers(&self, identity: u8) -> bool {
        self.reports(&format!("discovered {identity}"))
    }

    /// Waits for one more report reading `wanted`.
    fn reports(&self, wanted: &str) -> bool {
        self.count([wanted], 1) == [1]
    }

    /// Whether one of the reports read so far is `text`.
    fn has_reported(&self, text: &str) -> bool {
        self.log.borrow().iter().any(|report| report == text)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Runs `trial` for every case at once and returns the results in order.
fn in_parallel<C: Copy + Send, T: Send>(cases: &[C], trial: impl Fn(C) -> T + Sync) -> Vec<T> {
    std::thread::scope(|scope| {
        let trial = &trial;
        let running: Vec<_> = cases
            .iter()
            .copied()
            .map(|case| scope.spawn(move || trial(case)))
            .collect();
        running
            .into_iter()
            .map(|trial| trial.join().expect("the trial finishes"))
            .collect()
    })
}

/// Not a test: what [`Host::start`] runs inside a namespace.
#[test]
#[ignore = "started by the other tests in this file"]
fn program() {
    if let Ok(program) = std::env::var(PROGRAM) {
        let (program, family) = Program::decode(&program).expect("a known program");
        program.run(family);
    }
}

fn hosts_on_one_link_discover_each_other(family: Family) {
    let found: usize = in_parallel(&[(); TRIALS], |()| {
        let [first, second] = Host::pair(family);
        let nodes = [first.start_node(family), second.start_node(family)];
        let [first, second] = &nodes;
        usize::from(first.discovers(2)) + usize::from(second.discovers(1))
    })
    .into_iter()
    .sum();
    assert_eq!(found, 2 * TRIALS, "{family:?} directions discovered");
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn hosts_on_one_link_discover_each_other_over_ipv4() {
    hosts_on_one_link_discover_each_other(Family::V4);
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn hosts_on_one_link_discover_each_other_over_ipv6() {
    hosts_on_one_link_discover_each_other(Family::V6);
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn a_down_interface_does_not_stop_discovery_on_another() {
    let [first, second] = Host::pair(Family::V4);
    first.ip("link add down0 type veth peer name down1");
    first.ip("addr add 198.51.100.1/24 dev down0");
    let nodes = [first.start_node(Family::V4), second.start_node(Family::V4)];
    let [first, second] = &nodes;
    assert_eq!([first.discovers(2), second.discovers(1)], [true; 2]);
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn two_nodes_on_one_host_discover_each_other() {
    let found = in_parallel(&[Family::V4, Family::V6], |family| {
        let [host, _other] = Host::pair(family);
        let first = host.start(NODE_USER, Program::Node(1), family);
        let second = host.start(NODE_USER, Program::Node(2), family);
        [first.discovers(2), second.discovers(1)]
    });
    assert_eq!(found, [[true; 2]; 2], "IPv4, then IPv6");
}

/// Counts what a listener that was there first gets once a node joins it.
fn listener_beside_a_node_receives(user: u32, reuse_address: bool) -> Vec<[usize; 2]> {
    in_parallel(&[Family::V4, Family::V6], |family| {
        let [first, second] = Host::pair(family);
        let listener = first.start(user, Program::Listener { reuse_address }, family);
        listener.wait_until_ready();
        let node = first.start_node(family);
        node.wait_until_ready();
        let _sender = second.start(OTHER_USER, Program::Sender { link: 0, host: 2 }, family);
        listener.count(["unicast", "multicast"], PACKETS)
    })
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn another_users_listener_keeps_its_unicast_and_multicast() {
    assert_eq!(
        listener_beside_a_node_receives(OTHER_USER, true),
        [[PACKETS; 2]; 2],
        "[unicast, multicast] received over IPv4, then IPv6"
    );
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn the_same_users_reuseport_only_listener_shares_the_port() {
    assert_eq!(
        listener_beside_a_node_receives(NODE_USER, false),
        [[PACKETS; 2]; 2],
        "[unicast, multicast] received over IPv4, then IPv6"
    );
}

/// Host 1 with one link to host 2 and three to host 3, of which host 3 captures
/// everything: link 1 is up, link 2 is down on host 1, and link 3 doesn't exist
/// yet. Hosts 2 and 3 run nodes.
struct Crossroads {
    family: Family,
    here: Host,
    _neighbour_host: Host,
    stranger_host: Host,
    neighbour: Running,
    stranger: Running,
    observer: Running,
}

impl Crossroads {
    fn new(family: Family) -> Self {
        let [here, neighbour_host] = Host::pair(family);
        let stranger_host = Host::new(3);
        here.link(1, &stranger_host, family, true);
        here.link(2, &stranger_host, family, false);
        let observer = stranger_host.start(ROOT, Program::Observer, family);
        observer.wait_until_ready();
        let quick = |identity| Program::Quick {
            identity,
            selected: None,
        };
        Self {
            family,
            neighbour: neighbour_host.start(NODE_USER, quick(2), family),
            stranger: stranger_host.start(NODE_USER, quick(3), family),
            here,
            _neighbour_host: neighbour_host,
            stranger_host,
            observer,
        }
    }

    /// Starts host 1's node and waits until it has met host 2's.
    fn start_node(&self, selected: Option<IpAddr>) -> Running {
        let program = Program::Quick {
            identity: 1,
            selected,
        };
        let node = self.here.start(NODE_USER, program, self.family);
        assert!(node.discovers(2) && self.neighbour.discovers(1));
        node
    }

    /// Brings link 2 up and adds link 3.
    fn open_more_links(&self) {
        self.here.ip("link set mdns2 up");
        self.here.link(3, &self.stranger_host, self.family, true);
    }
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn a_node_without_a_selection_is_heard_on_every_link() {
    in_parallel(&[Family::V4, Family::V6], |family| {
        let hosts = Crossroads::new(family);
        let node = hosts.start_node(None);
        let heard = |link| format!("heard {}", family.source(link, 1));
        assert!(hosts.observer.reports(&heard(1)));
        assert!(node.discovers(3) && hosts.stranger.discovers(1));
        hosts.open_more_links();
        let [second, third] = [heard(2), heard(3)];
        let seen = hosts.observer.count([&second, &third], 1);
        assert!(!seen.contains(&0), "links 2 and 3: {seen:?}");
        hosts.here.dismiss_node();
        assert!(hosts.stranger.reports("goodbye 1"));
    });
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn a_selected_interface_is_the_only_one_used() {
    in_parallel(&[Family::V4, Family::V6], |family| {
        let hosts = Crossroads::new(family);
        let selected = family.address(0, 1);
        let node = hosts.start_node(Some(selected));

        hosts.open_more_links();
        hosts.here.address("del", selected, 0);
        assert!(
            node.reports(&format!("unavailable {selected}")),
            "a refresh, which has seen the other links too"
        );
        hosts.here.address("add", selected, 0);
        assert!(node.reports("recovered") && node.discovers(2));

        hosts.here.dismiss_node();
        assert!(node.reports("left") && hosts.neighbour.reports("goodbye 1"));

        let last = Program::Sender { link: 1, host: 3 };
        let _sender = hosts.stranger_host.start(OTHER_USER, last, family);
        assert!(
            hosts.observer.reports("multicast"),
            "captured after all else"
        );
        let observer = &hosts.observer;
        assert!(observer.has_reported(&format!("heard {}", family.source(1, 3))));
        let from_here = |report: &&String| {
            let source = report.strip_prefix("heard ").map(str::parse::<IpAddr>);
            source.is_some_and(|source| match source.expect("an address") {
                IpAddr::V4(ip) => !matches!(ip.octets(), [.., 3]),
                IpAddr::V6(ip) => !matches!(ip.segments(), [.., 3]),
            })
        };
        let log = observer.log.borrow();
        let strays: Vec<_> = log.iter().filter(from_here).collect();
        assert!(strays.is_empty(), "{family:?}: {strays:?}");
        assert!(!node.has_reported("discovered 3"));
        assert!(!hosts.stranger.has_reported("discovered 1"));
    });
}

#[test]
#[ignore = "needs root to create network namespaces"]
fn a_selected_loopback_works_except_over_ipv6() {
    let host = Host::new(1);
    let start = |identity, family, address: IpAddr| {
        let program = Program::Quick {
            identity,
            selected: Some(address),
        };
        host.start(NODE_USER, program, family)
    };
    let first = start(1, Family::V4, Ipv4Addr::LOCALHOST.into());
    let second = start(2, Family::V4, Ipv4Addr::LOCALHOST.into());
    assert!(first.discovers(2) && second.discovers(1));
    let ipv6 = start(3, Family::V6, Ipv6Addr::LOCALHOST.into());
    assert!(ipv6.reports("unavailable ::1"));
}
