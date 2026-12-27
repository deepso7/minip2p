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

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, StdClock};
use minip2p_core::{Multiaddr, PeerId};
use minip2p_identity::{KeyType, PublicKey};
use minip2p_mdns::{MdnsAgent, MdnsConfig, MdnsDriver, MdnsEvent, MdnsSockets};
use socket2::{Domain, Socket, Type};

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    V4,
    V6,
}

impl Family {
    /// The address of the host numbered `host` on the shared link.
    fn address(self, host: u8) -> IpAddr {
        match self {
            Self::V4 => Ipv4Addr::new(10, 77, 0, host).into(),
            Self::V6 => Ipv6Addr::new(0xfd77, 0, 0, 0, 0, 0, 0, host.into()).into(),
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
    /// Another program's wildcard listener on port 5353, with only
    /// `SO_REUSEPORT` or with `SO_REUSEADDR` too. Reports `ready`, then the
    /// payload of each text datagram.
    Listener { reuse_address: bool },
    /// Sends [`PACKETS`] datagrams reading `unicast` to host 1, and as many
    /// reading `multicast` to the group.
    Sender,
}

impl Program {
    fn encode(self, family: Family) -> String {
        let family = match family {
            Family::V4 => "v4",
            Family::V6 => "v6",
        };
        match self {
            Self::Node(identity) => format!("{family} node {identity}"),
            Self::Listener { reuse_address } => format!("{family} listener {reuse_address}"),
            Self::Sender => format!("{family} sender"),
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
            "listener" => Self::Listener {
                reuse_address: words.next()?.parse().ok()?,
            },
            "sender" => Self::Sender,
            _ => return None,
        };
        Some((program, family))
    }

    fn run(self, family: Family) {
        match self {
            Self::Node(identity) => run_node(family, identity),
            Self::Listener { reuse_address } => run_listener(family, reuse_address),
            Self::Sender => run_sender(family),
        }
    }
}

fn peer(identity: u8) -> PeerId {
    PeerId::from_public_key(&PublicKey::new(KeyType::Ed25519, vec![identity; 32]))
}

fn run_node(family: Family, identity: u8) {
    let config = MdnsConfig {
        enable_ipv6: family == Family::V6,
        ..MdnsConfig::default()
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
    loop {
        driver.tick(clock.now(), std::slice::from_ref(&listen));
        while let Some(event) = driver.poll_event() {
            match event {
                MdnsEvent::PeerObserved { peer: found, .. } => {
                    let known = (1..=2).find(|identity| peer(*identity) == found);
                    eprintln!("discovered {}", known.expect("a peer of this test"));
                }
                other => eprintln!("{other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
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
    match (family.group(), family.address(1)) {
        (IpAddr::V4(group), IpAddr::V4(address)) => socket.join_multicast_v4(&group, &address),
        (IpAddr::V6(group), _) => socket.join_multicast_v6(&group, link_index()),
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

fn run_sender(family: Family) {
    let socket = UdpSocket::bind((family.address(2), 0)).expect("socket");
    if family == Family::V6 {
        socket2::SockRef::from(&socket)
            .set_multicast_if_v6(link_index())
            .expect("IPV6_MULTICAST_IF");
    }
    for _ in 0..PACKETS {
        socket
            .send_to(b"unicast", (family.address(1), 5353))
            .expect("send unicast");
        socket
            .send_to(b"multicast", (family.group(), 5353))
            .expect("send multicast");
    }
}

/// The index of the one link this namespace has.
fn link_index() -> u32 {
    std::fs::read_to_string("/sys/class/net/mdns0/ifindex")
        .ok()
        .and_then(|index| index.trim().parse().ok())
        .expect("the link's index")
}

/// A network namespace, deleted on drop along with its links.
struct Host {
    name: String,
    /// Its number on the shared link, and the identity of the node it runs.
    number: u8,
}

impl Host {
    /// Two fresh hosts, numbered 1 and 2, joined by one link that carries only
    /// `family`.
    fn pair(family: Family) -> [Self; 2] {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let pair = NEXT.fetch_add(1, Ordering::Relaxed);
        let hosts = [1, 2].map(|number| {
            let name = format!("minip2p-{}-{pair}-{number}", std::process::id());
            ip(&format!("netns add {name}"));
            Self { name, number }
        });
        let [first, second] = &hosts;
        first.ip(&format!(
            "link add mdns0 type veth peer name mdns0 netns {}",
            second.name
        ));
        for host in &hosts {
            let number = host.number;
            host.ip("link set lo up");
            host.ip("link set mdns0 addrgenmode none");
            host.ip("link set mdns0 up");
            match family {
                Family::V4 => host.ip(&format!("addr add 10.77.0.{number}/24 dev mdns0")),
                Family::V6 => {
                    host.ip(&format!("addr add fd77::{number}/64 dev mdns0 nodad"));
                    host.ip(&format!("addr add fe80::{number}/64 dev mdns0 nodad"));
                }
            }
        }
        hosts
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
        Running { child, reports }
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
        }
        seen
    }

    fn wait_until_ready(&self) {
        assert_eq!(self.count(["ready"], 1), [1], "the program starts");
    }

    fn discovers(&self, identity: u8) -> bool {
        self.count([&format!("discovered {identity}")], 1) == [1]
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
        let _sender = second.start(OTHER_USER, Program::Sender, family);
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
