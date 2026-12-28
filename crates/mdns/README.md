# minip2p-mdns

Sans-I/O libp2p mDNS discovery for `_p2p._udp.local`, with a driver and an optional `std` socket adapter. All of it is `no_std + alloc`; callers supply time.

```text
MdnsDriver          budgets, interface refresh, the on-link check
  -> MdnsAgent      DNS scheduling and validation
  -> MdnsIo         interfaces, datagrams in, datagrams out
```

`MdnsAgent` is the deterministic core: it decides what to say and when, and callers hand it time, interface snapshots, and incoming datagrams, then drain outgoing actions and observations. Each interface is queried on its own schedule, so a peer answering on one does not slow the search on another.

`MdnsDriver` runs that agent against an `MdnsIo`. It owns the decisions about _how much_: how many datagrams to read and send per turn, when to re-enumerate interfaces, what to do when the I/O fails, and which datagrams to drop before the agent ever sees them. None of that is platform work, so it is the same code wherever the datagrams come from.

Time is the host's. `tick` and `shutdown` take a `minip2p_core::platform::Now`, and `next_deadline(now)` on the driver, the agent, and `MdnsIo` returns an absolute `minip2p_core::platform::Deadline` on that same monotonic timeline, so it folds directly with the host's other deadlines. Nothing in this crate keeps a clock or an epoch of its own: the first interface refresh is armed one interval after the first tick. Work a tick's budget left over is due now, an overdue timer reports its past due time, and a driver that has been shut down reports `None`.

## Choosing interfaces

By default mDNS runs on every interface, whatever the host listens on. `MdnsConfig::interfaces` limits it to those that hold one of the given local addresses:

```rust
use minip2p_mdns::MdnsConfig;

let config = MdnsConfig {
    interfaces: Some(vec!["192.168.1.5".parse()?]),
    ..MdnsConfig::default()
};
config.validate()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- Everywhere else mDNS sends and accepts nothing: no queries, answers or goodbyes, at startup, on a refresh or at shutdown. `MdnsSockets` opens no socket there. The agent and driver apply the selection too, so it holds for every `MdnsIo`.
- It is per address family: an interface selected by its IPv4 address stays silent over IPv6 unless one of its IPv6 addresses is selected too.
- Of a selected interface only the selected addresses count. A wildcard listen address is announced as those, and peers are heard from their subnets and, over IPv6, from link-local addresses. A concrete listen address is still announced on every interface in use, also when another interface holds it, as it is without a selection.
- It never falls back. An address that no interface holds is reported once as `MdnsError::SelectedAddressUnavailable`, and every refresh looks for it again. If DHCP gives the interface another address, mDNS is silent there until the selected one returns.
- Address changes count from the next refresh. Until then an interface that has just lost its selected address is still in use, but no other is.
- `SmoltcpMdnsIo` has one interface and joins the mDNS groups on it whatever is selected, so its stack may send IGMP or MLD membership reports. They carry no mDNS data.
- `validate` refuses an empty list, addresses that are unspecified, multicast, broadcast, IPv4-mapped or IPv6 link-local, and any IPv6 address without `enable_ipv6`.
- `127.0.0.1` selects loopback. On Linux `::1` is always reported as unavailable, because `MdnsSockets` doesn't use IPv6 there.

## Failure

A hard I/O failure does not end mDNS, and a failure on one interface does not stop the others. `tick` returns nothing; the driver queues `MdnsEvent::Failed { error }` and retries, first after `MDNS_FAILURE_RETRY` (100 ms) and then at doubling intervals up to `interface_refresh_ms`, so an interface that stays down barely wakes the host. `is_active` stays true throughout.

- **Sending fails on an interface:** everything for it is dropped until a retry, which sends a fresh query there. Once one goes out, startup probing restarts on that interface, so discovery resumes without waiting out a steady query interval.
- **Receiving fails on an interface:** the others are still read, and probing restarts once it works again.
- **An interface cannot be set up:** it is reported, and every interface refresh tries again.
- **No interface holds a selected address:** nothing is sent for it, and every refresh looks again. An interface that has the address but cannot be set up is reported for both.
- **The refresh itself fails:** the interfaces already known keep running.
- **The carrier fails** (`poll`, or a send or receive error that names no interface): nothing can run, so ticks before the retry do nothing and `next_deadline` reports exactly the retry time, however overdue the rest is.

`Failed` is queued when one of these starts and when it changes; the same failure again — same variant, `MdnsIoOperation`, and interface, whatever the platform's `kind` or `detail` — is not reported twice. `MdnsEvent::Recovered` is queued once, when nothing is failing any more. A failure whose interface went away has ended too.

`MdnsError::Io` is typed: the `operation` that failed, a portable `minip2p_core::platform::IoErrorKind`, the `interface` it was for (`None` for carrier-wide work such as enumerating interfaces), and the platform's `detail` text.

`shutdown` still returns its error. Every goodbye is attempted, whichever interfaces are failing. One that could not be sent — a hard I/O failure, or a carrier still `Congested` after a bounded drain — is returned and also queued as a final `Failed`, even if it repeats an active failure; no `Recovered` follows. A second `shutdown` returns `Ok` and queues nothing, and dropping the driver still attempts the goodbyes silently.

Three errors are not failures at all: `UnknownInterface` (the packet is dropped with its interface), `Oversized` (dropped, since it will never fit), and `Congested` (one datagram per interface is parked for a later turn; what follows it there is dropped until it has gone, and no other interface waits).

## Implementations

`MdnsSockets` is the hosted one: per-interface multicast sockets over `socket2`, with interface enumeration. It needs the `std` feature, on by default. It is a `PollSource`: a std host attaches it to its shared readiness poll (the `Endpoint` does, as a swarm host source), so a datagram wakes the host, which then ticks the driver; each receive socket is registered under a token derived from its stable interface id, so an interface refresh registers only the sockets it adds. An interface whose sockets cannot be built or registered is left out and listed in `setup_errors`, at construction as on a refresh, and keeps its id while each refresh tries it again. `MdnsSockets::new` fails only if the interfaces cannot be listed or the target is unsupported. With `enable_ipv6` on Linux, IPv6 on the loopback interface `lo` is left out, because it has no multicast route by default and every send would fail; endpoints on one host still find each other over IPv6 through another interface, or over IPv4 loopback. There is no socket-polling cadence, so `next_deadline` reports only real timers: the next interface refresh, the agent's next word, and the carrier's deadlines.

On Linux it opens one socket per interface and address family, bound to the mDNS group on that interface, and both receives and sends with it. Other programs on the host keep the unicast sent to their own port 5353 sockets. Unicast sent to port 5353 for minip2p is not received, and its queries never ask for a unicast response. Over IPv6 its packets come from the interface's link-local address.

On macOS and other Apple systems the same kind of socket receives, but the system refuses to send from it. Each send opens a socket on the wildcard address and closes it again. A socket bound to the interface's address would take the unicast replies meant for mDNSResponder and delay lookups by about a second, and macOS refuses that bind unless the same user already holds the port. The system therefore picks the source address: on an interface with several IPv4 addresses that may not be the selected one, and over IPv6 it is the link-local address.

Other systems use two sockets: one bound to the wildcard address to receive, and one bound to the interface's address to send.

`tests/netns.rs` checks this between Linux network namespaces. It needs root, so it is ignored by default; CI runs it, and the top of the file has the command.

`SmoltcpMdnsIo` is the embedded one, over [smoltcp] — a TCP/IP stack, not an operating system. It needs the `smoltcp` feature and nothing else. The host can give it a dedicated device and interface with `new`, or install its sockets and group memberships into a `SmoltcpStack` shared with TCP using `on_stack`. smoltcp has one interface, so mDNS sees one per family, and `refresh` re-reads its addresses — which is how an address arriving by DHCP or SLAAC reaches the agent.

Nothing moves in a stack like that except when it is driven, so `next_deadline` matters more here than it does with sockets: honouring it is what lets a device sleep between packets instead of polling to find out nothing happened. It is also why the send rings fill — a burst is queued long before anything drains them — so a send with no room left drives the stack itself and tries again, and reports `Congested` only if the link still will not take it. A datagram already waiting in one of its UDP sockets — put there by the driver's own last poll, or by another user of a shared stack — makes its `next_deadline` now. smoltcp's own timers come back as a delay, which the carrier adds to the caller's reading (saturating), so they land on the caller's timeline rather than smoltcp's. A frame still in the device is invisible to it, though: the host must also wake whenever its device receives input, as it already must for TCP on the same stack.

Hosts with neither implement `MdnsIo` over their own stack. Nothing above the seam changes: the agent, the driver, the budgets, and the on-link check are the same code either way, and each implementation is covered by its own suite — a loopback pair for `MdnsSockets`, a shared frame bus for `SmoltcpMdnsIo`.

[smoltcp]: https://docs.rs/smoltcp

## Writing an `MdnsIo`

Seven operations, of which three have defaults: which interfaces exist and what addresses they hold (`interfaces`), a re-read of them that says whether they moved (`refresh` — the path an address arriving by DHCP or SLAAC takes), why any of them could not be set up (`setup_errors`, none by default), one waiting datagram (`receive`), one datagram out of a chosen interface (`send`), and — for a stack that runs in this process — `poll` and `next_deadline`.

Four details matter:

- **`InterfaceId`s must be stable** while an interface is up, and must never be reused for a different one: the agent tracks per-interface state against them.
- **`receive` never blocks.** Returning `None` means nothing is waiting, so an implementation with several sockets should rotate between them rather than drain one first, or a busy interface will spend the whole budget while a quiet one waits.
- **Report what you wrote, never more.** The driver's buffer is one byte longer than the largest datagram mDNS will act on, so filling it is how truncation is recognised; capping a read at some smaller length of your own would hand over a truncated claim wearing a plausible length.
- **A full send buffer is `Congested`, not a failure.** The driver sends up to 128 datagrams a turn, so a burst can outrun a queue that drains only when the stack is driven. Saying so parks the datagram for a later turn; reporting a general failure instead puts the interface into its failure state over a moment's backpressure. A datagram the buffer could never hold is `Oversized` rather than `Congested`, and the driver drops it: draining cannot make room that does not exist, so parking it would retry the same impossible send forever.

Any other error is a hard failure the driver backs off from and retries. Name the `MdnsIoOperation` and, for work on one interface, the interface in `MdnsError::Io`: without it, a failed `send` or `receive` stops every interface until the retry. After a `receive` error the driver asks again for the others' datagrams, so move the rotation on before returning one. A `refresh` that cannot set one interface up carries on with the rest and lists that one in `setup_errors`.

A `Box<I>` of any carrier (`Box<dyn MdnsIo>` included) is itself an `MdnsIo` that forwards all seven operations, so a host can store a carrier without naming its type and an embedded stack behind the box is still driven.

`poll` defaults to doing nothing, which is right for a socket an operating system services. A stack running in this process needs it: the driver calls it before reading, after writing, and once more before releasing the carrier at shutdown — that last one is what gets the goodbyes onto the wire. `next_deadline` defaults to `None`; a carrier with timers of its own reports when it next needs `poll` as an absolute `Deadline` on the host's timeline (a relative delay goes through `Now::deadline_after`, which saturates), and a datagram it already holds as a deadline of now.

A claim carries whatever the host listens on — `/quic-v1`, `/tcp`, or a circuit through a relay — because a device with no operating system has only the first of those, and mDNS that could not say so would find peers on the link and leave them no way back.

mDNS claims are unauthenticated. The transport's own handshake (TLS over QUIC, Noise over TCP) verifies the remote peer identity later, while the shared discovery book bounds retained claims and automatic dial traffic. Endpoint automatic dials from mDNS are direct-only: an unauthenticated claim never authorizes a configured relay or HOP CONNECT.

This is a libp2p wire-interoperable mDNS subset, not complete RFC 6762 support. Known-answer suppression, probing/conflict resolution, and receive-side hop-limit verification are not implemented. IPv6 link-local addresses are not advertised because minip2p multiaddrs do not yet support `/ip6zone`. SRV, A, and AAAA records are ignored. On BSD and Android, wildcard-bound receive sockets cannot expose exact ingress-interface attribution without ancillary packet information; the driver therefore rejects sources outside the interface's on-link prefix as a safe approximation. An IPv6 link-local source counts as on-link unless its scope names another interface. That check is the driver's rather than an `MdnsIo`'s, so every implementation gets it.
