# minip2p-mdns

Sans-I/O libp2p mDNS discovery for `_p2p._udp.local`, with a driver and an optional `std` socket adapter. All of it is `no_std + alloc`; callers supply time.

```text
MdnsDriver          budgets, interface refresh, the on-link check
  -> MdnsAgent      DNS scheduling and validation
  -> MdnsIo         interfaces, datagrams in, datagrams out
```

`MdnsAgent` is the deterministic core: it decides what to say and when, and callers hand it time, interface snapshots, and incoming datagrams, then drain outgoing actions and observations.

`MdnsDriver` runs that agent against an `MdnsIo`. It owns the decisions about _how much_: how many datagrams to read and send per turn, when to re-enumerate interfaces, what to do when the I/O fails, and which datagrams to drop before the agent ever sees them. None of that is platform work, so it is the same code wherever the datagrams come from.

Time is the host's. `tick` and `shutdown` take a `minip2p_core::platform::Now`, and `next_deadline(now)` on the driver, the agent, and `MdnsIo` returns an absolute `minip2p_core::platform::Deadline` on that same monotonic timeline, so it folds directly with the host's other deadlines. Nothing in this crate keeps a clock or an epoch of its own: the first interface refresh is armed one interval after the first tick. Work a tick's budget left over is due now, an overdue timer reports its past due time, and a driver that has been shut down reports `None`.

## Failure

A hard I/O failure does not end mDNS. `tick` returns nothing; the turn stops at the first hard failure, the driver queues `MdnsEvent::Failed { error }`, and it retries after `MDNS_FAILURE_RETRY` (100 ms). Ticks before then do nothing, and while failed `next_deadline` reports exactly the retry time, however overdue the agent, carrier, refresh, or backlog are, so a host's wait never spins. Failed work is retried rather than lost: a failed interface refresh stays due, and a datagram whose send failed is parked (as a congested one would be) and goes first on the retry. The first retried turn that completes cleanly queues `MdnsEvent::Recovered`. `is_active` stays true throughout.

There is one failure state for the whole carrier. `Failed` is queued on entering it and whenever the failure changes; the same failure again — same variant, `MdnsIoOperation`, and interface, whatever the platform's `kind` or `detail` — is not reported twice.

`MdnsError::Io` is typed: the `operation` that failed, a portable `minip2p_core::platform::IoErrorKind`, the `interface` it was for (`None` for carrier-wide work such as enumerating interfaces), and the platform's `detail` text.

`shutdown` still returns its error. A goodbye that could not be sent — a hard I/O failure, or a carrier still `Congested` after a bounded drain — is returned and also queued as a final `Failed`, even if it repeats the active failure; no `Recovered` follows. A second `shutdown` returns `Ok` and queues nothing, and dropping the driver still attempts the goodbyes silently.

Three errors are not failures at all: `UnknownInterface` (the packet is dropped with its interface), `Oversized` (dropped, since it will never fit), and `Congested` (parked until the next turn).

## Implementations

`MdnsSockets` is the hosted one: per-interface multicast sockets over `socket2`, with interface enumeration. It needs the `std` feature, on by default. It is a `PollSource`: a std host attaches it to its shared readiness poll (the `Endpoint` does, as a swarm host source), so a datagram wakes the host, which then ticks the driver; each receive socket is registered under a token derived from its stable interface id, so an interface refresh registers only the sockets it adds. A refresh is all or nothing: if any new socket cannot be built or registered, the previous sockets, snapshots, ids, and registrations stay exactly as they were, the error goes to the driver, and the driver retries the refresh. There is no socket-polling cadence, so `next_deadline` reports only real timers: the next interface refresh, the agent's next word, and the carrier's deadlines.

On Linux it opens one socket per interface and address family, bound to the mDNS group on that interface, and both receives and sends with it. Other programs on the host keep the unicast sent to their own port 5353 sockets. Unicast sent to port 5353 for minip2p is not received, and its queries never ask for a unicast response. Over IPv6 its packets come from the interface's link-local address. Other systems use two sockets: one bound to the wildcard address to receive, and one bound to the interface's address to send.

`tests/netns.rs` checks this between Linux network namespaces. It needs root, so it is ignored by default; CI runs it, and the top of the file has the command.

`SmoltcpMdnsIo` is the embedded one, over [smoltcp] — a TCP/IP stack, not an operating system. It needs the `smoltcp` feature and nothing else. The host can give it a dedicated device and interface with `new`, or install its sockets and group memberships into a `SmoltcpStack` shared with TCP using `on_stack`. smoltcp has one interface, so mDNS sees one per family, and `refresh` re-reads its addresses — which is how an address arriving by DHCP or SLAAC reaches the agent.

Nothing moves in a stack like that except when it is driven, so `next_deadline` matters more here than it does with sockets: honouring it is what lets a device sleep between packets instead of polling to find out nothing happened. It is also why the send rings fill — a burst is queued long before anything drains them — so a send with no room left drives the stack itself and tries again, and reports `Congested` only if the link still will not take it. A datagram already waiting in one of its UDP sockets — put there by the driver's own last poll, or by another user of a shared stack — makes its `next_deadline` now. smoltcp's own timers come back as a delay, which the carrier adds to the caller's reading (saturating), so they land on the caller's timeline rather than smoltcp's. A frame still in the device is invisible to it, though: the host must also wake whenever its device receives input, as it already must for TCP on the same stack.

Hosts with neither implement `MdnsIo` over their own stack. Nothing above the seam changes: the agent, the driver, the budgets, and the on-link check are the same code either way, and each implementation is covered by its own suite — a loopback pair for `MdnsSockets`, a shared frame bus for `SmoltcpMdnsIo`.

[smoltcp]: https://docs.rs/smoltcp

## Writing an `MdnsIo`

Six operations, of which two have defaults: which interfaces exist and what addresses they hold (`interfaces`), a re-read of them that says whether they moved (`refresh` — the path an address arriving by DHCP or SLAAC takes), one waiting datagram (`receive`), one datagram out of a chosen interface (`send`), and — for a stack that runs in this process — `poll` and `next_deadline`.

Four details matter:

- **`InterfaceId`s must be stable** while an interface is up, and must never be reused for a different one: the agent tracks per-interface state against them.
- **`receive` never blocks.** Returning `None` means nothing is waiting, so an implementation with several sockets should rotate between them rather than drain one first, or a busy interface will spend the whole budget while a quiet one waits.
- **Report what you wrote, never more.** The driver's buffer is one byte longer than the largest datagram mDNS will act on, so filling it is how truncation is recognised; capping a read at some smaller length of your own would hand over a truncated claim wearing a plausible length.
- **A full send buffer is `Congested`, not a failure.** The driver sends up to 128 datagrams a turn, so a burst can outrun a queue that drains only when the stack is driven. Saying so parks the datagram until the next turn; reporting a general failure instead puts mDNS into its failure state over a moment's backpressure. A datagram the buffer could never hold is `Oversized` rather than `Congested`, and the driver drops it: draining cannot make room that does not exist, so parking it would retry the same impossible send forever.

Any other error is a hard failure the driver backs off from and retries. Name the `MdnsIoOperation` and, for work on one interface, the interface in `MdnsError::Io`; where possible leave the carrier as it was before the failed operation, as `MdnsSockets` does on a failed refresh, so the retry starts from something that works.

A `Box<I>` of any carrier (`Box<dyn MdnsIo>` included) is itself an `MdnsIo` that forwards all six operations, so a host can store a carrier without naming its type and an embedded stack behind the box is still driven.

`poll` defaults to doing nothing, which is right for a socket an operating system services. A stack running in this process needs it: the driver calls it before reading, after writing, and once more before releasing the carrier at shutdown — that last one is what gets the goodbyes onto the wire. `next_deadline` defaults to `None`; a carrier with timers of its own reports when it next needs `poll` as an absolute `Deadline` on the host's timeline (a relative delay goes through `Now::deadline_after`, which saturates), and a datagram it already holds as a deadline of now.

A claim carries whatever the host listens on — `/quic-v1`, `/tcp`, or a circuit through a relay — because a device with no operating system has only the first of those, and mDNS that could not say so would find peers on the link and leave them no way back.

mDNS claims are unauthenticated. The transport's own handshake (TLS over QUIC, Noise over TCP) verifies the remote peer identity later, while the shared discovery book bounds retained claims and automatic dial traffic. Endpoint automatic dials from mDNS are direct-only: an unauthenticated claim never authorizes a configured relay or HOP CONNECT.

This is a libp2p wire-interoperable mDNS subset, not complete RFC 6762 support. Known-answer suppression, probing/conflict resolution, and receive-side hop-limit verification are not implemented. IPv6 link-local addresses are not advertised because minip2p multiaddrs do not yet support `/ip6zone`. SRV, A, and AAAA records are ignored. On macOS, BSD, and Android, wildcard-bound receive sockets cannot expose exact ingress-interface attribution without ancillary packet information; the driver therefore rejects sources outside the interface's on-link prefix as a safe approximation. An IPv6 link-local source counts as on-link unless its scope names another interface. That check is the driver's rather than an `MdnsIo`'s, so every implementation gets it.
