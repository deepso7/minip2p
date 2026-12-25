//! Native Rust baseline for the Blood binding: the workload specified in
//! `bindings/blood/BENCH.md`, on [`minip2p::Endpoint`] directly.
//!
//! ```sh
//! cargo run --release -p minip2p-rs --example blood_baseline
//! ```

#[cfg(feature = "quic")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    bench::run()
}

#[cfg(not(feature = "quic"))]
fn main() {
    eprintln!("blood_baseline needs the `quic` feature");
    std::process::exit(2);
}

#[cfg(feature = "quic")]
mod bench {
    use std::error::Error;
    use std::time::{Duration, Instant};

    use minip2p::{
        Bytes, ConnectOutcome, Endpoint, EndpointEvent, EndpointWaitOutcome, SendOutcome, StreamKey,
    };

    const PROTOCOL: &str = "/echo/1";
    const FILL: u8 = 0x5a;
    const MESSAGE: usize = 64;
    const WARMUP_ROUNDS: usize = 1_000;
    const ROUNDS: usize = 10_000;
    const CHUNK: usize = 64 * 1024;
    const MIB: u64 = 1 << 20;
    const WARMUP_BYTES: u64 = 64 * MIB;
    const BULK_BYTES: u64 = 256 * MIB;
    const STALL: Duration = Duration::from_secs(10);
    /// Eventless turns in a row before the thread sleeps. One does not mean
    /// idle: a poll without events may still have sent packets the other
    /// endpoint has yet to read.
    const QUIET_TURNS: u32 = 4;
    /// Longest single sleep: what input on the unwatched endpoint can cost.
    const MAX_SLEEP: Duration = Duration::from_millis(1);

    type Result<T> = std::result::Result<T, Box<dyn Error>>;

    pub fn run() -> Result<()> {
        let mut pair = Pair::connect()?;

        for _ in 0..WARMUP_ROUNDS {
            pair.round_trip()?;
        }
        pair.waits = 0;
        let mut samples = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            samples.push(pair.round_trip()?);
        }
        samples.sort_unstable();
        let percentile = |percent: usize| -> Result<f64> {
            let sample = samples
                .get(samples.len() * percent / 100)
                .ok_or("no samples")?;
            Ok(sample.as_secs_f64() * 1e6)
        };
        let (p50, p99) = (percentile(50)?, percentile(99)?);
        let rtt_waits = pair.waits;

        pair.echo = false;
        pair.transfer(WARMUP_BYTES)?;
        pair.waits = 0;
        let elapsed = pair.transfer(BULK_BYTES)?;
        let rate = (BULK_BYTES / MIB) as f64 / elapsed.as_secs_f64();

        println!("rust rtt_64b_p50_us {p50:.2}");
        println!("rust rtt_64b_p99_us {p99:.2}");
        println!("rust bulk_64k_mib_s {rate:.2}");
        eprintln!(
            "idle waits while timed: rtt {rtt_waits}, bulk {}",
            pair.waits
        );
        Ok(())
    }

    /// Both endpoints, driven from the calling thread.
    struct Pair {
        client: Endpoint,
        server: Endpoint,
        /// The client's end of the one stream, once negotiated.
        stream: Option<StreamKey>,
        connected: bool,
        /// Whether the server sends back what it receives.
        echo: bool,
        client_received: u64,
        server_received: u64,
        /// A short write's stream has room again.
        writable: bool,
        /// Times neither endpoint had work and the thread blocked.
        waits: u64,
        /// Eventless turns since the last event.
        quiet: u32,
        progress: Instant,
    }

    #[derive(Clone, Copy)]
    enum Side {
        Client,
        Server,
    }

    impl Pair {
        fn connect() -> Result<Self> {
            let bind = || -> Result<Endpoint> {
                Ok(Endpoint::builder()
                    .manual_ack_protocol(PROTOCOL)
                    .listen_on("/ip4/127.0.0.1/udp/0/quic-v1")?
                    .bind()?)
            };
            let mut pair = Self {
                client: bind()?,
                server: bind()?,
                stream: None,
                connected: false,
                echo: true,
                client_received: 0,
                server_received: 0,
                writable: false,
                waits: 0,
                quiet: 0,
                progress: Instant::now(),
            };
            let address = pair.server.listen()?;
            pair.client.connect(address)?;
            while !pair.connected {
                pair.turn()?;
            }
            let server = *pair.server.peer_id();
            pair.client.open_stream(&server, PROTOCOL)?;
            while pair.stream.is_none() {
                pair.turn()?;
            }
            Ok(pair)
        }

        fn round_trip(&mut self) -> Result<Duration> {
            static MESSAGE_BYTES: [u8; MESSAGE] = [FILL; MESSAGE];
            let stream = self.stream.ok_or("no stream")?;
            self.client_received = 0;
            let start = Instant::now();
            send_whole(&mut self.client, stream, Bytes::from_static(&MESSAGE_BYTES))?;
            while self.client_received < MESSAGE as u64 {
                self.turn()?;
            }
            let elapsed = start.elapsed();
            if self.client_received != MESSAGE as u64 {
                return Err("the echo is longer than the request".into());
            }
            Ok(elapsed)
        }

        fn transfer(&mut self, total: u64) -> Result<Duration> {
            let stream = self.stream.ok_or("no stream")?;
            let chunk = Bytes::from(vec![FILL; CHUNK]);
            let mut chunks = total / CHUNK as u64;
            let mut unsent: Option<Bytes> = None;
            self.server_received = 0;
            self.writable = true;
            let start = Instant::now();
            while self.server_received < total {
                while self.writable && (unsent.is_some() || chunks > 0) {
                    let data = unsent.take().unwrap_or_else(|| {
                        chunks -= 1;
                        chunk.clone()
                    });
                    if let SendOutcome::Full { unsent: rest } =
                        self.client.try_send_stream(stream, data)?
                    {
                        unsent = Some(rest);
                        self.writable = false;
                    }
                }
                self.turn()?;
            }
            let elapsed = start.elapsed();
            if self.server_received != total {
                return Err("the server received more than was sent".into());
            }
            Ok(elapsed)
        }

        /// Polls each endpoint at least once, and again after events only if
        /// it is due at once. Sleeps only after turns without any event, so
        /// input that arrives after a skipped poll is read by the next turn.
        fn turn(&mut self) -> Result<()> {
            let mut handled = false;
            for side in [Side::Server, Side::Client] {
                loop {
                    let events = self.endpoint(side).poll()?;
                    if events.is_empty() {
                        break;
                    }
                    handled = true;
                    for event in events {
                        self.handle(side, event)?;
                    }
                    if self.endpoint(side).poll_timeout() != Some(Duration::ZERO) {
                        break;
                    }
                }
            }
            if handled {
                self.quiet = 0;
                self.progress = Instant::now();
                return Ok(());
            }
            self.quiet += 1;
            if self.quiet < QUIET_TURNS {
                return Ok(());
            }
            self.block()
        }

        /// Sleeps until the earlier of the two endpoints' timers, or input on
        /// the endpoint that timer belongs to. Safe Rust without another
        /// dependency cannot wait on both descriptors, hence [`MAX_SLEEP`].
        fn block(&mut self) -> Result<()> {
            let left = STALL
                .checked_sub(self.progress.elapsed())
                .ok_or("no progress for 10 s")?;
            let client = self.client.poll_timeout().unwrap_or(left);
            let server = self.server.poll_timeout().unwrap_or(left);
            let timeout = client.min(server).min(left).min(MAX_SLEEP);
            if timeout.is_zero() {
                return Ok(());
            }
            self.waits += 1;
            let side = if client <= server {
                Side::Client
            } else {
                Side::Server
            };
            if let EndpointWaitOutcome::Event(event) = self.endpoint(side).wait(timeout)? {
                self.quiet = 0;
                self.progress = Instant::now();
                self.handle(side, event)?;
            }
            Ok(())
        }

        fn endpoint(&mut self, side: Side) -> &mut Endpoint {
            match side {
                Side::Client => &mut self.client,
                Side::Server => &mut self.server,
            }
        }

        fn handle(&mut self, side: Side, event: EndpointEvent) -> Result<()> {
            match (side, event) {
                (Side::Server, EndpointEvent::StreamData { stream, data, .. }) => {
                    let len = data.len();
                    self.server_received += len as u64;
                    if self.echo {
                        send_whole(&mut self.server, stream, data)?;
                    }
                    self.server.stream_consumed(stream, len)?;
                }
                (Side::Client, EndpointEvent::StreamData { stream, data, .. }) => {
                    if data.iter().any(|byte| *byte != FILL) {
                        return Err("the echo differs from the request".into());
                    }
                    self.client_received += data.len() as u64;
                    self.client.stream_consumed(stream, data.len())?;
                }
                (Side::Client, EndpointEvent::StreamWritable { .. }) => self.writable = true,
                (Side::Client, EndpointEvent::StreamReady { stream, .. }) => {
                    self.stream = Some(stream);
                }
                (Side::Client, EndpointEvent::ConnectSettled { outcome, .. }) => {
                    if !matches!(outcome, ConnectOutcome::Connected { .. }) {
                        return Err(format!("connect failed: {outcome:?}").into());
                    }
                    self.connected = true;
                }
                (
                    _,
                    event @ (EndpointEvent::ConnectionClosed { .. }
                    | EndpointEvent::StreamClosed { .. }
                    | EndpointEvent::StreamWriteStopped { .. }
                    | EndpointEvent::StreamRemoteWriteClosed { .. }
                    | EndpointEvent::Error(_)),
                ) => return Err(format!("unexpected event: {event:?}").into()),
                _ => {}
            }
            Ok(())
        }
    }

    /// Sends a message far smaller than the stream's buffer, so a short write
    /// is a failure.
    fn send_whole(endpoint: &mut Endpoint, stream: StreamKey, data: Bytes) -> Result<()> {
        if endpoint.try_send_stream(stream, data)?.is_accepted() {
            Ok(())
        } else {
            Err("a 64-byte message did not fit the stream".into())
        }
    }
}
