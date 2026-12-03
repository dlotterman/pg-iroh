mod admission;
mod discovery;
mod events;
mod forwarding;
mod grants;
#[cfg(feature = "relay-diagnostics")]
mod relay_diagnostics;
mod status;
use admission::{Admission, Permit, Policy};

use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, Watcher,
    endpoint::{
        AfterHandshakeOutcome, Connection, EndpointHooks, QuicTransportConfig, RecvStream,
        SendStream, presets,
    },
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpSocket, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

const ALPN: &[u8] = b"pg-iroh/1";
const LAUNCH: &str = "supervised-v3";

#[derive(Clone, Copy, Debug)]
struct Limits {
    connections: usize,
    pending_handshakes: usize,
    peer_connections: usize,
    streams: usize,
    peer_streams: usize,
    stream_receive_window: u32,
    receive_window: u32,
    send_window: u32,
    setup: Duration,
    idle: Duration,
    drain: Duration,
    relay: Duration,
    keepalive: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 64,
            pending_handshakes: 16,
            peer_connections: 8,
            streams: 64,
            peer_streams: 8,
            stream_receive_window: 262144,
            receive_window: 262144,
            send_window: 262144,
            setup: Duration::from_millis(10000),
            idle: Duration::from_millis(10000),
            drain: Duration::from_millis(10000),
            relay: Duration::from_millis(20000),
            keepalive: Duration::from_millis(1000),
        }
    }
}

#[derive(Debug)]
struct Config {
    relay: Relay,
    relay_text: String,
    remote_relay: Option<RelayUrl>,
    grant_file: Option<String>,
    limits: Limits,
}
impl Config {
    fn parse(args: &[String], supervised: bool) -> Result<Self> {
        let mut config = Self {
            relay: Relay::Default,
            relay_text: "default".into(),
            remote_relay: None,
            grant_file: None,
            limits: Limits::default(),
        };
        let mut seen = std::collections::HashSet::new();
        ensure!(args.len().is_multiple_of(2), "each option requires a value");
        for pair in args.chunks_exact(2) {
            let name = pair[0].as_str();
            ensure!(seen.insert(name), "duplicate option {name}");
            let value = &pair[1];
            match name {
                "--relay-urls" => {
                    config.relay = Relay::parse(value)?;
                    config.relay_text = value.clone();
                }
                "--grant-file" => {
                    ensure!(!supervised, "grant file is forward-only");
                    config.grant_file = Some(value.clone());
                }
                "--remote-relay" => {
                    config.remote_relay = Some(value.parse().context("invalid --remote-relay")?)
                }
                "--stream-receive-window" | "--receive-window" | "--send-window" => {
                    let n: u32 = value.parse().with_context(|| format!("invalid {name}"))?;
                    ensure!(
                        (4096..=16777216).contains(&n),
                        "{name} must be in 4096..=16777216 bytes"
                    );
                    match name {
                        "--stream-receive-window" => config.limits.stream_receive_window = n,
                        "--receive-window" => config.limits.receive_window = n,
                        _ => config.limits.send_window = n,
                    }
                }
                "--max-connections"
                | "--max-pending-handshakes"
                | "--max-connections-per-peer"
                | "--max-streams"
                | "--max-streams-per-peer"
                | "--setup-timeout-ms"
                | "--idle-timeout-ms"
                | "--drain-timeout-ms"
                | "--relay-timeout-ms"
                | "--keepalive-interval-ms" => {
                    let n: usize = value.parse().with_context(|| format!("invalid {name}"))?;
                    let max = if matches!(
                        name,
                        "--max-connections"
                            | "--max-pending-handshakes"
                            | "--max-connections-per-peer"
                            | "--max-streams"
                            | "--max-streams-per-peer"
                    ) {
                        1024
                    } else {
                        120000
                    };
                    ensure!((1..=max).contains(&n), "{name} must be in 1..={max}");
                    let duration = Duration::from_millis(n as u64);
                    match name {
                        "--max-connections" => config.limits.connections = n,
                        "--max-pending-handshakes" => config.limits.pending_handshakes = n,
                        "--max-connections-per-peer" => config.limits.peer_connections = n,
                        "--max-streams" => config.limits.streams = n,
                        "--max-streams-per-peer" => config.limits.peer_streams = n,
                        "--setup-timeout-ms" => config.limits.setup = duration,
                        "--idle-timeout-ms" => config.limits.idle = duration,
                        "--drain-timeout-ms" => config.limits.drain = duration,
                        "--relay-timeout-ms" => config.limits.relay = duration,
                        _ => config.limits.keepalive = duration,
                    }
                }
                _ => bail!("unknown option {name}"),
            }
        }
        ensure!(
            config.limits.stream_receive_window <= config.limits.receive_window,
            "--stream-receive-window must not exceed --receive-window"
        );
        if supervised {
            for name in [
                "--relay-urls",
                "--max-connections",
                "--max-pending-handshakes",
                "--max-connections-per-peer",
                "--max-streams",
                "--max-streams-per-peer",
                "--setup-timeout-ms",
                "--idle-timeout-ms",
                "--drain-timeout-ms",
                "--relay-timeout-ms",
                "--keepalive-interval-ms",
                "--stream-receive-window",
                "--receive-window",
                "--send-window",
            ] {
                ensure!(seen.contains(name), "{LAUNCH} requires explicit {name}");
            }
            ensure!(
                config.remote_relay.is_none(),
                "--remote-relay is only valid for forward"
            );
        }
        ensure!(
            config.limits.keepalive < config.limits.idle,
            "--keepalive-interval-ms must be less than --idle-timeout-ms"
        );
        if let Some(url) = &config.remote_relay {
            ensure!(
                !matches!(config.relay, Relay::Direct),
                "--remote-relay requires a relay-enabled mode"
            );
            config.relay.validate(url)?;
        }
        Ok(config)
    }
    fn log(&self, mode: &str) {
        println!(
            "flow_control stream_receive_window={} receive_window={} send_window={} credit_bytes_per_connection={}",
            self.limits.stream_receive_window,
            self.limits.receive_window,
            self.limits.send_window,
            u64::from(self.limits.receive_window) + u64::from(self.limits.send_window)
        );
        println!(
            "effective_config mode={mode} launch={LAUNCH} alpn=pg-iroh/1 relay_urls={} max_connections={} max_pending_handshakes={} max_connections_per_peer={} max_streams={} max_streams_per_peer={} setup_timeout_ms={} idle_timeout_ms={} drain_timeout_ms={} relay_timeout_ms={} keepalive_interval_ms={}",
            self.relay_text,
            self.limits.connections,
            self.limits.pending_handshakes,
            self.limits.peer_connections,
            self.limits.streams,
            self.limits.peer_streams,
            self.limits.setup.as_millis(),
            self.limits.idle.as_millis(),
            self.limits.drain.as_millis(),
            self.limits.relay.as_millis(),
            self.limits.keepalive.as_millis()
        );
    }
}

// Public relays are the default; explicit URLs replace that map.
#[derive(Clone, Debug)]
enum Relay {
    Direct,
    Mixed(Box<Relay>),
    Default,
    Custom(Vec<RelayUrl>),
}
impl Relay {
    fn parse(value: &str) -> Result<Self> {
        ensure!(value.len() <= 16397, "relay selector exceeds 16397 bytes");
        if let Some(map) = value.strip_prefix("mixed:") {
            ensure!(
                !map.starts_with("mixed:"),
                "nested mixed selector is invalid"
            );
            let relay = Self::parse(map)?;
            ensure!(
                !matches!(relay, Self::Direct | Self::Mixed(_)),
                "mixed requires a relay map"
            );
            return Ok(Self::Mixed(Box::new(relay)));
        }
        match value {
            "direct" => Ok(Self::Direct),
            "default" => Ok(Self::Default),
            _ => {
                ensure!(value.len() <= 16391, "relay_urls exceeds 16391 bytes");
                let entries: Vec<_> = value.split(',').collect();
                ensure!(
                    (1..=8).contains(&entries.len()),
                    "relay_urls requires 1..=8 URLs"
                );
                let mut urls = Vec::new();
                for entry in entries {
                    ensure!(
                        !entry.is_empty()
                            && entry.len() <= 2048
                            && !entry.chars().any(|c| c.is_whitespace() || c.is_control())
                            && entry.split_once("://").is_some_and(|(scheme, _)| {
                                scheme.eq_ignore_ascii_case("http")
                                    || scheme.eq_ignore_ascii_case("https")
                            }),
                        "each relay URL must contain 1..=2048 bytes, an HTTP(S) authority and no whitespace/control characters"
                    );
                    let authority = entry
                        .split_once("://")
                        .unwrap()
                        .1
                        .split(['/', '?', '#'])
                        .next()
                        .unwrap();
                    ensure!(
                        !authority.is_empty() && !authority.contains('@') && !entry.contains('\\'),
                        "relay URL requires an unambiguous authority without credentials"
                    );
                    let url: RelayUrl = entry.parse().context("invalid relay URL")?;
                    ensure!(
                        matches!(url.scheme(), "http" | "https")
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.fragment().is_none(),
                        "relay_urls requires absolute HTTP(S) URLs without credentials or fragment"
                    );
                    ensure!(!urls.contains(&url), "duplicate canonical relay URL: {url}");
                    urls.push(url);
                }
                Ok(Self::Custom(urls))
            }
        }
    }
    fn mode(&self) -> RelayMode {
        match self {
            Self::Mixed(map) => map.mode(),
            Self::Direct => RelayMode::Disabled,
            Self::Default => RelayMode::Default,
            Self::Custom(urls) => RelayMode::Custom(urls.iter().cloned().collect()),
        }
    }
    fn validate(&self, url: &RelayUrl) -> Result<()> {
        ensure!(
            self.mode().relay_map().contains(url),
            "relay outside configured map: {url}"
        );
        Ok(())
    }
    fn remote(&self, id: EndpointId, udp: &str, hint: Option<RelayUrl>) -> Result<EndpointAddr> {
        let remote = EndpointAddr::new(id);
        Ok(match self {
            Self::Mixed(map) => map
                .remote(id, "127.0.0.1:0", hint)?
                .with_ip_addr(udp.parse::<SocketAddrV4>()?.into()),
            Self::Direct => remote.with_ip_addr(loopback(udp)?.into()),
            Self::Custom(urls) if urls.len() == 1 && hint.is_none() => {
                remote.with_relay_url(urls[0].clone())
            }
            Self::Default | Self::Custom(_) => {
                let url = hint.context(
                    "multi-relay/default forward requires --remote-relay from trusted server_ready",
                )?;
                self.validate(&url)?;
                remote.with_relay_url(url)
            }
        })
    }
}

// Open without following symlinks, then validate the actual opened inode.
fn private_file(path: &str, secret: bool) -> Result<Vec<u8>> {
    ensure!(
        std::path::Path::new(path).is_absolute(),
        "input file must be absolute"
    );
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("cannot open input file")?;
    let metadata = file.metadata()?;
    // Query credentials directly: procfs is optional on FreeBSD, and Linux
    // procfs ownership can become root when the process is non-dumpable.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_file() && (metadata.uid() == uid || (!secret && metadata.uid() == 0)),
        "input must be an administrator-owned regular file"
    );
    ensure!(
        metadata.mode() & (if secret { 0o77 } else { 0o22 }) == 0,
        "unsafe input file permissions"
    );
    ensure!(metadata.len() <= 65536, "input file too large");
    let mut bytes = Vec::new();
    (&mut file).take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "input file too large");
    Ok(bytes)
}

fn secret(path: &str) -> Result<SecretKey> {
    let bytes = private_file(path, true)?;
    ensure!(
        bytes.len() == 32,
        "endpoint key must contain exactly 32 bytes"
    );
    SecretKey::try_from(bytes.as_slice()).map_err(|_| anyhow::anyhow!("invalid endpoint key"))
}

fn policy(path: &str, fallback: Ipv4Addr) -> Result<Arc<Policy>> {
    let bytes = private_file(path, false)?;
    let text = std::str::from_utf8(&bytes).context("peer policy must be UTF-8")?;
    Policy::parse(text, fallback)
}

fn source(address: &str) -> Result<Ipv4Addr> {
    let ip: Ipv4Addr = address
        .parse()
        .context("backend source must be IPv4 loopback")?;
    ensure!(
        ip.is_loopback() && ip != Ipv4Addr::LOCALHOST,
        "backend source must be dedicated IPv4 loopback (not 127.0.0.1)"
    );
    Ok(ip)
}

fn loopback(address: &str) -> Result<SocketAddrV4> {
    let address: SocketAddrV4 = address.parse()?;
    ensure!(
        address.ip().is_loopback(),
        "expected an IPv4 loopback address"
    );
    Ok(address)
}

// Installed only on server endpoints. Authentication has completed here, but no
// application/backend admission has occurred. Never retain Connection/Endpoint.
#[derive(Debug)]
struct ServerPolicyHook(Arc<Policy>);
impl EndpointHooks for ServerPolicyHook {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if if conn.alpn() == grants::ALPN {
            self.0.grant_transport(&conn.remote_id())
        } else {
            self.0.allows(&conn.remote_id())
        } {
            AfterHandshakeOutcome::Accept
        } else {
            self.0.events.denied(conn.remote_id());
            AfterHandshakeOutcome::Reject {
                error_code: 1u32.into(),
                reason: b"peer denied".to_vec(),
            }
        }
    }
}

// Explicit close also covers setup error, timeout and task cancellation.
struct TunnelConnection(Connection);
impl Drop for TunnelConnection {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"tunnel ended");
    }
}

// Fields drop in declaration order: close QUIC before returning its connection
// budget, including on setup failure and task cancellation.
struct AdmittedConnection {
    conn: TunnelConnection,
    permit: Permit,
}

async fn endpoint(
    key: SecretKey,
    bind: SocketAddrV4,
    alpns: Vec<Vec<u8>>,
    relay: &Relay,
    limits: Limits,
    policy: Option<Arc<Policy>>,
) -> Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams((limits.peer_streams as u32).into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(limits.stream_receive_window.into())
        .receive_window(limits.receive_window.into())
        .send_window(u64::from(limits.send_window))
        .keep_alive_interval(limits.keepalive)
        .max_idle_timeout(Some(limits.idle.try_into()?))
        .build();
    let builder = Endpoint::builder(presets::Minimal)
        .transport_config(transport)
        .clear_ip_transports()
        .secret_key(key)
        .alpns(alpns);
    let builder = if let Some(policy) = policy {
        builder.hooks(ServerPolicyHook(policy))
    } else {
        builder
    };
    if matches!(relay, Relay::Direct) {
        Ok(builder
            .relay_mode(RelayMode::Disabled)
            .bind_addr(bind)?
            .bind()
            .await?)
    } else {
        let mode = relay.mode();
        for url in mode.relay_map().urls::<Vec<_>>() {
            println!("configured_relay mode={relay:?} url={url}");
        }
        let builder = if matches!(relay, Relay::Mixed(_)) {
            builder.bind_addr(bind)?
        } else {
            builder
        };
        let endpoint = builder.relay_mode(mode).proxy_from_env().bind().await?;
        timeout(limits.relay, endpoint.online())
            .await
            .context("could not register with configured relay map")?;
        let addr = endpoint.addr();
        let home = addr
            .relay_urls()
            .next()
            .context("online endpoint has no home relay")?;
        relay.validate(home)?;
        println!("endpoint_online endpoint={} relay={home}", endpoint.id());
        Ok(endpoint)
    }
}

// Diagnostic only: never publish, sign, or install these unsigned observations.
// The scope owner aborts the task; endpoint closure also stops it without holding
// an Endpoint clone alive. Sampling skips missed ticks rather than replaying them.
struct HomeRelayObservation(tokio::task::JoinHandle<()>);
impl HomeRelayObservation {
    fn new(endpoint: &Endpoint, relay: &Relay) -> Self {
        let mut watcher = endpoint.watch_addr();
        let closed = endpoint.closed();
        let relay = relay.clone();
        Self(tokio::spawn(async move {
            tokio::pin!(closed);
            let mut samples = tokio::time::interval(Duration::from_secs(1));
            samples.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut state = HomeRelayState::default();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut closed => break,
                    _ = samples.tick() => {
                        let addr = watcher.get();
                        let home = addr.relay_urls().next().cloned();
                        if state.changed(home.clone()) {
                            match home {
                                Some(url) if relay.validate(&url).is_ok() =>
                                    println!("endpoint_home_observed endpoint={} relay={url} authority=unsigned", addr.id),
                                Some(_) => eprintln!("endpoint_home_rejected endpoint={} reason=outside_configured_map", addr.id),
                                None => println!("endpoint_home_observed endpoint={} relay=none authority=unsigned", addr.id),
                            }
                        }
                    }
                }
            }
        }))
    }
}
impl Drop for HomeRelayObservation {
    fn drop(&mut self) {
        self.0.abort();
    }
}
#[derive(Default)]
struct HomeRelayState(Option<Option<RelayUrl>>);
impl HomeRelayState {
    fn changed(&mut self, current: Option<RelayUrl>) -> bool {
        if self.0.as_ref() == Some(&current) {
            return false;
        }
        self.0 = Some(current);
        true
    }
}

struct StreamAbort {
    send: SendStream,
    recv: RecvStream,
    complete: bool,
}
impl Drop for StreamAbort {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(1u32.into());
            let _ = self.recv.stop(1u32.into());
        }
    }
}
/// Read and verify the fixed grant preamble under `deadline`. Never dials. Bytes
/// after the preamble stay buffered in `recv` for the PostgreSQL bridge.
async fn present_grant(
    recv: &mut RecvStream,
    deadline: Instant,
    policy: &Arc<Policy>,
    audience: EndpointId,
    peer: EndpointId,
) -> Result<admission::Session> {
    // Fixed categories only: never log grant bytes or verifier/transport detail.
    let mut bytes = [0u8; grants::LENGTH];
    match timeout_at(deadline, recv.read_exact(&mut bytes)).await {
        Err(_) => bail!("grant presentation deadline exceeded"),
        Ok(Err(_)) => bail!("grant presentation incomplete"),
        Ok(Ok(())) => {}
    }
    policy
        .register_grant(&bytes, audience, peer)
        .map_err(|_| anyhow::anyhow!("grant rejected"))
}

// A single observer follows the connection owner, never individual pooled streams.
struct PathObservation(tokio::task::JoinHandle<()>);
impl PathObservation {
    fn new(connection: &Connection) -> Self {
        let connection = connection.clone();
        Self(tokio::spawn(async move {
            tokio::select! {
                _ = connection.closed() => {},
                _ = observe_paths(&connection) => {},
            }
        }))
    }
}
impl Drop for PathObservation {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// One sample per second and constant state per admitted connection. Samples can
// miss shorter transitions; elapsed starts at observation, not the dial attempt.
async fn observe_paths(conn: &Connection) {
    let started = Instant::now();
    let mut previous = None;
    let mut previous_path = None;
    let mut first_direct = None;
    loop {
        let paths = conn.paths();
        if let Some(path) = paths.iter().find(|p| p.is_selected()) {
            let kind = if path.remote_addr().is_relay() {
                "relay"
            } else {
                "direct"
            };
            let transition = previous_path.is_some_and(|old| old != path.id());
            let fallback = previous == Some("direct") && kind == "relay";
            if kind == "direct" && first_direct.is_none() {
                first_direct = Some(started.elapsed().as_millis());
            }
            println!(
                "path_sample connection={} path={} elapsed_ms={} transition={} fallback={} first_direct_ms={} rtt_us={}",
                conn.stable_id(),
                kind,
                started.elapsed().as_millis(),
                transition,
                fallback,
                first_direct
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                conn.rtt(path.id())
                    .map(|v| v.as_micros().to_string())
                    .unwrap_or_else(|| "unknown".into())
            );
            previous = Some(kind);
            previous_path = Some(path.id());
        }
        // Do not catch up missed ticks in a burst after scheduler/log stalls.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn bridge(
    tcp: TcpStream,
    send: SendStream,
    recv: RecvStream,
    drain: Duration,
    events: Option<&events::Events>,
) -> Result<()> {
    let mut stream = StreamAbort {
        send,
        recv,
        complete: false,
    };
    let result = bridge_inner(tcp, &mut stream.send, &mut stream.recv, drain, events).await;
    stream.complete = result.is_ok();
    result
}
async fn bridge_inner(
    tcp: TcpStream,
    mut send: &mut SendStream,
    mut recv: &mut RecvStream,
    drain: Duration,
    events: Option<&events::Events>,
) -> Result<()> {
    let (mut read, mut write) = tcp.into_split();
    tokio::try_join!(
        async {
            forwarding::copy(
                &mut read,
                &mut send,
                events.map(|e| (e, events::Destination::Peer)),
            )
            .await?;
            send.finish()?;
            Ok::<_, anyhow::Error>(())
        },
        async {
            forwarding::copy(
                &mut recv,
                &mut write,
                events.map(|e| (e, events::Destination::Backend)),
            )
            .await?;
            write.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        }
    )?;
    // Keep QUIC alive until the peer acknowledges the last outbound bytes.
    timeout(drain, send.stopped()).await??;
    Ok(())
}

struct ServerState {
    policy: Arc<Policy>,
    pending: Arc<Semaphore>,
    authenticated: Arc<Admission>,
}
impl ServerState {
    fn new(policy: Arc<Policy>, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            authenticated: Admission::new(policy.clone(), limits),
            policy,
            pending: Arc::new(Semaphore::new(limits.pending_handshakes)),
        })
    }
}

async fn serve(
    status: Option<status::Status>,
    ep: Endpoint,
    state: Arc<ServerState>,
    backend: SocketAddrV4,
    source: Ipv4Addr,
    limits: Limits,
) -> Result<()> {
    // JoinSet aborts all children on cancellation, and completed tasks are reaped
    // while accepting. No detached tunnel can retain a permit after server exit.
    let mut tasks = JoinSet::new();
    println!(
        "server_ready endpoint={} max_connections={} max_pending_handshakes={} max_connections_per_peer={} max_streams={} max_streams_per_peer={} setup_timeout_ms={} relay={} version={} launch={LAUNCH} alpn=pg-iroh/1",
        ep.id(),
        limits.connections,
        limits.pending_handshakes,
        limits.peer_connections,
        limits.streams,
        limits.peer_streams,
        limits.setup.as_millis(),
        ep.addr()
            .relay_urls()
            .next()
            .map(ToString::to_string)
            .unwrap_or_else(|| "none".into()),
        env!("CARGO_PKG_VERSION")
    );
    if let Some(status) = status {
        status.send(b'R');
    }
    loop {
        while tasks.try_join_next().is_some() {}
        let incoming = tokio::select! {
            incoming = ep.accept() => match incoming { Some(incoming) => incoming, None => break },
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let Ok(pending_permit) = state.pending.clone().try_acquire_owned() else {
            state.policy.events.overloaded();
            incoming.refuse();
            continue;
        };
        // One total deadline, established before spawning: no reset between phases.
        let setup_started = Instant::now();
        let deadline = setup_started + limits.setup;
        let allowed = state.policy.clone();
        let admission = state.authenticated.clone();
        let audience = ep.id();
        tasks.spawn(async move {
            let result: Result<()> = async {
                let pending = pending_permit;
                let conn = timeout_at(deadline, async {
                    Ok::<_, anyhow::Error>(TunnelConnection(incoming.accept()?.await?))
                })
                .await
                .context("server handshake deadline exceeded")??;
                let peer = conn.0.remote_id();
                let grant_mode=conn.0.alpn()==grants::ALPN;
                // Grant ALPN authenticates any endpoint; authority arrives on the first
                // stream. Prove it within the same total deadline while still holding
                // the pending-handshake permit, so an identity without a valid grant
                // never occupies authenticated connection capacity.
                let mut first_grant = if grant_mode {
                    let (send, recv) = timeout_at(deadline, conn.0.accept_bi())
                        .await
                        .context("grant setup deadline exceeded")??;
                    let mut wire = StreamAbort { send, recv, complete: false };
                    let session = present_grant(&mut wire.recv, deadline, &allowed, audience, peer).await?;
                    Some((wire, session))
                } else {
                    None
                };
                drop(pending);
                // Check again at authenticated admission; hook policy is not a permit.
                let permit = (if grant_mode {admission.grant_connection(peer)} else {admission.connection(peer)})
                    .context("peer denied or connection quota exceeded")?;
                let session = if grant_mode {None} else {Some(allowed.register(peer, source).context("peer revoked before registration")?)};
                let admitted = AdmittedConnection { conn, permit };
                let _path_observation = PathObservation::new(&admitted.conn.0);
                tokio::select! {
                    biased;
                    _ = async { if let Some(s)=&session {s.invalidated().await} else {std::future::pending::<()>().await} } => {
                        bail!("peer policy revoked");
                    }
                    result = async {
                let mut streams = JoinSet::new();
                let mut first = true;
                let mut idle_deadline = deadline;
                loop {
                    while streams.try_join_next().is_some() {
                        if streams.is_empty() { idle_deadline = Instant::now() + limits.idle; }
                    }
                    let (mut wire, granted) = if let Some((wire, session)) = first_grant.take() {
                        (wire, Some(session))
                    } else {
                        let (send, recv) = tokio::select! {
                            result = admitted.conn.0.accept_bi() => result?,
                            _ = streams.join_next(), if !streams.is_empty() => {
                                if streams.is_empty() { idle_deadline = Instant::now() + limits.idle; }
                                continue;
                            }
                            _ = tokio::time::sleep_until(idle_deadline), if streams.is_empty() => {
                                bail!("server stream wait deadline exceeded");
                            }
                        };
                        (StreamAbort { send, recv, complete: false }, None)
                    };
                    let started = if first { setup_started } else { Instant::now() };
                    let stream_deadline = if first { deadline } else { started + limits.setup };
                    first = false;
                    // Stream permits bound pending grant parsing per peer and globally.
                    let Some(stream_permit) = admitted.permit.stream() else {
                        wire.complete = true;
                        continue;
                    };
                    let session = match (grant_mode, granted) {
                        (true, Some(session)) => session,
                        (true, None) => match present_grant(&mut wire.recv, stream_deadline, &allowed, audience, peer).await {
                            Ok(session) => session,
                            Err(error) => {
                                while streams.try_join_next().is_some() {}
                                // Only live authorized streams keep the connection. A
                                // stalled or invalid grant otherwise ends it, so lapsed
                                // authority cannot cycle streams to retain capacity.
                                if streams.is_empty() { return Err(error); }
                                allowed.events.ended(&error);
                                continue;
                            }
                        },
                        (false, _) => match allowed.register(peer, source) {
                            Some(session) => session,
                            None => {
                                wire.complete = true;
                                continue;
                            }
                        },
                    };
                    let connection = admitted.conn.0.stable_id();
                    let events = allowed.events.clone();
                    streams.spawn(async move {
                        let _permit = stream_permit;
                        let result = tokio::select! {
                            biased;
                            _ = session.invalidated() => Err(anyhow::anyhow!("peer policy revoked")),
                            result = async {
                                let tcp = timeout_at(stream_deadline, async {
                                    let socket = TcpSocket::new_v4()?;
                                    socket.bind(SocketAddrV4::new(session.source, 0).into())
                                        .context("dedicated backend source bind failed")?;
                                    session.connect(socket, backend.into(), connection).await
                                }).await.context("server setup deadline exceeded")??;
                                println!("backend_open peer={peer} connection={connection} local={} remote={}", tcp.local_addr()?, tcp.peer_addr()?);
                                events.setup_ready(started.elapsed());
                                bridge_inner(tcp, &mut wire.send, &mut wire.recv, limits.drain, Some(&events)).await
                            } => result,
                        };
                        wire.complete=result.is_ok();
                        if let Err(error) = result { events.ended(&error); }
                    });
                }

                    } => result,
                }
            }
            .await;
            if let Err(error) = result {
                allowed.events.ended(&error);
            }
        });
    }
    bail!("Iroh accept loop closed")
}

// An instantaneous transport estimate, not an application latency sample.
fn log_path_rtt(connection: &Connection) {
    for path in connection.paths().iter().filter(|path| path.is_selected()) {
        if let Some(rtt) = connection.rtt(path.id()) {
            println!(
                "path_rtt connection={} path={} rtt_us={}",
                connection.stable_id(),
                path.remote_addr(),
                rtt.as_micros()
            );
        }
    }
}

/// One configured peer per forwarder. Never retry an open or a session.
#[derive(Default)]
struct PeerConnection {
    connection: tokio::sync::Mutex<Option<ObservedPeer>>,
}
struct ObservedPeer {
    // EndpointAddr normalizes transport addresses in a BTreeSet. Signature
    // renewal with the same address reuses the connection.
    remote: EndpointAddr,
    connection: TunnelConnection,
    _observation: PathObservation,
}
impl PeerConnection {
    #[cfg(test)]
    async fn get(&self, ep: &Endpoint, remote: EndpointAddr, relay: &Relay) -> Result<Connection> {
        self.get_alpn(ep, remote, relay, ALPN).await
    }
    async fn get_alpn(
        &self,
        ep: &Endpoint,
        remote: EndpointAddr,
        relay: &Relay,
        alpn: &[u8],
    ) -> Result<Connection> {
        let mut slot = self.connection.lock().await;
        if let Some(conn) = slot.as_ref()
            && conn.connection.0.close_reason().is_none()
            && conn.remote == remote
        {
            log_path_rtt(&conn.connection.0);
            return Ok(conn.connection.0.clone());
        }
        // An operator-authorized replacement fails existing sibling sessions
        // cleanly via TunnelConnection::drop. No migration, replay, or retired
        // connection pool is retained.
        *slot = None;
        let conn = TunnelConnection(ep.connect(remote.clone(), alpn).await?);
        let paths = conn.0.paths();
        let path = paths
            .iter()
            .find(|path| path.is_selected())
            .context("missing selected path")?
            .remote_addr()
            .to_string();
        if matches!(relay, Relay::Default) {
            let url: RelayUrl = path
                .strip_prefix("relay:")
                .context("default mode selected a non-relay path")?
                .parse()?;
            relay.validate(&url)?;
        }
        println!(
            "connected peer={} connection={} path={path}",
            conn.0.remote_id(),
            conn.0.stable_id()
        );
        log_path_rtt(&conn.0);
        let result = conn.0.clone();
        let observation = PathObservation::new(&conn.0);
        *slot = Some(ObservedPeer {
            remote,
            connection: conn,
            _observation: observation,
        });
        Ok(result)
    }
}

async fn forward(
    ep: Endpoint,
    local: SocketAddrV4,
    remote: EndpointAddr,
    limits: Limits,
    relay: Relay,
) -> Result<()> {
    forward_resolved(ep, local, remote, limits, relay, None, None).await
}

async fn forward_grant(
    ep: Endpoint,
    local: SocketAddrV4,
    remote: EndpointAddr,
    limits: Limits,
    relay: Relay,
    grant: Option<Arc<Vec<u8>>>,
) -> Result<()> {
    forward_resolved(ep, local, remote, limits, relay, None, grant).await
}

// Recheck signed eligibility at both setup boundaries, including changed hints
// for an unchanged identity. This never retries or installs an unsigned address.
fn check_resolved_address(
    expected: &EndpointAddr,
    current: &EndpointAddr,
    phase: &str,
) -> Result<()> {
    ensure!(expected == current, "service eligibility changed {phase}");
    Ok(())
}

// Keep this state outside the select future: joining a completed bridge must
// not cancel the retry deadline or turn persistent EMFILE into a busy loop.
#[derive(Default)]
struct AcceptRecovery {
    failures: u64,
    delay: Duration,
    retry_at: Option<Instant>,
    last_report: Option<Instant>,
}

fn retryable_accept_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
    ) || matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

impl AcceptRecovery {
    // Returns whether this failure should be logged. Retry scheduling and log
    // throttling use separate clocks so task churn cannot reset either bound.
    fn failed(&mut self, now: Instant) -> bool {
        self.failures = self.failures.saturating_add(1);
        self.delay = (self.delay * 2).clamp(Duration::from_millis(50), Duration::from_secs(1));
        self.retry_at = Some(now + self.delay);
        if self
            .last_report
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(5))
        {
            self.last_report = Some(now);
            true
        } else {
            false
        }
    }

    async fn accept(
        &mut self,
        listener: &TcpListener,
    ) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
        loop {
            if let Some(deadline) = self.retry_at {
                tokio::time::sleep_until(deadline).await;
            }
            match listener.accept().await {
                Ok(accepted) => {
                    if self.failures != 0 {
                        eprintln!("client_accept_recovered failures={}", self.failures);
                    }
                    *self = Self::default();
                    return Ok(accepted);
                }
                Err(error) if retryable_accept_error(&error) => {
                    if self.failed(Instant::now()) {
                        eprintln!(
                            "client_accept_retry failures={} retry_ms={} error={error}",
                            self.failures,
                            self.delay.as_millis()
                        );
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

async fn forward_resolved(
    ep: Endpoint,
    local: SocketAddrV4,
    remote: EndpointAddr,
    limits: Limits,
    relay: Relay,
    resolver: Option<discovery::Resolver>,
    grant: Option<Arc<Vec<u8>>>,
) -> Result<()> {
    ensure!(
        resolver.is_none() || grant.is_none(),
        "service discovery does not rewrite endpoint-bound grants"
    );
    let _home_observation = HomeRelayObservation::new(&ep, &relay);
    let resolver = Arc::new(tokio::sync::Mutex::new(resolver));
    let pools = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::<
        EndpointId,
        Arc<PeerConnection>,
    >::new()));
    let slots = Arc::new(Semaphore::new(limits.connections));
    let listener = TcpListener::bind(local).await?;
    println!(
        "client_ready endpoint={} tcp={local} max_connections={} setup_timeout_ms={}",
        ep.id(),
        limits.connections,
        limits.setup.as_millis()
    );
    let mut tasks = JoinSet::new();
    let mut recovery = AcceptRecovery::default();
    let mut rejected = 0u64;
    let mut last_report = std::time::Instant::now();
    loop {
        while tasks.try_join_next().is_some() {}
        let (tcp, _) = tokio::select! {
            accepted = recovery.accept(&listener) => accepted?,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            rejected = rejected.saturating_add(1);
            drop(tcp);
            continue;
        };
        if rejected != 0 && last_report.elapsed() >= Duration::from_secs(1) {
            println!("client_overload rejected={rejected}");
            rejected = 0;
            last_report = std::time::Instant::now();
        }
        let resolver = resolver.clone();
        let pools = pools.clone();
        let ep = ep.clone();
        let remote = remote.clone();
        let relay = relay.clone();
        let grant = grant.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let result = async {
                let (conn, send, recv) = timeout(limits.setup, async {
                    let mut guard = resolver.lock().await;
                    let remote = if let Some(r) = guard.as_mut() {
                        r.resolve().await?
                    } else {
                        remote
                    };
                    for url in remote.relay_urls() {
                        relay.validate(url)?;
                    }
                    let mut pools = pools.lock().await;
                    let ids = if let Some(r) = guard.as_ref() {
                        r.eligible_ids()?
                    } else {
                        vec![remote.id]
                    };
                    pools.retain(|id, _| ids.contains(id));
                    let pool = pools.entry(remote.id).or_default().clone();
                    drop(pools);
                    let conn = pool
                        .get_alpn(
                            &ep,
                            remote.clone(),
                            &relay,
                            if grant.is_some() { grants::ALPN } else { ALPN },
                        )
                        .await?;
                    if let Some(r) = guard.as_mut() {
                        check_resolved_address(&remote, &r.resolve().await?, "during dial")?;
                    }
                    // Hold the single-flight eligibility lock through stream creation.
                    if guard.is_none() {
                        drop(guard);
                        let (mut send, recv) = conn.open_bi().await?;
                        if let Some(bytes) = &grant {
                            send.write_all(bytes).await?;
                        }
                        return Ok::<_, anyhow::Error>((conn, send, recv));
                    }
                    let (send, recv) = conn.open_bi().await?;
                    if let Some(r) = guard.as_mut() {
                        check_resolved_address(
                            &remote,
                            &r.resolve().await?,
                            "while waiting for stream credit",
                        )?;
                    }
                    drop(guard);

                    Ok::<_, anyhow::Error>((conn, send, recv))
                })
                .await
                .context("client setup deadline exceeded")??;
                let _connection = conn;
                bridge(tcp, send, recv, limits.drain, None).await
            }
            .await;
            if let Err(error) = result {
                eprintln!("client connection ended: {error:#}");
            }
        });
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    #[cfg(feature = "relay-diagnostics")]
    relay_diagnostics::init()?;
    let mut args: Vec<String> = env::args().skip(1).collect();
    let supervised = args.first().is_some_and(|mode| mode == LAUNCH);
    let status = status::Status::take(&mut args, supervised)?;
    if let Some(status) = &status {
        status.send(b'S');
    }
    let mode = args.first().map(String::as_str).unwrap_or("");
    if mode.starts_with("supervised-") && mode != LAUNCH {
        bail!(
            "unsupported supervisor launch contract {mode}; expected {LAUNCH}; upgrade supervisor and helper together"
        );
    }
    match args.as_slice() {
        [flag] if flag == "--version" => {
            println!(
                "pg-iroh {} launch={LAUNCH} alpn=pg-iroh/1",
                env!("CARGO_PKG_VERSION")
            )
        }
        [mode, path] if mode == "keygen" => {
            let key = SecretKey::generate();
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(&key.to_bytes())?;
            println!("{}", key.public());
        }
        [mode, key, udp, allowed, backend, bind_source, options @ ..]
            if mode == "serve" || mode == "serve-file" || mode == LAUNCH =>
        {
            let config = Config::parse(options, mode == LAUNCH)?;
            ensure!(
                config.remote_relay.is_none(),
                "--remote-relay is only valid for forward"
            );
            ensure!(config.grant_file.is_none(), "--grant-file is forward-only");
            let udp = if matches!(config.relay, Relay::Mixed(_)) {
                udp.parse::<SocketAddrV4>()
                    .context("invalid mixed UDP bind")?
            } else {
                loopback(udp)?
            };
            let source = source(bind_source)?;
            let backend = loopback(backend)?;
            let allowed_id: Option<EndpointId> = if mode == "serve" {
                Some(allowed.parse()?)
            } else {
                None
            };
            let policy_path = if allowed_id.is_none() {
                Some(allowed.clone())
            } else {
                None
            };
            let allowed = if let Some(id) = allowed_id {
                Policy::new(vec![id])
            } else {
                policy(allowed, source)?
            };
            config.log(mode);
            // Supervised exec inherits blocked SIGHUP. Subscribe before unblocking,
            // so reload during startup is pending rather than process-fatal.
            let mut reload =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
            unsafe {
                let mut mask = std::mem::zeroed();
                ensure!(
                    libc::sigemptyset(&mut mask) == 0
                        && libc::sigaddset(&mut mask, libc::SIGHUP) == 0,
                    "cannot prepare reload signal mask"
                );
                ensure!(
                    libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut()) == 0,
                    "cannot unblock reload signal"
                );
            }
            let ep = endpoint(
                secret(key)?,
                udp,
                vec![ALPN.to_vec(), grants::ALPN.to_vec()],
                &config.relay,
                config.limits,
                Some(allowed.clone()),
            )
            .await?;
            let _home_observation = HomeRelayObservation::new(&ep, &config.relay);
            let _publisher = status.as_ref().map(|status| {
                status.publish(
                    ep.clone(),
                    !matches!(config.relay, Relay::Direct),
                    allowed.events.clone(),
                )
            });
            let serving = serve(
                status,
                ep,
                ServerState::new(allowed.clone(), config.limits),
                backend,
                source,
                config.limits,
            );
            tokio::pin!(serving);
            loop {
                tokio::select! {
                    result = &mut serving => { result?; break; }
                    signal = reload.recv() => {
                        ensure!(signal.is_some(), "reload signal stream closed");
                        if let Some(path) = &policy_path {
                            match policy(path, source) {
                                Ok(next) => {
                                    let revoked = allowed.publish(&next);
                                    println!("policy_reload success revoked_sessions={revoked}");
                                }
                                Err(error) => allowed.events.reload_failed(&error),
                            }
                        } else {
                            eprintln!("policy_reload ignored mode=serve reason=fixed_endpoint_id");
                        }
                    }
                }
            }
        }
        [mode, key, payload] if mode == "manifest-sign" => discovery::sign(key, payload)?,
        [mode, bootstrap, state] if mode == "discovery-init" => discovery::init(bootstrap, state)?,
        [mode, key, local, bootstrap, state, options @ ..] if mode == "forward-service" => {
            let config = Config::parse(options, false)?;
            ensure!(
                config.grant_file.is_none(),
                "--grant-file is not supported by forward-service; grants bind to an exact endpoint"
            );
            ensure!(
                config.remote_relay.is_none(),
                "service hints come from signed manifest"
            );
            let resolver = discovery::Resolver::open(bootstrap, state)?;
            println!(
                "service_tls_hostname={} configure libpq host with this independent name",
                resolver.hostname
            );
            let ep = endpoint(
                secret(key)?,
                loopback("127.0.0.1:0")?,
                vec![],
                &config.relay,
                config.limits,
                None,
            )
            .await?;
            let placeholder = EndpointAddr::new(ep.id());
            forward_resolved(
                ep,
                loopback(local)?,
                placeholder,
                config.limits,
                config.relay,
                Some(resolver),
                None,
            )
            .await?;
        }
        [mode, key, local, server_id, server_udp, options @ ..] if mode == "forward" => {
            let config = Config::parse(options, false)?;
            let local = loopback(local)?;
            let server_udp = if matches!(config.relay, Relay::Mixed(_)) {
                server_udp
                    .parse::<SocketAddrV4>()
                    .context("invalid mixed remote UDP address")?
            } else {
                loopback(server_udp)?
            };
            let remote = config.relay.remote(
                server_id.parse()?,
                &server_udp.to_string(),
                config.remote_relay.clone(),
            )?;
            config.log(mode);
            let ep = endpoint(
                secret(key)?,
                if matches!(config.relay, Relay::Mixed(_)) {
                    "0.0.0.0:0".parse()?
                } else {
                    loopback("127.0.0.1:0")?
                },
                vec![],
                &config.relay,
                config.limits,
                None,
            )
            .await?;
            if let Some(path) = config.grant_file {
                let bytes = private_file(&path, false)?;
                ensure!(
                    bytes.len() == grants::LENGTH,
                    "grant file must contain exactly 216 bytes"
                );
                forward_grant(
                    ep,
                    local,
                    remote,
                    config.limits,
                    config.relay,
                    Some(Arc::new(bytes)),
                )
                .await?;
            } else {
                forward(ep, local, remote, config.limits, config.relay).await?;
            }
        }
        _ => bail!(
            "expected manifest-sign KEY PAYLOAD | discovery-init BOOTSTRAP STATE | forward-service KEY TCP BOOTSTRAP STATE [OPTIONS] | --version | keygen FILE | serve KEY UDP ALLOWED_ID BACKEND SOURCE [OPTIONS] | serve-file KEY UDP POLICY BACKEND SOURCE [OPTIONS] | {LAUNCH} KEY UDP POLICY BACKEND SOURCE OPTIONS | forward KEY TCP SERVER_ID SERVER_UDP [OPTIONS]"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn accept_recovery_classifies_errors_and_bounds_retry_and_logs() {
        for code in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EINTR,
            libc::EAGAIN,
            libc::ECONNABORTED,
            libc::ECONNRESET,
        ] {
            assert!(super::retryable_accept_error(
                &std::io::Error::from_raw_os_error(code)
            ));
        }
        for code in [
            libc::EBADF,
            libc::EINVAL,
            libc::ENOTSOCK,
            libc::EACCES,
            libc::EOPNOTSUPP,
        ] {
            assert!(!super::retryable_accept_error(
                &std::io::Error::from_raw_os_error(code)
            ));
        }
        assert!(!super::retryable_accept_error(&std::io::Error::other(
            "unknown"
        )));
        let mut state = super::AcceptRecovery::default();
        let start = tokio::time::Instant::now();
        let mut now = start;
        let mut reports = Vec::new();
        for attempt in 0..100 {
            if state.failed(now) {
                reports.push(now);
            }
            let millis = [50, 100, 200, 400, 800]
                .get(attempt)
                .copied()
                .unwrap_or(1000);
            assert_eq!(state.delay, std::time::Duration::from_millis(millis));
            assert_eq!(state.retry_at, Some(now + state.delay));
            now = state.retry_at.unwrap();
        }
        assert_eq!(state.failures, 100);
        assert_eq!(reports[0], start);
        assert!(
            reports
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= std::time::Duration::from_secs(5))
        );
        assert!(reports.len() <= 20);
    }

    #[tokio::test]
    async fn accept_recovery_deadline_survives_ready_task_churn_and_success_resets()
    -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let _client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let mut state = super::AcceptRecovery::default();
        for _ in 0..6 {
            state.failed(tokio::time::Instant::now());
        }
        let deadline = state.retry_at;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..32 {
            tasks.spawn(async {});
        }
        while !tasks.is_empty() {
            tokio::select! {
                biased;
                _ = state.accept(&listener) => panic!("accepted before backoff expired"),
                _ = tasks.join_next() => {},
            }
            assert_eq!(state.retry_at, deadline);
            assert_eq!(state.failures, 6);
        }
        // Even with a connection ready, recreating the canceled future cannot
        // skip the deadline. The final accept resets all outage state.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                state.accept(&listener)
            )
            .await
            .is_err()
        );
        assert_eq!(state.retry_at, deadline);
        tokio::time::sleep_until(deadline.unwrap()).await;
        // A relative sleep recreated here would incorrectly extend backoff by
        // another second; the persisted deadline must permit immediate accept.
        let _accepted = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            state.accept(&listener),
        )
        .await??;
        assert!(tokio::time::Instant::now() >= deadline.unwrap());
        assert_eq!(state.failures, 0);
        assert_eq!(state.delay, std::time::Duration::ZERO);
        assert!(state.retry_at.is_none() && state.last_report.is_none());
        assert!(state.failed(tokio::time::Instant::now()));
        assert_eq!(state.delay, std::time::Duration::from_millis(50));
        Ok(())
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn setup_rechecks_entire_eligible_address_at_both_boundaries() -> Result<()> {
        let id = SecretKey::generate().public();
        let a = EndpointAddr::new(id).with_relay_url("https://a.example/".parse()?);
        let b = EndpointAddr::new(id).with_relay_url("https://b.example/".parse()?);
        for phase in ["during dial", "while waiting for stream credit"] {
            check_resolved_address(&a, &a.clone(), phase)?;
            let error = check_resolved_address(&a, &b, phase).unwrap_err();
            assert!(error.to_string().contains(phase));
        }
        Ok(())
    }

    #[test]
    fn home_relay_observations_deduplicate_transitions() {
        let mut state = HomeRelayState::default();
        let a: RelayUrl = "https://a.example/".parse().unwrap();
        let b: RelayUrl = "https://b.example/".parse().unwrap();
        assert!(state.changed(None));
        assert!(!state.changed(None));
        assert!(state.changed(Some(a.clone())));
        assert!(!state.changed(Some(a)));
        assert!(state.changed(Some(b)));
        assert!(state.changed(None));
    }

    #[tokio::test]
    async fn home_relay_observer_stops_with_endpoint_or_owner() -> Result<()> {
        let endpoint = ep(SecretKey::generate(), &Relay::Direct).await;
        let observation = HomeRelayObservation::new(&endpoint, &Relay::Direct);
        endpoint.close().await;
        timeout(Duration::from_secs(1), async {
            while !observation.0.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let endpoint = ep(SecretKey::generate(), &Relay::Direct).await;
        let observation = HomeRelayObservation::new(&endpoint, &Relay::Direct);
        let aborted = observation.0.abort_handle();
        drop(observation);
        timeout(Duration::from_secs(1), async {
            while !aborted.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        endpoint.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn pooled_same_identity_changed_address_closes_siblings() -> Result<()> {
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let server = ep(SecretKey::generate(), &Relay::Direct).await;
        let accepting = server.clone();
        let accepted = tokio::spawn(async move {
            let mut connections = Vec::new();
            for _ in 0..2 {
                connections.push(accepting.accept().await.unwrap().await.unwrap());
            }
            connections
        });
        let pool = PeerConnection::default();
        let address = server.addr();
        let first = pool.get(&client, address.clone(), &Relay::Direct).await?;
        let renewed = pool.get(&client, address.clone(), &Relay::Direct).await?;
        assert_eq!(first.stable_id(), renewed.stable_id());
        let changed = address.with_ip_addr("127.0.0.1:9".parse()?);
        let replacement = pool.get(&client, changed, &Relay::Direct).await?;
        assert_ne!(first.stable_id(), replacement.stable_id());
        assert!(first.close_reason().is_some());
        let _accepted = accepted.await?;
        client.close().await;
        server.close().await;
        Ok(())
    }

    // A private temporary directory keeps these checks independent of umask and
    // parallel test runs. The targets are valid so rejection must happen at open.
    struct ProtectedInputs(std::path::PathBuf);
    impl ProtectedInputs {
        fn new() -> Result<Self> {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!(
                "pg-iroh-protected-inputs-{}-{}",
                std::process::id(),
                SecretKey::generate().public()
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
        fn write(&self, name: &str, bytes: &[u8], mode: u32) -> Result<String> {
            use std::io::Write;
            let path = self.0.join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)?;
            file.write_all(bytes)?;
            Ok(path.to_str().unwrap().to_owned())
        }
        fn link(&self, name: &str, target: &str) -> Result<String> {
            let path = self.0.join(name);
            std::os::unix::fs::symlink(target, &path)?;
            Ok(path.to_str().unwrap().to_owned())
        }
    }
    impl Drop for ProtectedInputs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn protected_key_accepts_regular_file_and_rejects_final_symlink() -> Result<()> {
        let inputs = ProtectedInputs::new()?;
        let key = SecretKey::generate();
        let path = inputs.write("key", &key.to_bytes(), 0o600)?;
        assert_eq!(secret(&path)?.public(), key.public());
        let link = inputs.link("key-link", &path)?;
        let error = secret(&link).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::ELOOP)
        );
        Ok(())
    }

    #[test]
    fn protected_inputs_enforce_modes_for_effective_uid() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let inputs = ProtectedInputs::new()?;
        let path = inputs.write("owned", &[7; 32], 0o600)?;
        assert_eq!(std::fs::metadata(&path)?.uid(), unsafe { libc::geteuid() });
        assert_eq!(private_file(&path, true)?, vec![7; 32]);
        for (mode, secret_ok, policy_ok) in [
            (0o600, true, true),
            (0o640, false, true),
            (0o644, false, true),
            (0o620, false, false),
            (0o602, false, false),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            assert_eq!(private_file(&path, true).is_ok(), secret_ok);
            assert_eq!(private_file(&path, false).is_ok(), policy_ok);
        }
        Ok(())
    }

    // Execute credential/dumpability changes only in a fresh test process.
    #[cfg(target_os = "linux")]
    #[test]
    fn protected_inputs_non_dumpable_effective_uid() -> Result<()> {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::protected_inputs_uid_child", "--ignored"])
            .env("PG_IROH_UID_CHILD", "1")
            .status()?;
        ensure!(status.success(), "effective-UID child failed");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "invoked in a separate process by the effective-UID test"]
    fn protected_inputs_uid_child() -> Result<()> {
        ensure!(std::env::var("PG_IROH_UID_CHILD").as_deref() == Ok("1"));
        let inputs = ProtectedInputs::new()?;
        let owned = inputs.write("owned", &[7; 32], 0o600)?;
        let root_owned = inputs.write("root-owned", &[8; 32], 0o644)?;
        if unsafe { libc::geteuid() } == 0 {
            use std::ffi::CString;
            for path in [inputs.0.to_str().unwrap(), owned.as_str()] {
                let path = CString::new(path)?;
                ensure!(unsafe { libc::chown(path.as_ptr(), 65532, 65532) } == 0);
            }
            ensure!(unsafe { libc::setgroups(0, std::ptr::null()) } == 0);
            ensure!(unsafe { libc::setgid(65532) } == 0);
            ensure!(unsafe { libc::setuid(65532) } == 0);
            // Public policy may be root-owned; a secret may not.
            assert!(private_file(&root_owned, false).is_ok());
            assert!(
                private_file(&root_owned, true)
                    .unwrap_err()
                    .to_string()
                    .contains("administrator-owned")
            );
        }
        ensure!(unsafe { libc::geteuid() } != 0);
        ensure!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == 0);
        ensure!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } == 0);
        // Procfs ownership depends on the procfs/user namespace relationship:
        // it can be root, an overflow UID, or still the task's effective UID.
        // Only the credential API is authoritative for input ownership.
        let uid = unsafe { libc::geteuid() };
        eprintln!(
            "non-dumpable euid={uid}, procfs uid={}",
            std::fs::metadata("/proc/self")?.uid()
        );
        assert_ne!(uid, 0);
        assert!(private_file(&owned, true).is_ok());
        Ok(())
    }

    #[test]
    fn protected_policy_accepts_regular_file_and_rejects_final_symlink() -> Result<()> {
        let inputs = ProtectedInputs::new()?;
        let peer = SecretKey::generate().public();
        let fallback = source("127.0.0.2")?;
        let path = inputs.write("policy", format!("{peer} 127.0.0.3\n").as_bytes(), 0o644)?;
        let parsed = policy(&path, fallback)?;
        assert!(parsed.allows(&peer));
        assert_eq!(
            parsed.source_for(&peer, fallback),
            Some(source("127.0.0.3")?)
        );
        let link = inputs.link("policy-link", &path)?;
        let error = policy(&link, fallback).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::ELOOP)
        );
        Ok(())
    }

    fn options(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn explicit_configuration_and_boundaries() -> Result<()> {
        let normal = Config::parse(&[], false)?;
        assert!(matches!(normal.relay, Relay::Default));
        assert_eq!(normal.relay_text, "default");
        let config = Config::parse(
            &options(&[
                "--max-connections",
                "1024",
                "--setup-timeout-ms",
                "1",
                "--idle-timeout-ms",
                "120000",
                "--keepalive-interval-ms",
                "119999",
                "--drain-timeout-ms",
                "120000",
                "--relay-timeout-ms",
                "1",
            ]),
            false,
        )?;
        assert_eq!(config.limits.connections, 1024);
        assert_eq!(config.limits.setup, Duration::from_millis(1));
        assert_eq!(config.limits.idle, Duration::from_millis(120000));
        assert!(Config::parse(&[], true).is_err());
        assert!(Config::parse(&options(&["--max-connections", "0"]), false).is_err());
        assert!(Config::parse(&options(&["--setup-timeout-ms", "120001"]), false).is_err());
        assert!(Config::parse(&options(&["--idle-timeout-ms", "1000"]), false).is_err());
        assert!(
            Config::parse(
                &options(&["--relay-urls", "direct", "--relay-urls", "default"]),
                false
            )
            .is_err()
        );
        assert!(Config::parse(&options(&["--unknown", "1"]), false).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn grants_pooled_scope_revocation_expiry_and_partial_zero_dial() -> Result<()> {
        use crate::grants::tests::fixture;
        let limits = Limits {
            setup: Duration::from_millis(500),
            idle: Duration::from_secs(10),
            ..Limits::default()
        };
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let key = SecretKey::generate();
        let n = grants::now()?;
        let (a, text) = fixture(key.public(), client.id(), n - 1, n + 60, 1);
        let (b, _) = fixture(key.public(), client.id(), n - 1, n + 60, 2);
        let text = format!("{text}scope {} 127.0.1.18\n", "02".repeat(16));
        let policy = Policy::parse(&text, "127.0.0.2".parse()?)?;
        let server = endpoint(
            key,
            loopback("127.0.0.1:0")?,
            vec![grants::ALPN.to_vec()],
            &Relay::Direct,
            limits,
            Some(policy.clone()),
        )
        .await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = match listener.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let state = ServerState::new(policy.clone(), limits);
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            "127.0.0.2".parse()?,
            limits,
        ));
        let mut altered = a;
        altered[215] ^= 1;
        // Before any authority is proven, a partial or invalid first grant ends
        // the whole connection with zero backend dials.
        for first in [&a[..100], &altered[..]] {
            let unproven = client.connect(server.addr(), grants::ALPN).await?;
            let (mut send, mut response) = unproven.open_bi().await?;
            send.write_all(first).await?;
            assert!(
                timeout(Duration::from_secs(2), response.read_to_end(1))
                    .await?
                    .is_err()
            );
            timeout(Duration::from_secs(2), unproven.closed()).await?;
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
            wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        }
        let conn = client.connect(server.addr(), grants::ALPN).await?;
        let (mut sa, mut ra) = conn.open_bi().await?;
        sa.write_all(&a).await?;
        let (mut ta, source) = timeout(Duration::from_secs(2), listener.accept()).await??;
        assert_eq!(source.ip().to_string(), "127.0.1.17");
        // With live authority on the connection, a partial or invalid grant
        // rejects only its own stream: no dial, and the connection survives.
        for rejected in [&a[..100], &altered[..]] {
            let (mut send, mut response) = conn.open_bi().await?;
            send.write_all(rejected).await?;
            assert!(
                timeout(Duration::from_secs(2), response.read_to_end(1))
                    .await?
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
            assert!(conn.close_reason().is_none());
        }
        let (mut sb, mut rb) = conn.open_bi().await?;
        sb.write_all(&b).await?;
        let (mut tb, source) = timeout(Duration::from_secs(2), listener.accept()).await??;
        assert_eq!(source.ip().to_string(), "127.0.1.18");
        let next = Policy::parse(
            &format!("{text}deny-grant {}\n", "01".repeat(16)),
            "127.0.0.2".parse()?,
        )?;
        assert_eq!(policy.publish(&next), 1);
        assert!(
            timeout(Duration::from_secs(2), ra.read_to_end(1))
                .await?
                .is_err()
        );
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(2), ta.read(&mut byte)).await??,
            0
        );
        sb.write_all(b"x").await?;
        tb.read_exact(&mut byte).await?;
        assert_eq!(byte, [b'x']);
        tb.write_all(b"y").await?;
        assert_eq!(rb.read_u8().await?, b'y');
        assert!(conn.close_reason().is_none());
        let now = grants::now()?;
        let (exp, _) = fixture(server.id(), client.id(), now - 1, now + 2, 2);
        let (mut se, mut re) = conn.open_bi().await?;
        se.write_all(&exp).await?;
        let (mut te, _) = timeout(Duration::from_secs(2), listener.accept()).await??;
        assert!(
            timeout(Duration::from_secs(4), re.read_to_end(1))
                .await?
                .is_err()
        );
        assert_eq!(
            timeout(Duration::from_secs(1), te.read(&mut byte)).await??,
            0
        );
        sb.write_all(b"z").await?;
        tb.read_exact(&mut byte).await?;
        assert_eq!(byte, [b'z']);
        conn.close(0u32.into(), b"done");
        serving.abort();
        let _ = serving.await;
        server.close().await;
        client.close().await;
        Ok(())
    }

    // Regression: grant ALPN completes the handshake for any identity, and
    // identities are free. Unproven connections must never occupy authenticated
    // capacity, and lapsed authority must not keep a connection by cycling
    // stalled grant streams.
    #[tokio::test]
    async fn ungranted_identities_never_hold_authenticated_capacity() -> Result<()> {
        use crate::grants::tests::fixture;
        let limits = Limits {
            connections: 2,
            peer_connections: 1,
            pending_handshakes: 8,
            setup: Duration::from_millis(500),
            idle: Duration::from_secs(10),
            ..Limits::default()
        };
        let key = SecretKey::generate();
        let granted = ep(SecretKey::generate(), &Relay::Direct).await;
        let allowlisted = ep(SecretKey::generate(), &Relay::Direct).await;
        let n = grants::now()?;
        let (grant, text) = fixture(key.public(), granted.id(), n - 1, n + 60, 1);
        let policy = Policy::parse(
            &format!("{}\n{text}", allowlisted.id()),
            "127.0.0.2".parse()?,
        )?;
        let server = endpoint(
            key,
            loopback("127.0.0.1:0")?,
            vec![ALPN.to_vec(), grants::ALPN.to_vec()],
            &Relay::Direct,
            limits,
            Some(policy.clone()),
        )
        .await?;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let address = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let state = ServerState::new(policy.clone(), limits);
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            "127.0.0.2".parse()?,
            limits,
        ));

        // Twice as many fresh identities as authenticated slots, each stalling
        // a partial grant on its first stream.
        let mut flood = Vec::new();
        for _ in 0..2 * limits.connections {
            let attacker = ep(SecretKey::generate(), &Relay::Direct).await;
            let conn = attacker.connect(server.addr(), grants::ALPN).await?;
            let (mut send, recv) = conn.open_bi().await?;
            send.write_all(&grant[..100]).await?;
            flood.push((attacker, conn, send, recv));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (connections, streams, _) = state.authenticated.usage();
        assert_eq!(
            (connections, streams),
            (0, 0),
            "unproven grant connections hold capacity"
        );
        // An allowlisted peer still gets through while the flood is stalled.
        exchange(&allowlisted, server.addr(), &backend, b"allowlisted").await?;
        for (_, conn, _, _) in &flood {
            timeout(Duration::from_secs(2), conn.closed()).await?;
        }
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        for (attacker, _, _, _) in flood {
            attacker.close().await;
        }

        // A proven connection whose authority has lapsed is closed by the next
        // stalled grant stream rather than being held open indefinitely.
        let now = grants::now()?;
        let (short, _) = fixture(server.id(), granted.id(), now - 1, now + 2, 1);
        let conn = granted.connect(server.addr(), grants::ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&short).await?;
        let (mut tcp, source) = timeout(Duration::from_secs(2), backend.accept()).await??;
        assert_eq!(source.ip().to_string(), "127.0.1.17");
        assert!(
            timeout(Duration::from_secs(4), recv.read_to_end(1))
                .await?
                .is_err(),
            "grant expiry must end its stream"
        );
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), tcp.read(&mut byte)).await??,
            0
        );
        wait_usage(&state, (1, 0, 1), limits.pending_handshakes).await?;
        let (mut stalled, _stalled_recv) = conn.open_bi().await?;
        stalled.write_all(&grant[..100]).await?;
        timeout(Duration::from_secs(2), conn.closed()).await?;
        assert!(
            timeout(Duration::from_millis(30), backend.accept())
                .await
                .is_err()
        );
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;

        serving.abort();
        let _ = serving.await;
        server.close().await;
        granted.close().await;
        allowlisted.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn experimental_alpn_is_rejected_in_both_directions() -> Result<()> {
        let old = endpoint(
            SecretKey::generate(),
            loopback("127.0.0.1:0")?,
            vec![b"pg-iroh-transport-lab/1".to_vec()],
            &Relay::Direct,
            Limits::default(),
            None,
        )
        .await?;
        let new = ep(SecretKey::generate(), &Relay::Direct).await;
        for (server, client, alpn) in [
            (&old, &new, ALPN),
            (&new, &old, b"pg-iroh-transport-lab/1".as_slice()),
        ] {
            let accepting = async {
                let incoming = server.accept().await.context("missing incoming")?;
                if let Ok(connecting) = incoming.accept() {
                    ensure!(connecting.await.is_err(), "mismatched ALPN accepted")
                }
                Ok::<_, anyhow::Error>(())
            };
            let connecting = async {
                let result = client.connect(server.addr(), alpn).await;
                let error = result.expect_err("mismatched peer ALPN must fail");
                let diagnostic = format!("{error:#}");
                println!("incompatible peer ALPN rejected: {diagnostic}");
                ensure!(
                    diagnostic.to_lowercase().contains("protocol")
                        || diagnostic.to_lowercase().contains("alpn"),
                    "expected protocol diagnostic: {diagnostic}"
                );
                Ok::<_, anyhow::Error>(())
            };
            timeout(Duration::from_secs(5), async {
                tokio::try_join!(accepting, connecting)
            })
            .await??;
        }
        old.close().await;
        new.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn mixed_requires_relay_registration_before_readiness() -> Result<()> {
        let relay = Relay::parse("mixed:http://127.0.0.1:1/")?;
        let limits = Limits {
            relay: Duration::from_millis(100),
            ..Limits::default()
        };
        let error = endpoint(
            SecretKey::generate(),
            "0.0.0.0:0".parse()?,
            vec![ALPN.to_vec()],
            &relay,
            limits,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("could not register"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn mixed_map_and_security_boundaries() -> Result<()> {
        for value in ["mixed:direct", "mixed:mixed:default", "mixed:"] {
            assert!(Relay::parse(value).is_err(), "{value}");
        }
        assert!(Relay::parse(&"mixed:".repeat(10000)).is_err());
        let relay = Relay::parse("mixed:https://relay.example/")?;
        let id = SecretKey::generate().public();
        let remote = relay.remote(id, "192.0.2.1:7432", None)?;
        assert!(remote.ip_addrs().any(|a| a.to_string() == "192.0.2.1:7432"));
        assert_eq!(remote.relay_urls().count(), 1);
        assert!(Relay::Direct.remote(id, "192.0.2.1:7432", None).is_err());
        assert!(loopback("0.0.0.0:5432").is_err());
        assert!(source("192.0.2.1").is_err());
        assert!(source("127.0.0.1").is_err());
        assert!(
            relay
                .remote(
                    id,
                    "192.0.2.1:7432",
                    Some("https://outside.example/".parse()?)
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn custom_relay_lists_and_trusted_home() -> Result<()> {
        let list = "https://one.invalid/,https://two.invalid/";
        let relay = Relay::parse(list)?;
        assert_eq!(relay.mode().relay_map().urls::<Vec<_>>().len(), 2);
        let id = SecretKey::generate().public();
        assert!(relay.remote(id, "127.0.0.1:0", None).is_err());
        assert!(Relay::parse("HTTPS://one.invalid/").is_ok());
        let second = "https://two.invalid/".parse()?;
        let remote = relay.remote(id, "127.0.0.1:0", Some(second))?;
        assert_eq!(remote.id, id);
        assert_eq!(
            remote.relay_urls().next().unwrap().as_str(),
            "https://two.invalid/"
        );
        assert!(
            relay
                .remote(id, "127.0.0.1:0", Some("https://other.invalid/".parse()?))
                .is_err()
        );
        assert!(
            Relay::parse("https://one.invalid/")?
                .remote(id, "127.0.0.1:0", None)
                .is_ok()
        );
        Config::parse(
            &options(&[
                "--relay-urls",
                list,
                "--remote-relay",
                "https://two.invalid/",
            ]),
            false,
        )?;
        for value in [
            "",
            ",",
            "https://one.invalid/,",
            ",https://one.invalid/",
            "default,https://one.invalid/",
            "https://one.invalid/ ,https://two.invalid/",
            "ftp://one.invalid/",
            "https:one.invalid",
            "https:///one.invalid",
            "https://@one.invalid/",
            "https://one.invalid\\path",
            "https://one.invalid/\u{0000}",
            "https://user@one.invalid/",
            "https://one.invalid/#x",
            "https://ONE.invalid:443,https://one.invalid/",
            "https://one.invalid/path,https://one.invalid/path/",
        ] {
            assert!(Relay::parse(value).is_err(), "accepted {value}");
        }
        let eight = (0..8)
            .map(|n| format!("https://{n}.invalid/"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            Relay::parse(&eight)?
                .mode()
                .relay_map()
                .urls::<Vec<_>>()
                .len(),
            8
        );
        let max = (0..8)
            .map(|n| {
                let prefix = format!("https://{n}.invalid/");
                format!("{prefix}{}", "a".repeat(2048 - prefix.len()))
            })
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(max.len(), 16391);
        assert_eq!(
            Relay::parse(&max)?
                .mode()
                .relay_map()
                .urls::<Vec<_>>()
                .len(),
            8
        );
        assert!(Relay::parse(&format!("{eight},https://ninth.invalid/")).is_err());
        assert!(Relay::parse(&format!("https://one.invalid/{}", "a".repeat(2048))).is_err());
        assert!(Relay::parse(&"x".repeat(16392)).is_err());
        Ok(())
    }

    #[test]
    fn default_map_membership_is_explicit() -> Result<()> {
        let urls = RelayMode::Default.relay_map().urls::<Vec<_>>();
        assert!(!urls.is_empty());
        for url in urls {
            Relay::Default.validate(&url)?;
        }
        assert!(
            Relay::Default
                .validate(&"https://example.invalid/".parse()?)
                .is_err()
        );
        Ok(())
    }

    fn observation(label: &str) {
        let fds = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let rss = status.lines().find(|s| s.starts_with("VmRSS:")).unwrap();
        println!("observation {label}: fd={fds} {rss}");
    }

    #[tokio::test]
    async fn reload_revokes_streamless_connection_retains_other_bridge_and_cleans_registry()
    -> Result<()> {
        let a = ep(SecretKey::generate(), &Relay::Direct).await;
        let b = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![a.id(), b.id()]);
        let limits = Limits::default();
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        let state = ServerState::new(policy.clone(), limits);
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let address = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            source("127.0.0.2")?,
            limits,
        ));
        let a_conn = a.connect(server.addr(), ALPN).await?;
        let b_conn = b.connect(server.addr(), ALPN).await?;
        let (mut send, mut recv) = b_conn.open_bi().await?;
        send.write_all(b"before").await?;
        let (mut tcp, _) = timeout(Duration::from_secs(2), backend.accept()).await??;
        let mut data = [0; 6];
        tcp.read_exact(&mut data).await?;
        assert_eq!(&data, b"before");
        timeout(Duration::from_secs(2), async {
            while policy.sessions() != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        // Streamless A has not completed setup; B has exactly one observation.
        let setup_before_revoke = policy.events.render_setup();
        assert!(setup_before_revoke.contains("_count 1\n"));
        assert_eq!(policy.publish(&Policy::new(vec![b.id()])), 1);
        timeout(Duration::from_secs(2), a_conn.closed()).await?;
        tcp.write_all(b"after").await?;
        timeout(Duration::from_secs(2), recv.read_exact(&mut data[..5])).await??;
        assert_eq!(&data[..5], b"after");
        timeout(Duration::from_secs(2), async {
            while policy.sessions() != 2 || state.authenticated.usage() != (1, 1, 1) {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        if let Ok(denied) = a.connect(server.addr(), ALPN).await {
            timeout(Duration::from_secs(2), denied.closed()).await?;
        }
        assert!(
            timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(2), async {
            while policy.sessions() != 0 || state.authenticated.usage() != (0, 0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        a.close().await;
        b.close().await;
        server.close().await;
        assert_eq!(setup_before_revoke, policy.events.render_setup());
        Ok(())
    }

    #[tokio::test]
    async fn forward_rejects_without_waiting_and_recovers() -> Result<()> {
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let remote = EndpointAddr::new(SecretKey::generate().public())
            .with_ip_addr("127.0.0.1:9".parse::<std::net::SocketAddr>()?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local = match listener.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        drop(listener);
        let running = tokio::spawn(forward(
            client.clone(),
            local,
            remote,
            Limits {
                connections: 1,
                setup: Duration::from_millis(700),
                ..Limits::default()
            },
            Relay::Direct,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        observation("forward baseline");
        let mut first = TcpStream::connect(local).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut worst_rejection = Duration::ZERO;
        for _ in 0..8 {
            let began = std::time::Instant::now();
            let mut rejected = TcpStream::connect(local).await?;
            assert_eq!(
                timeout(Duration::from_millis(200), rejected.read_u8())
                    .await?
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            worst_rejection = worst_rejection.max(began.elapsed());
        }
        println!("forward worst rejection={worst_rejection:?}");
        observation("forward occupied after 8 rejects");
        assert!(
            timeout(Duration::from_secs(2), first.read_u8())
                .await?
                .is_err()
        );
        drop(first);
        let mut recovered = TcpStream::connect(local).await?;
        // It is admitted and lives until its setup deadline, rather than rejected.
        assert!(
            timeout(Duration::from_millis(200), recovered.read_u8())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_secs(2), recovered.read_u8())
                .await?
                .is_err()
        );
        drop(recovered);
        observation("forward released");
        running.abort();
        client.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn pooled_direct_singleflight_sequence_sibling_loss_and_revocation() -> Result<()> {
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![client.id()]);
        let limits = Limits {
            streams: 2,
            peer_streams: 4,
            ..Limits::default()
        };
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        let state = ServerState::new(policy.clone(), limits);
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let address = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let sources = Arc::new(std::sync::Mutex::new(Vec::new()));
        let backend_sources = sources.clone();
        let echo = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    result = backend.accept() => {
                        let (tcp, source) = result.unwrap();
                        backend_sources.lock().unwrap().push(source.ip());
                        tasks.spawn(async move {
                            let (mut r, mut w) = tcp.into_split();
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            "127.0.0.2".parse()?,
            limits,
        ));
        let pool = Arc::new(PeerConnection::default());
        let mut opens = JoinSet::new();
        for _ in 0..4 {
            let (pool, client, remote) = (pool.clone(), client.clone(), server.addr());
            opens.spawn(async move { pool.get(&client, remote, &Relay::Direct).await });
        }
        let mut connections = Vec::new();
        while let Some(c) = opens.join_next().await {
            connections.push(c??);
        }
        assert!(
            connections
                .iter()
                .all(|c| c.stable_id() == connections[0].stable_id())
        );
        let conn = connections.pop().unwrap();
        let (mut a_send, mut a_recv) = conn.open_bi().await?;
        a_send.write_all(b"a").await?;
        assert_eq!(
            timeout(Duration::from_secs(3), a_recv.read_u8()).await??,
            b'a'
        );
        let (mut b_send, mut b_recv) = conn.open_bi().await?;
        b_send.write_all(b"b").await?;
        assert_eq!(b_recv.read_u8().await?, b'b');
        wait_usage(&state, (1, 2, 1), limits.pending_handshakes).await?;
        let (mut excess_send, mut excess_recv) = conn.open_bi().await?;
        let _ = excess_send.write_all(b"quota").await;
        let rejected = timeout(Duration::from_secs(2), excess_recv.read_to_end(10)).await?;
        assert!(rejected.is_err() || rejected.unwrap().is_empty());
        assert!(conn.close_reason().is_none());
        wait_usage(&state, (1, 2, 1), limits.pending_handshakes).await?;
        a_send.finish()?;
        assert!(a_recv.read_to_end(10).await?.is_empty());
        drop((a_send, a_recv));
        b_send.write_all(b"c").await?;
        assert_eq!(b_recv.read_u8().await?, b'c');
        let mut cold = Vec::new();
        for _ in 0..100 {
            let started = Instant::now();
            let fresh = client.connect(server.addr(), ALPN).await?;
            let (mut send, mut recv) = fresh.open_bi().await?;
            send.write_all(b"q").await?;
            send.finish()?;
            assert_eq!(recv.read_to_end(10).await?, b"q");
            cold.push(started.elapsed().as_micros());
            fresh.close(0u32.into(), b"baseline complete");
            wait_usage(&state, (1, 1, 1), limits.pending_handshakes).await?;
        }
        let mut warm = Vec::new();
        for _ in 0..100 {
            let started = Instant::now();
            let same = pool.get(&client, server.addr(), &Relay::Direct).await?;
            assert_eq!(same.stable_id(), conn.stable_id());
            let (mut send, mut recv) = same.open_bi().await?;
            send.write_all(b"q").await?;
            send.finish()?;
            assert_eq!(recv.read_to_end(10).await?, b"q");
            warm.push(started.elapsed().as_micros());
            wait_usage(&state, (1, 1, 1), limits.pending_handshakes).await?;
        }
        cold.sort_unstable();
        warm.sort_unstable();
        println!(
            "direct echo 100 sessions (microseconds): new p50={} p99={}, pooled p50={} p99={}",
            cold[49], cold[98], warm[49], warm[98]
        );
        conn.close(0u32.into(), b"injected loss");
        assert!(b_recv.read_u8().await.is_err());
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        let replacement = pool.get(&client, server.addr(), &Relay::Direct).await?;
        assert_ne!(replacement.stable_id(), conn.stable_id());
        let (mut send, mut recv) = replacement.open_bi().await?;
        send.write_all(b"r").await?;
        assert_eq!(recv.read_u8().await?, b'r');
        let changed = Policy::parse(
            &format!("{} 127.0.1.17\n", client.id()),
            "127.0.0.2".parse()?,
        )?;
        policy.publish(&changed);
        timeout(Duration::from_secs(3), replacement.closed()).await?;
        assert!(recv.read_u8().await.is_err());
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        assert_eq!(policy.sessions(), 0);
        let remapped = pool.get(&client, server.addr(), &Relay::Direct).await?;
        let (mut send, mut recv) = remapped.open_bi().await?;
        send.write_all(b"mapped").await?;
        let mut mapped = [0; 6];
        recv.read_exact(&mut mapped).await?;
        assert_eq!(&mapped, b"mapped");
        assert_eq!(
            sources.lock().unwrap().last().unwrap().to_string(),
            "127.0.1.17"
        );
        policy.publish(&Policy::new(vec![]));
        timeout(Duration::from_secs(3), remapped.closed()).await?;
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        assert!(policy.events.render_setup().contains("_count 204\n"));
        serving.abort();
        echo.abort();
        drop(pool);
        client.close().await;
        server.close().await;
        Ok(())
    }

    async fn ep(key: SecretKey, relay: &Relay) -> Endpoint {
        endpoint(
            key,
            loopback("127.0.0.1:0").unwrap(),
            vec![ALPN.to_vec()],
            relay,
            Limits::default(),
            None,
        )
        .await
        .unwrap()
    }

    async fn server_ep(policy: Arc<Policy>, relay: &Relay, limits: Limits) -> Endpoint {
        endpoint(
            SecretKey::generate(),
            loopback("127.0.0.1:0").unwrap(),
            vec![ALPN.to_vec()],
            relay,
            limits,
            Some(policy),
        )
        .await
        .unwrap()
    }

    async fn wait_usage(
        state: &ServerState,
        expected: (usize, usize, usize),
        pending: usize,
    ) -> Result<()> {
        timeout(Duration::from_secs(3), async {
            loop {
                if state.authenticated.usage() == expected
                    && state.pending.available_permits() == pending
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "usage {:?}, pending {} (expected {expected:?}, {pending})",
                state.authenticated.usage(),
                state.pending.available_permits()
            )
        })?;
        Ok(())
    }

    async fn exchange(
        client: &Endpoint,
        remote: EndpointAddr,
        backend: &TcpListener,
        tag: &[u8],
    ) -> Result<()> {
        let conn = client.connect(remote, ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(tag).await?;
        let (mut tcp, source) = backend.accept().await?;
        ensure!(
            source.ip() == std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            "source binding changed"
        );
        let mut bytes = vec![0; tag.len()];
        tcp.read_exact(&mut bytes).await?;
        ensure!(bytes == tag, "unexpected backend dial or tunnel data");
        tcp.write_all(b"ok").await?;
        let mut reply = [0; 2];
        recv.read_exact(&mut reply).await?;
        ensure!(&reply == b"ok", "reply changed");
        conn.close(0u32.into(), b"exchange complete");
        Ok(())
    }

    // Hold the last phase of Incoming::accept().await after real TLS completes.
    // This deterministically exercises a stalled handshake future, not just an
    // authenticated connection waiting for its first stream. No strong handles
    // escape the hook. Wire-level cryptographic saturation is not simulated.
    #[derive(Debug)]
    struct StalledHandshake(Arc<tokio::sync::Notify>);
    impl EndpointHooks for StalledHandshake {
        async fn after_handshake(&self, _conn: &Connection) -> AfterHandshakeOutcome {
            self.0.notify_one();
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn pending_handshake_timeout_and_server_cancellation() -> Result<()> {
        let limits = Limits {
            pending_handshakes: 1,
            setup: Duration::from_millis(500),
            ..Limits::default()
        };
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let state = ServerState::new(Policy::new(vec![client.id()]), limits);
        let entered = Arc::new(tokio::sync::Notify::new());
        let server = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .bind_addr(loopback("127.0.0.1:0")?)?
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()])
            .hooks(StalledHandshake(entered.clone()))
            .bind()
            .await?;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        // Repeat expiration to prove the pending slot is reusable, while never
        // acquiring authenticated state or dialing a backend.
        for _ in 0..2 {
            let conn = client.connect(server.addr(), ALPN).await?;
            timeout(Duration::from_secs(3), entered.notified()).await?;
            wait_usage(&state, (0, 0, 0), 0).await?;
            // An excess incoming is refused without acquiring another slot.
            if let Ok(extra) = client.connect(server.addr(), ALPN).await {
                timeout(Duration::from_secs(3), extra.closed()).await?;
            }
            wait_usage(&state, (0, 0, 0), 1).await?;
            timeout(Duration::from_secs(3), conn.closed()).await?;
        }
        let conn = client.connect(server.addr(), ALPN).await?;
        timeout(Duration::from_secs(3), entered.notified()).await?;
        wait_usage(&state, (0, 0, 0), 0).await?;
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        let counters = state.policy.events.render_connections();
        assert!(counters.contains("connections_accepted_total 0\n"));
        assert!(state.policy.events.render_setup().contains("_count 0\n"));
        assert!(counters.contains("reason=\"pending_handshake_limit\"} 2\n"));
        wait_usage(&state, (0, 0, 0), 1).await?;
        timeout(Duration::from_secs(3), conn.closed()).await?;
        assert!(
            timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        println!(
            "pending handshake completion stalled after TLS: repeated deadline recovery, excess refusal, server cancellation/reaping; zero authenticated entries or backend dials"
        );
        client.close().await;
        server.close().await;
        Ok(())
    }

    #[derive(Debug)]
    struct StallOnePeer {
        peer: EndpointId,
        entered: Arc<tokio::sync::Notify>,
    }
    impl EndpointHooks for StallOnePeer {
        async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
            if conn.remote_id() == self.peer {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            AfterHandshakeOutcome::Accept
        }
    }

    // Paired with the unmodified fe177ef serve loop in the retained baseline
    // experiment. One stalled accept used to occupy its only global tunnel
    // slot. With pending=2, it leaves one handshake slot and all authenticated
    // capacity available to B. This is a finite deterministic failure model.
    #[tokio::test]
    async fn stalled_handshake_does_not_consume_authenticated_capacity() -> Result<()> {
        let limits = Limits {
            connections: 1,
            pending_handshakes: 2,
            setup: Duration::from_secs(5),
            ..Limits::default()
        };
        let a = ep(SecretKey::generate(), &Relay::Direct).await;
        let b = ep(SecretKey::generate(), &Relay::Direct).await;
        let entered = Arc::new(tokio::sync::Notify::new());
        let policy = Policy::new(vec![b.id()]);
        // Stall A before the policy hook, modelling unfinished authentication
        // admission. Production's policy hook itself never waits like this.
        let server = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .bind_addr(loopback("127.0.0.1:0")?)?
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()])
            .hooks(StallOnePeer {
                peer: a.id(),
                entered: entered.clone(),
            })
            .hooks(ServerPolicyHook(policy.clone()))
            .bind()
            .await?;
        let state = ServerState::new(policy, limits);
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        let stalled = a.connect(server.addr(), ALPN).await?;
        timeout(Duration::from_secs(3), entered.notified()).await?;
        wait_usage(&state, (0, 0, 0), 1).await?;
        timeout(
            Duration::from_secs(2),
            exchange(&b, server.addr(), &backend, b"peer-b"),
        )
        .await??;
        wait_usage(&state, (0, 0, 0), 1).await?;
        assert!(
            timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        wait_usage(&state, (0, 0, 0), 2).await?;
        timeout(Duration::from_secs(3), stalled.closed()).await?;
        println!(
            "one stalled accept, pending=2 authenticated=1: B exchanges while A pending; zero A backend dials; cancellation releases pending capacity"
        );
        a.close().await;
        b.close().await;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn server_asymmetric_forwarded_bytes() -> Result<()> {
        let limits = Limits::default();
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![client.id()]);
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let std::net::SocketAddr::V4(addr) = backend.local_addr()? else {
            unreachable!()
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        let result = timeout(Duration::from_secs(5), async {
            let mut expected_backend = 0;
            let mut expected_peer = 0;
            for (request_size, response_size) in [(17003, 29011), (731, 113)] {
                let request = vec![0x37; request_size];
                let response = vec![0x91; response_size];
                let conn = client.connect(server.addr(), ALPN).await?;
                let (mut send, mut recv) = conn.open_bi().await?;
                let peer = async {
                    send.write_all(&request).await?;
                    send.finish()?;
                    let reply = recv.read_to_end(response_size + 1).await?;
                    ensure!(reply == response, "response payload differs");
                    conn.close(0u32.into(), b"test session complete");
                    Ok::<_, anyhow::Error>(())
                };
                let backend_side = async {
                    let (mut tcp, _) = backend.accept().await?;
                    let mut received = Vec::new();
                    tcp.read_to_end(&mut received).await?;
                    ensure!(received == request, "request payload differs");
                    tcp.write_all(&response).await?;
                    tcp.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(peer, backend_side)?;
                wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
                let setup = policy.events.render_setup();
                let expected_count = if expected_backend == 0 { 1 } else { 2 };
                assert!(
                    setup.contains(&format!("_count {expected_count}\n")),
                    "{setup}"
                );
                assert!(setup.contains(&format!("_bucket{{le=\"+Inf\"}} {expected_count}\n")));
                tokio::task::yield_now().await;
                assert_eq!(setup, policy.events.render_setup());
                expected_backend += request_size;
                expected_peer += response_size;
                let bytes = policy.events.render_bytes();
                assert!(
                    bytes.contains(&format!("destination=\"backend\"}} {expected_backend}\n")),
                    "{bytes}"
                );
                assert!(
                    bytes.contains(&format!("destination=\"peer\"}} {expected_peer}\n")),
                    "{bytes}"
                );
            }
            let bytes = policy.events.render_bytes();
            assert!(
                bytes.contains("destination=\"backend\"} 17734\n"),
                "{bytes}"
            );
            assert!(bytes.contains("destination=\"peer\"} 29124\n"), "{bytes}");
            Ok::<_, anyhow::Error>(())
        })
        .await;
        serving.abort();
        let _ = serving.await;
        client.close().await;
        server.close().await;
        result??;
        Ok(())
    }

    #[tokio::test]
    async fn unsuccessful_setup_never_observes_latency() -> Result<()> {
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![client.id()]);
        let limits = Limits {
            setup: Duration::from_millis(700),
            idle: Duration::from_millis(700),
            ..Limits::default()
        };
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        // Reserve a disposable backend port, then close it: deterministic refused dial.
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let address = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        drop(backend);
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            source("127.0.0.2")?,
            limits,
        ));
        let result = timeout(Duration::from_secs(5), async {
            // A completed handshake without client stream hits the setup deadline.
            let conn = client.connect(server.addr(), ALPN).await?;
            conn.closed().await;
            wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
            assert!(policy.events.render_setup().contains("_count 0\n"));
            assert!(
                policy
                    .events
                    .render_connections()
                    .contains("connections_accepted_total 1\n")
            );
            // A real stream triggers a refused backend connection.
            let conn = client.connect(server.addr(), ALPN).await?;
            let (mut send, _recv) = conn.open_bi().await?;
            let _ = send.write_all(b"backend refused").await;
            conn.closed().await;
            wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
            assert!(policy.events.render_setup().contains("_count 0\n"));
            assert!(
                policy
                    .events
                    .render_connections()
                    .contains("connections_accepted_total 2\n")
            );
            Ok::<_, anyhow::Error>(())
        })
        .await;
        serving.abort();
        let _ = serving.await;
        let before = policy.events.render_setup();
        client.close().await;
        server.close().await;
        assert_eq!(before, policy.events.render_setup());
        result??;
        Ok(())
    }

    // Exactly 16 rounds, four concurrent unlisted attempts and one allowed
    // exchange per round; direct loopback, pending=16, authenticated=4, peer=2.
    // No retries or claim about arbitrary network/cryptographic saturation.
    #[tokio::test]
    async fn bounded_unlisted_flood_and_allowed_progress() -> Result<()> {
        let limits = Limits {
            pending_handshakes: 16,
            connections: 4,
            peer_connections: 2,
            streams: 4,
            peer_streams: 2,
            ..Limits::default()
        };
        let allowed = ep(SecretKey::generate(), &Relay::Direct).await;
        let unlisted = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![allowed.id()]);
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy, &Relay::Direct, limits).await;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        for round in 0..16 {
            timeout(Duration::from_secs(5), async {
                let denied = async {
                    let mut attempts = JoinSet::new();
                    for _ in 0..4 {
                        let client = unlisted.clone();
                        let remote = server.addr();
                        attempts.spawn(async move {
                            if let Ok(conn) = client.connect(remote, ALPN).await {
                                // Even if the client sees TLS completion before the
                                // server hook's close, try application data.
                                if let Ok((mut send, _recv)) = conn.open_bi().await {
                                    let _ = send.write_all(b"DENIED").await;
                                }
                                conn.closed().await;
                            }
                        });
                    }
                    while let Some(result) = attempts.join_next().await {
                        result?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                let tag = format!("allowed-round-{round:02}");
                tokio::try_join!(
                    denied,
                    exchange(&allowed, server.addr(), &backend, tag.as_bytes())
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await??;
            wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        }
        assert!(
            timeout(Duration::from_millis(100), backend.accept())
                .await
                .is_err(),
            "denied peer dialled backend"
        );
        assert_eq!(
            state.policy.events.denials(),
            64,
            "all unlisted attempts must reach authenticated policy rejection"
        );
        let counters = state.policy.events.render_connections();
        assert!(
            counters.contains("connections_accepted_total 16\n"),
            "{counters}"
        );
        assert!(
            counters.contains("reason=\"peer_denied\"} 64\n"),
            "{counters}"
        );
        let bytes = state.policy.events.render_bytes();
        assert!(bytes.contains("destination=\"backend\"} 256\n"), "{bytes}");
        assert!(bytes.contains("destination=\"peer\"} 32\n"), "{bytes}");
        println!(
            "finite workload: 64 unlisted attempts (4 concurrent/round), 16 allowed exchanges, zero denied backend dials, all permits recovered; direct loopback pending=16 connections=4 peer_connections=2 streams=4 peer_streams=2"
        );
        serving.abort();
        let _ = serving.await;
        allowed.close().await;
        unlisted.close().await;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn peer_saturation_timeout_close_and_server_cancellation() -> Result<()> {
        let limits = Limits {
            connections: 3,
            peer_connections: 2,
            streams: 2,
            peer_streams: 1,
            pending_handshakes: 4,
            setup: Duration::from_millis(1500),
            ..Limits::default()
        };
        let a = ep(SecretKey::generate(), &Relay::Direct).await;
        let b = ep(SecretKey::generate(), &Relay::Direct).await;
        let policy = Policy::new(vec![a.id(), b.id()]);
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy, &Relay::Direct, limits).await;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        // A holds one active backend stream and one authenticated stream-less
        // connection: exactly its connection quota, but leaves global capacity.
        let a1 = a.connect(server.addr(), ALPN).await?;
        let (mut send, _recv) = a1.open_bi().await?;
        send.write_all(b"a").await?;
        let (mut tcp, _) = timeout(Duration::from_secs(3), backend.accept()).await??;
        assert_eq!(tcp.read_u8().await?, b'a');
        let a2 = a.connect(server.addr(), ALPN).await?;
        wait_usage(&state, (2, 1, 1), 4).await?;
        if let Ok(extra) = a.connect(server.addr(), ALPN).await {
            timeout(Duration::from_secs(3), extra.closed()).await?;
        }
        timeout(
            Duration::from_secs(3),
            exchange(&b, server.addr(), &backend, b"peer-b"),
        )
        .await??;
        wait_usage(&state, (2, 1, 1), 4).await?;
        // A's second connection cannot acquire another backend stream.
        let (mut send2, _recv2) = a2.open_bi().await?;
        let _ = send2.write_all(b"stream quota").await;
        timeout(Duration::from_secs(3), a2.closed()).await?;
        wait_usage(&state, (1, 1, 1), 4).await?;
        assert!(
            timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        // A stalled stream-less connection releases its connection permit on deadline.
        let stalled = a.connect(server.addr(), ALPN).await?;
        wait_usage(&state, (2, 1, 1), 4).await?;
        timeout(Duration::from_secs(3), stalled.closed()).await?;
        wait_usage(&state, (1, 1, 1), 4).await?;
        a1.close(0u32.into(), b"normal close");
        wait_usage(&state, (0, 0, 0), 4).await?;
        // Cancellation of the server owns/aborts its live tunnel tasks.
        let live = a.connect(server.addr(), ALPN).await?;
        let (mut send, _recv) = live.open_bi().await?;
        send.write_all(b"cancel").await?;
        let (_tcp, _) = timeout(Duration::from_secs(3), backend.accept()).await??;
        wait_usage(&state, (1, 1, 1), 4).await?;
        serving.abort();
        let _ = serving.await;
        wait_usage(&state, (0, 0, 0), 4).await?;
        timeout(Duration::from_secs(3), live.closed()).await?;
        println!(
            "peer A connection/stream quotas enforced; B progresses with remaining capacity; setup timeout, close, server cancellation recover permits and peer map"
        );
        a.close().await;
        b.close().await;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn repeated_lifecycle_churn_retains_sibling_and_releases_accounting() -> Result<()> {
        // One long-lived B bridge, one A slot. No spare permits can hide leaks.
        let limits = Limits {
            connections: 2,
            peer_connections: 1,
            streams: 2,
            peer_streams: 1,
            pending_handshakes: 2,
            setup: Duration::from_millis(1000),
            ..Limits::default()
        };
        let a = ep(SecretKey::generate(), &Relay::Direct).await;
        let b = ep(SecretKey::generate(), &Relay::Direct).await;
        let fallback = source("127.0.0.2")?;
        let policy = Policy::new(vec![a.id(), b.id()]);
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let std::net::SocketAddr::V4(address) = backend.local_addr()? else {
            unreachable!()
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            address,
            fallback,
            limits,
        ));
        let held = b.connect(server.addr(), ALPN).await?;
        let (mut held_send, mut held_recv) = held.open_bi().await?;
        held_send.write_all(b"B").await?;
        let (mut held_tcp, _) = timeout(Duration::from_secs(3), backend.accept()).await??;
        assert_eq!(held_tcp.read_u8().await?, b'B');
        for cycle in 0..24 {
            let conn = a.connect(server.addr(), ALPN).await?;
            if cycle % 4 == 0 {
                // Authenticated connection stalls before its first stream.
                wait_usage(&state, (2, 1, 2), 2).await?;
                timeout(Duration::from_secs(3), conn.closed()).await?;
            } else {
                let (mut send, mut recv) = conn.open_bi().await?;
                send.write_all(&[cycle]).await?;
                let (mut tcp, _) = timeout(Duration::from_secs(3), backend.accept()).await??;
                assert_eq!(
                    timeout(Duration::from_secs(3), tcp.read_u8()).await??,
                    cycle
                );
                wait_usage(&state, (2, 2, 2), 2).await?;
                match cycle % 4 {
                    1 => {
                        send.finish()?;
                        tcp.shutdown().await?;
                    }
                    2 => {
                        send.reset(0u32.into())?;
                        recv.stop(0u32.into())?;
                    }
                    _ => {
                        policy.publish(&Policy::new(vec![b.id()]));
                        policy.publish(&Policy::new(vec![a.id(), b.id()]));
                        timeout(Duration::from_secs(3), conn.closed()).await?;
                    }
                }
                let eof = timeout(Duration::from_secs(3), tcp.read_u8()).await?;
                assert!(eof.is_err(), "old backend remained open in cycle {cycle}");
                conn.close(0u32.into(), b"cycle complete");
            }
            wait_usage(&state, (1, 1, 1), 2).await?;
            timeout(Duration::from_secs(3), async {
                while policy.sessions() != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            // Bidirectional data on the original B connection after every failure.
            held_send.write_all(&[cycle]).await?;
            assert_eq!(
                timeout(Duration::from_secs(3), held_tcp.read_u8()).await??,
                cycle
            );
            held_tcp.write_all(&[cycle]).await?;
            assert_eq!(
                timeout(Duration::from_secs(3), held_recv.read_u8()).await??,
                cycle
            );
            assert!(held.close_reason().is_none());
        }
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        wait_usage(&state, (0, 0, 0), 2).await?;
        timeout(Duration::from_secs(3), async {
            while policy.sessions() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        timeout(Duration::from_secs(3), held.closed()).await?;
        assert!(
            timeout(Duration::from_secs(3), held_tcp.read_u8())
                .await?
                .is_err()
        );
        a.close().await;
        b.close().await;
        server.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn peer_connection_rejection_counts_once_and_recovers() -> Result<()> {
        let client = ep(SecretKey::generate(), &Relay::Direct).await;
        let limits = Limits {
            connections: 2,
            peer_connections: 1,
            setup: Duration::from_secs(5),
            ..Limits::default()
        };
        let policy = Policy::new(vec![client.id()]);
        let state = ServerState::new(policy.clone(), limits);
        let server = server_ep(policy.clone(), &Relay::Direct, limits).await;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(addr) => addr,
            _ => unreachable!(),
        };
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            state.clone(),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        let first = client.connect(server.addr(), ALPN).await?;
        wait_usage(&state, (1, 0, 1), limits.pending_handshakes).await?;
        if let Ok(extra) = client.connect(server.addr(), ALPN).await {
            timeout(Duration::from_secs(3), extra.closed()).await?;
        }
        let counters = policy.events.render_connections();
        assert!(
            counters.contains("connections_accepted_total 1\n"),
            "{counters}"
        );
        assert!(
            counters.contains("reason=\"peer_connection_limit\"} 1\n"),
            "{counters}"
        );
        assert!(
            counters.contains("reason=\"connection_limit\"} 0\n"),
            "{counters}"
        );
        first.close(0u32.into(), b"release");
        wait_usage(&state, (0, 0, 0), limits.pending_handshakes).await?;
        let recovered = client.connect(server.addr(), ALPN).await?;
        wait_usage(&state, (1, 0, 1), limits.pending_handshakes).await?;
        assert!(
            policy
                .events
                .render_connections()
                .contains("connections_accepted_total 2\n")
        );
        assert!(
            timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        recovered.close(0u32.into(), b"done");
        serving.abort();
        client.close().await;
        server.close().await;
        Ok(())
    }

    // At most two admitted tunnels and eight rejected attempts. No host stress.
    #[tokio::test]
    async fn bounded_admission_and_recovery() -> Result<()> {
        let relay =
            Relay::parse(&std::env::var("PG_IROH_TEST_RELAY").unwrap_or_else(|_| "direct".into()))?;
        let key = SecretKey::generate();
        let window: u32 = std::env::var("PG_IROH_TEST_WINDOW")
            .unwrap_or_else(|_| "262144".into())
            .parse()?;
        ensure!(
            [262144, 1048576, 4194304].contains(&window),
            "unsupported test window"
        );
        let window_limits = Limits {
            stream_receive_window: window,
            receive_window: window,
            send_window: window,
            ..Limits::default()
        };
        let client = endpoint(
            key.clone(),
            loopback("127.0.0.1:0")?,
            vec![ALPN.to_vec()],
            &relay,
            window_limits,
            None,
        )
        .await?;
        let policy = Policy::new(vec![key.public()]);
        // Bound the test writer's kernel send buffer. Otherwise Linux's
        // autotuned TCP send + receive buffers can absorb the entire unchanged
        // 8 MiB fixture before QUIC backpressure reaches write_all.
        let backend_socket = TcpSocket::new_v4()?;
        backend_socket.set_send_buffer_size(64 * 1024)?;
        backend_socket.bind("127.0.0.1:0".parse()?)?;
        let backend = backend_socket.listen(16)?;
        let addr = match backend.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let limits = Limits {
            peer_streams: 1,
            connections: 1,
            setup: Duration::from_secs(5),
            ..window_limits
        };
        let server = server_ep(policy.clone(), &relay, limits).await;
        let remote = server.addr();
        let serving = tokio::spawn(serve(
            None,
            server.clone(),
            ServerState::new(policy.clone(), limits),
            addr,
            source("127.0.0.2")?,
            limits,
        ));
        observation("server baseline");
        let stalled = client.connect(remote.clone(), ALPN).await?;
        let expected = remote.relay_urls().next().map(|r| format!("relay:{r}"));
        let selected = stalled
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .unwrap()
            .remote_addr()
            .to_string();
        if let Some(expected) = expected {
            assert_eq!(selected, expected);
        }
        println!("bounded test selected path={selected}");
        // Complete handshake but never send a stream: occupies the only slot.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut worst_rejection = Duration::ZERO;
        for _ in 0..8 {
            let began = std::time::Instant::now();
            if let Ok(conn) =
                timeout(Duration::from_secs(3), client.connect(remote.clone(), ALPN)).await?
            {
                timeout(Duration::from_secs(3), conn.closed()).await?;
            }
            worst_rejection = worst_rejection.max(began.elapsed());
        }
        println!("server worst rejection={worst_rejection:?}");
        assert!(
            timeout(Duration::from_millis(100), backend.accept())
                .await
                .is_err()
        );
        timeout(Duration::from_secs(7), stalled.closed()).await?;
        // Admission recovers after the single total setup deadline.
        let conn = client.connect(remote.clone(), ALPN).await?;
        let (mut send, _recv) = conn.open_bi().await?;
        send.write_all(b"start").await?;
        let (mut tcp, _) = timeout(Duration::from_secs(3), backend.accept()).await??;
        let mut start = [0; 5];
        tcp.read_exact(&mut start).await?;
        assert_eq!(&start, b"start");
        // One incoming bidirectional stream, no incoming uni streams.
        assert!(
            timeout(Duration::from_millis(150), conn.open_bi())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), conn.open_uni())
                .await
                .is_err()
        );
        // Preserve the original 8 MiB default fixture; larger credits need a
        // writer exceeding receive + send credit plus kernel buffering.
        let writer_bytes = if window == 262144 {
            8 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };
        println!("slow_reader window={window} writer_bytes={writer_bytes}");
        let writer = tokio::spawn(async move { tcp.write_all(&vec![0; writer_bytes]).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        observation("server slow reader");
        assert!(
            !writer.is_finished(),
            "slow reader must backpressure backend"
        );
        if let Ok(extra) = client.connect(remote.clone(), ALPN).await {
            timeout(Duration::from_secs(3), extra.closed()).await?;
        }
        conn.close(0u32.into(), b"release");
        timeout(Duration::from_secs(3), async {
            while !writer.is_finished() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        let _ = writer.await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        observation("server released");
        let denied = ep(SecretKey::generate(), &relay).await;
        if let Ok(conn) =
            timeout(Duration::from_secs(3), denied.connect(remote.clone(), ALPN)).await?
        {
            timeout(Duration::from_secs(3), conn.closed()).await?;
        }
        assert!(
            timeout(Duration::from_millis(100), backend.accept())
                .await
                .is_err()
        );
        let conn = client.connect(remote.clone(), ALPN).await?;
        let (mut send, _recv) = conn.open_bi().await?;
        send.write_all(b"again").await?;
        let _ = timeout(Duration::from_secs(3), backend.accept()).await??;
        conn.close(0u32.into(), b"done");
        let counters = policy.events.render_connections();
        assert!(
            counters.contains("connections_accepted_total 3\n"),
            "{counters}"
        );
        assert!(
            counters.contains("reason=\"connection_limit\"} 9\n"),
            "{counters}"
        );
        assert!(
            counters.contains("reason=\"peer_denied\"} 1\n"),
            "{counters}"
        );
        println!(
            "bounded server: stalled setup, 8 overload rejects, stream limits, slow reader, denied peer, recovery; relay={relay:?}"
        );
        serving.abort();
        client.close().await;
        denied.close().await;
        server.close().await;
        Ok(())
    }
}
