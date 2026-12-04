//! Accept Iroh connections, admit their streams, and bridge them to PostgreSQL.
use super::{
    AdmittedConnection, LAUNCH, Limits, PathObservation, Policy, ServerState, StreamAbort,
    TunnelConnection, admission::Session, bridge_inner, events::Events, grants, present_grant,
    status,
};
use anyhow::{Context, Result, bail};
use iroh::{Endpoint, EndpointId, endpoint::Incoming};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
};
use tokio::{
    net::TcpSocket,
    sync::OwnedSemaphorePermit,
    task::JoinSet,
    time::{Instant, timeout_at},
};

pub(super) async fn serve(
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
    let target = ServerTarget {
        audience: ep.id(),
        backend,
        source,
        limits,
    };
    loop {
        while tasks.try_join_next().is_some() {}
        let incoming = tokio::select! {
            incoming = ep.accept() => incoming,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let Some(incoming) = incoming else { break };
        let Ok(pending_permit) = state.pending.clone().try_acquire_owned() else {
            state.policy.events.overloaded();
            incoming.refuse();
            continue;
        };
        // One total deadline, established before spawning: no reset between phases.
        let setup_started = Instant::now();
        let state = state.clone();
        tasks.spawn(async move {
            if let Err(error) = target
                .serve_connection(incoming, pending_permit, setup_started, &state)
                .await
            {
                state.policy.events.ended(&error);
            }
        });
    }
    bail!("Iroh accept loop closed")
}

#[derive(Clone, Copy)]
struct ServerTarget {
    audience: EndpointId,
    backend: SocketAddrV4,
    source: Ipv4Addr,
    limits: Limits,
}

impl ServerTarget {
    async fn serve_connection(
        &self,
        incoming: Incoming,
        pending_permit: OwnedSemaphorePermit,
        setup_started: Instant,
        state: &ServerState,
    ) -> Result<()> {
        let allowed = &state.policy;
        let deadline = setup_started + self.limits.setup;
        let conn = timeout_at(deadline, async {
            Ok::<_, anyhow::Error>(TunnelConnection(incoming.accept()?.await?))
        })
        .await
        .context("server handshake deadline exceeded")??;
        let peer = conn.0.remote_id();
        let grant_mode = conn.0.alpn() == grants::ALPN;
        // Grant ALPN authenticates any endpoint; authority arrives on the first
        // stream. Prove it within the same total deadline while still holding
        // the pending-handshake permit, so an identity without a valid grant
        // never occupies authenticated connection capacity.
        let first_grant = if grant_mode {
            let (send, recv) = timeout_at(deadline, conn.0.accept_bi())
                .await
                .context("grant setup deadline exceeded")??;
            let mut wire = StreamAbort {
                send,
                recv,
                complete: false,
            };
            let session =
                present_grant(&mut wire.recv, deadline, allowed, self.audience, peer).await?;
            Some((wire, session))
        } else {
            None
        };
        drop(pending_permit);
        // Check again at authenticated admission; hook policy is not a permit.
        let permit = (if grant_mode {
            state.authenticated.grant_connection(peer)
        } else {
            state.authenticated.connection(peer)
        })
        .context("peer denied or connection quota exceeded")?;
        let session = if grant_mode {
            None
        } else {
            Some(
                allowed
                    .register(peer, self.source)
                    .context("peer revoked before registration")?,
            )
        };
        let admitted = AdmittedConnection { conn, permit };
        let _path_observation = PathObservation::new(&admitted.conn.0);

        let streams = self.serve_streams(
            &admitted,
            peer,
            grant_mode,
            first_grant,
            setup_started,
            allowed,
        );
        if let Some(session) = session {
            tokio::select! {
                biased;
                _ = session.invalidated() => bail!("peer policy revoked"),
                result = streams => result,
            }
        } else {
            streams.await
        }
    }

    /// `grant_mode` is decided once at the handshake by `serve_connection`, which
    /// also proved the first grant; every later stream follows the same mode.
    async fn serve_streams(
        &self,
        admitted: &AdmittedConnection,
        peer: EndpointId,
        grant_mode: bool,
        mut first_grant: Option<(StreamAbort, Session)>,
        setup_started: Instant,
        allowed: &Arc<Policy>,
    ) -> Result<()> {
        let mut streams = JoinSet::new();
        let mut first_started = Some(setup_started);
        let mut idle_deadline = setup_started + self.limits.setup;
        loop {
            while streams.try_join_next().is_some() {
                if streams.is_empty() {
                    idle_deadline = Instant::now() + self.limits.idle;
                }
            }
            let (mut wire, granted) = if let Some((wire, session)) = first_grant.take() {
                (wire, Some(session))
            } else {
                let (send, recv) = tokio::select! {
                    result = admitted.conn.0.accept_bi() => result?,
                    _ = streams.join_next(), if !streams.is_empty() => {
                        if streams.is_empty() { idle_deadline = Instant::now() + self.limits.idle; }
                        continue;
                    }
                    _ = tokio::time::sleep_until(idle_deadline), if streams.is_empty() => {
                        bail!("server stream wait deadline exceeded");
                    }
                };
                (
                    StreamAbort {
                        send,
                        recv,
                        complete: false,
                    },
                    None,
                )
            };
            let started = first_started.take().unwrap_or_else(Instant::now);
            let stream_deadline = started + self.limits.setup;
            // Stream permits bound pending grant parsing per peer and globally.
            let Some(stream_permit) = admitted.permit.stream() else {
                wire.complete = true;
                continue;
            };
            let session = match (grant_mode, granted) {
                (true, Some(session)) => session,
                (true, None) => match present_grant(
                    &mut wire.recv,
                    stream_deadline,
                    allowed,
                    self.audience,
                    peer,
                )
                .await
                {
                    Ok(session) => session,
                    Err(error) => {
                        while streams.try_join_next().is_some() {}
                        // Only live authorized streams keep the connection. A
                        // stalled or invalid grant otherwise ends it, so lapsed
                        // authority cannot cycle streams to retain capacity.
                        if streams.is_empty() {
                            return Err(error);
                        }
                        allowed.events.ended(&error);
                        continue;
                    }
                },
                (false, _) => match allowed.register(peer, self.source) {
                    Some(session) => session,
                    None => {
                        wire.complete = true;
                        continue;
                    }
                },
            };
            let connection = admitted.conn.0.stable_id();
            let events = allowed.events.clone();

            let target = *self;
            streams.spawn(async move {
                let _permit = stream_permit;
                let bridge =
                    target.bridge_stream(&session, &mut wire, connection, peer, started, &events);
                let result = tokio::select! {
                    biased;
                    _ = session.invalidated() => Err(anyhow::anyhow!("peer policy revoked")),
                    result = bridge => result,
                };
                wire.complete = result.is_ok();
                if let Err(error) = result {
                    events.ended(&error);
                }
            });
        }
    }

    async fn bridge_stream(
        &self,
        session: &Session,
        wire: &mut StreamAbort,
        connection: usize,
        peer: EndpointId,
        started: Instant,
        events: &Events,
    ) -> Result<()> {
        let tcp = timeout_at(started + self.limits.setup, async {
            let socket = TcpSocket::new_v4()?;
            socket
                .bind(SocketAddrV4::new(session.source, 0).into())
                .context("dedicated backend source bind failed")?;
            session
                .connect(socket, self.backend.into(), connection)
                .await
        })
        .await
        .context("server setup deadline exceeded")??;
        println!(
            "backend_open peer={peer} connection={connection} local={} remote={}",
            tcp.local_addr()?,
            tcp.peer_addr()?
        );
        events.setup_ready(started.elapsed());
        bridge_inner(
            tcp,
            &mut wire.send,
            &mut wire.recv,
            self.limits.drain,
            Some(events),
        )
        .await
    }
}
