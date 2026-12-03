//! Process-local, non-queuing authenticated admission. No network handles live here.
use crate::Limits;
use iroh::EndpointId;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

#[derive(Debug, Default)]
struct PolicyState {
    peers: HashMap<EndpointId, Option<Ipv4Addr>>,
    sessions: HashMap<
        u64,
        (
            EndpointId,
            Option<Ipv4Addr>,
            tokio::sync::watch::Sender<bool>,
        ),
    >,
    grants: crate::grants::Config,
    grant_sessions: HashMap<u64, crate::grants::Grant>,
    next_id: u64,
}

#[derive(Debug)]
pub(crate) struct Policy {
    state: Mutex<PolicyState>,
    pub(crate) events: Arc<crate::events::Events>,
}
impl Policy {
    pub(crate) fn new(peers: Vec<EndpointId>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PolicyState {
                peers: peers.into_iter().map(|peer| (peer, None)).collect(),
                ..Default::default()
            }),
            events: Default::default(),
        })
    }
    pub(crate) fn parse(text: &str, fallback: Ipv4Addr) -> anyhow::Result<Arc<Self>> {
        use anyhow::{Context, ensure};
        let mut peers = HashMap::new();
        let mut sources = HashSet::new();
        let mut grants = crate::grants::Config::default();
        for (index, line) in text.lines().enumerate() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.is_empty() {
                continue;
            }
            match fields[0] {
                "issuer" | "scope" | "deny-peer" | "deny-issuer" | "deny-grant" => {
                    ensure!(
                        fields.len() == if fields[0] == "scope" { 3 } else { 2 },
                        "grant policy field count"
                    );
                    let inserted = match fields[0] {
                        "issuer" => {
                            let k = crate::grants::hex(fields[1])?;
                            ed25519_dalek::VerifyingKey::from_bytes(&k)?;
                            grants.issuers.insert(k)
                        }
                        "scope" => {
                            let ip = crate::source(fields[2])?;
                            ensure!(
                                ip != fallback && sources.insert(ip),
                                "duplicate or fallback scope source"
                            );
                            grants
                                .scopes
                                .insert(crate::grants::hex(fields[1])?, ip)
                                .is_none()
                        }
                        "deny-peer" => grants.peers_denied.insert(fields[1].parse()?),
                        "deny-issuer" => {
                            grants.issuers_denied.insert(crate::grants::hex(fields[1])?)
                        }
                        _ => grants.grants_denied.insert(crate::grants::hex(fields[1])?),
                    };
                    ensure!(inserted, "duplicate grant policy entry");
                    continue;
                }
                _ => {}
            }
            let entry = || -> anyhow::Result<(EndpointId, Option<Ipv4Addr>)> {
                ensure!(
                    fields.len() <= 2,
                    "expected endpoint ID and optional IPv4 loopback source"
                );
                let peer = fields[0].parse().context("invalid endpoint ID")?;
                ensure!(!peers.contains_key(&peer), "duplicate endpoint ID");
                let source = fields
                    .get(1)
                    .map(|value| crate::source(value))
                    .transpose()?;
                if let Some(ip) = source {
                    ensure!(
                        ip != fallback,
                        "explicit source conflicts with configured shared fallback {fallback}"
                    );
                    ensure!(!sources.contains(&ip), "duplicate explicit source {ip}");
                }
                Ok((peer, source))
            };
            let (peer, source) =
                entry().with_context(|| format!("peer policy line {}", index + 1))?;
            if let Some(ip) = source {
                sources.insert(ip);
            }
            peers.insert(peer, source);
        }
        Ok(Arc::new(Self {
            state: Mutex::new(PolicyState {
                peers,
                grants,
                ..Default::default()
            }),
            events: Default::default(),
        }))
    }
    // None means denied, never an invitation to use the shared source.
    #[cfg(test)]
    pub(crate) fn source_for(&self, peer: &EndpointId, fallback: Ipv4Addr) -> Option<Ipv4Addr> {
        self.state
            .lock()
            .unwrap()
            .peers
            .get(peer)
            .map(|source| source.unwrap_or(fallback))
    }
    pub(crate) fn allows(&self, peer: &EndpointId) -> bool {
        let state = self.state.lock().unwrap();
        state.peers.contains_key(peer) && !state.grants.peers_denied.contains(peer)
    }
    /// Publication and cancellation share the same linearization point as registration
    /// and connect polling. Channels contain no network/task handles.
    pub(crate) fn publish(&self, replacement: &Policy) -> usize {
        let replacement = replacement.state.lock().unwrap();
        let peers = replacement.peers.clone();
        let grants = replacement.grants.clone();
        let mut state = self.state.lock().unwrap();
        let mut revoked = 0;
        for (id, (peer, mapping, cancel)) in &state.sessions {
            let valid = if let Some(g) = state.grant_sessions.get(id) {
                grants.source(g) == *mapping
            } else {
                peers.get(peer) == Some(mapping)
            };
            if !valid || grants.peers_denied.contains(peer) {
                cancel.send_replace(true);
                revoked += 1;
            }
        }
        state.peers = peers;
        state.grants = grants;
        revoked
    }
    pub(crate) fn grant_transport(&self, peer: &EndpointId) -> bool {
        let s = self.state.lock().unwrap();
        s.grants.enabled() && !s.grants.peers_denied.contains(peer)
    }
    pub(crate) fn register_grant(
        self: &Arc<Self>,
        bytes: &[u8],
        audience: EndpointId,
        peer: EndpointId,
    ) -> anyhow::Result<Session> {
        self.register_grant_at(
            bytes,
            audience,
            peer,
            crate::grants::now()?,
            tokio::time::Instant::now(),
        )
    }
    fn register_grant_at(
        self: &Arc<Self>,
        bytes: &[u8],
        audience: EndpointId,
        peer: EndpointId,
        now: u64,
        instant: tokio::time::Instant,
    ) -> anyhow::Result<Session> {
        let mut state = self.state.lock().unwrap();
        let g = state.grants.verify(bytes, audience, peer, now, instant)?;
        let source = state.grants.source(&g).expect("verified scope");
        let id = state.next_id;
        state.next_id = id.checked_add(1).expect("session sequence exhausted");
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        state.sessions.insert(id, (peer, Some(source), cancel));
        state.grant_sessions.insert(id, g);
        Ok(Session {
            policy: self.clone(),
            id,
            source,
            cancelled,
        })
    }
    #[cfg(test)]
    pub(crate) fn sessions(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }
    pub(crate) fn register(
        self: &Arc<Self>,
        peer: EndpointId,
        fallback: Ipv4Addr,
    ) -> Option<Session> {
        let mut state = self.state.lock().unwrap();
        if state.grants.peers_denied.contains(&peer) {
            return None;
        }
        let mapping = *state.peers.get(&peer)?;
        let id = state.next_id;
        state.next_id = id.checked_add(1).expect("session sequence exhausted");
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        state.sessions.insert(id, (peer, mapping, cancel));
        Some(Session {
            policy: self.clone(),
            id,
            source: mapping.unwrap_or(fallback),
            cancelled,
        })
    }
}

pub(crate) struct Session {
    policy: Arc<Policy>,
    id: u64,
    pub(crate) source: Ipv4Addr,
    pub(crate) cancelled: tokio::sync::watch::Receiver<bool>,
}
impl Session {
    pub(crate) async fn invalidated(&self) {
        let mut cancelled = self.cancelled.clone();
        loop {
            if *cancelled.borrow() {
                return;
            }
            let expiry = {
                let state = self.policy.state.lock().unwrap();
                state
                    .grant_sessions
                    .get(&self.id)
                    .map(|g| (g.clone(), g.deadline))
            };
            let Some((g, deadline)) = expiry else {
                let _ = cancelled.changed().await;
                return;
            };
            if !crate::grants::now()
                .map(|n| g.live(n, tokio::time::Instant::now()))
                .unwrap_or(false)
            {
                return;
            }
            tokio::select! { _=cancelled.changed()=>{}, _=tokio::time::sleep_until(deadline.min(tokio::time::Instant::now()+std::time::Duration::from_secs(1)))=>{} }
        }
    }

    /// A connect future may only be polled while publication is excluded.
    /// The lock is released on every Pending; never held across await.
    pub(crate) async fn connect(
        &self,
        socket: tokio::net::TcpSocket,
        backend: std::net::SocketAddr,
        connection: usize,
    ) -> anyhow::Result<tokio::net::TcpStream> {
        let connect = socket.connect(backend);
        tokio::pin!(connect);
        let mut started = false;
        std::future::poll_fn(|cx| {
            let state = self.policy.state.lock().unwrap();
            let (peer, _, cancel) = state.sessions.get(&self.id).expect("live session");
            let live = state.grant_sessions.get(&self.id).is_none_or(|g| {
                crate::grants::now()
                    .map(|n| g.live(n, tokio::time::Instant::now()))
                    .unwrap_or(false)
            });
            if *cancel.borrow() || !live {
                return std::task::Poll::Ready(Err(anyhow::anyhow!(
                    "policy revoked before backend dial"
                )));
            }
            if !started {
                println!(
                    "backend_dial peer={peer} connection={connection} session={}",
                    self.id
                );
                started = true;
            }
            use std::future::Future;
            connect
                .as_mut()
                .poll(cx)
                .map(|result| result.map_err(Into::into))
        })
        .await
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let mut state = self.policy.state.lock().unwrap();
        state.sessions.remove(&self.id);
        state.grant_sessions.remove(&self.id);
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Usage {
    connections: usize,
    streams: usize,
}
#[derive(Debug, Default)]
struct Counts {
    total: Usage,
    peers: HashMap<EndpointId, Usage>,
}
#[derive(Debug)]
pub(crate) struct Admission {
    policy: Arc<Policy>,
    limits: Limits,
    counts: Mutex<Counts>,
}
impl Admission {
    pub(crate) fn new(policy: Arc<Policy>, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            policy,
            limits,
            counts: Mutex::new(Counts::default()),
        })
    }
    #[cfg(test)]
    pub(crate) fn usage(&self) -> (usize, usize, usize) {
        let counts = self.counts.lock().unwrap();
        (
            counts.total.connections,
            counts.total.streams,
            counts.peers.len(),
        )
    }
    pub(crate) fn connection(self: &Arc<Self>, peer: EndpointId) -> Option<Permit> {
        self.acquire(peer, false, false)
    }
    pub(crate) fn grant_connection(self: &Arc<Self>, peer: EndpointId) -> Option<Permit> {
        self.acquire(peer, false, true)
    }
    fn acquire(self: &Arc<Self>, peer: EndpointId, stream: bool, grant: bool) -> Option<Permit> {
        // Denied identities never allocate entries, even on a future caller's mistake.
        if !(if grant {
            self.policy.grant_transport(&peer)
        } else {
            self.policy.allows(&peer)
        }) {
            if !stream {
                self.policy
                    .events
                    .rejected(crate::events::ConnectionRejection::PeerDenied);
            }
            return None;
        }
        let mut counts = self.counts.lock().unwrap();
        let used = counts.peers.get(&peer).copied().unwrap_or_default();
        if stream {
            if counts.total.streams >= self.limits.streams
                || used.streams >= self.limits.peer_streams
            {
                return None;
            }
            counts.total.streams += 1;
            counts.peers.entry(peer).or_default().streams += 1;
        } else {
            let reason = if counts.total.connections >= self.limits.connections {
                Some(crate::events::ConnectionRejection::ConnectionLimit)
            } else if used.connections >= self.limits.peer_connections {
                Some(crate::events::ConnectionRejection::PeerConnectionLimit)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.policy.events.rejected(reason);
                return None;
            }
            self.policy.events.accepted();
            counts.total.connections += 1;
            counts.peers.entry(peer).or_default().connections += 1;
        }
        Some(Permit {
            admission: self.clone(),
            peer,
            stream,
            grant,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Permit {
    admission: Arc<Admission>,
    peer: EndpointId,
    stream: bool,
    grant: bool,
}
impl Permit {
    pub(crate) fn stream(&self) -> Option<Permit> {
        assert!(!self.stream);
        self.admission.acquire(self.peer, true, self.grant)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.admission.counts.lock().unwrap();
        if self.stream {
            counts.total.streams -= 1;
        } else {
            counts.total.connections -= 1;
        }
        let usage = counts
            .peers
            .get_mut(&self.peer)
            .expect("live permit has peer entry");
        if self.stream {
            usage.streams -= 1;
        } else {
            usage.connections -= 1;
        }
        if usage.connections == 0 && usage.streams == 0 {
            counts.peers.remove(&self.peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use std::time::Duration;

    #[test]
    fn policy_mapping_and_fail_closed_validation() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let fallback = "127.0.0.9".parse().unwrap();
        let policy = Policy::parse(&format!("{a} 127.0.1.17\n{b}\n"), fallback).unwrap();
        assert_eq!(
            policy.source_for(&a, fallback),
            Some("127.0.1.17".parse().unwrap())
        );
        assert_eq!(policy.source_for(&b, fallback), Some(fallback));
        assert_eq!(
            policy.source_for(&SecretKey::generate().public(), fallback),
            None
        );
        for text in [
            format!("{a}\n{a}"),
            format!("{a} 127.0.1.17\n{a} 127.0.1.18"),
            format!("{a} 127.0.1.17\n{b} 127.0.1.17"),
            format!("{a} 127.0.0.9"),
            format!("{a} 127.0.0.1"),
            format!("{a} 192.0.2.1"),
            format!("{a} ::1"),
            format!("{a} invalid"),
            format!("{a} 127.0.1.17 extra"),
            "invalid".into(),
        ] {
            let error = Policy::parse(&text, fallback).unwrap_err();
            assert!(format!("{error:#}").contains("peer policy line"));
        }
        assert!(!Policy::parse("\n", fallback).unwrap().allows(&a));
    }

    #[test]
    fn publication_cancels_only_changed_sessions_and_cannot_resurrect_them() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let fallback = "127.0.0.2".parse().unwrap();
        let first = Policy::parse(&format!("{a} 127.0.1.17\n{b} 127.0.1.18\n"), fallback).unwrap();
        let a_old = first.register(a, fallback).unwrap();
        let b_old = first.register(b, fallback).unwrap();
        let next = Policy::parse(&format!("{a} 127.0.1.19\n{b} 127.0.1.18\n"), fallback).unwrap();
        assert_eq!(first.publish(&next), 1);
        assert!(*a_old.cancelled.borrow());
        assert!(!*b_old.cancelled.borrow());
        assert_eq!(a_old.source, "127.0.1.17".parse::<Ipv4Addr>().unwrap());
        let a_new = first.register(a, fallback).unwrap();
        assert_eq!(a_new.source, "127.0.1.19".parse::<Ipv4Addr>().unwrap());
        let remove = Policy::new(vec![b]);
        first.publish(&remove);
        assert!(first.register(a, fallback).is_none());
        first.publish(&next);
        assert!(*a_old.cancelled.borrow() && *a_new.cancelled.borrow());
        drop((a_old, a_new, b_old));
        assert!(first.state.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn revoked_registered_setup_never_polls_connect_and_inflight_socket_is_dropped() {
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpSocket},
            time::timeout,
        };
        let a = SecretKey::generate().public();
        let fallback = "127.0.0.2".parse().unwrap();
        let policy = Policy::new(vec![a]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // Setup has registered but is paused before the first connect poll.
        let session = policy.register(a, fallback).unwrap();
        policy.publish(&Policy::new(vec![]));
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((fallback, 0).into()).unwrap();
        assert!(session.connect(socket, address, 1).await.is_err());
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(session);
        assert!(policy.state.lock().unwrap().sessions.is_empty());

        policy.publish(&Policy::new(vec![a]));
        let session = policy.register(a, fallback).unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((fallback, 0).into()).unwrap();
        let mut connecting = Box::pin(session.connect(socket, address, 2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(connecting.as_mut().poll(&mut cx), Poll::Pending));
        let (mut backend, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        policy.publish(&Policy::new(vec![]));
        assert!(connecting.await.is_err());
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), backend.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(session);
        assert!(policy.state.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn repeated_policy_aba_never_reauthorizes_old_setup() -> anyhow::Result<()> {
        use tokio::net::{TcpListener, TcpSocket};
        use tokio::time::{Duration, timeout};
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let fallback = "127.0.0.2".parse()?;
        let policy = Policy::new(vec![a, b]);
        let survivor = policy.register(b, fallback).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        for cycle in 0..32 {
            let old = policy.register(a, fallback).unwrap();
            assert_eq!(policy.publish(&Policy::new(vec![b])), 1);
            // No scheduler yield between remove and re-add: the old future must
            // remember revocation even when the same identity is allowed again.
            policy.publish(&Policy::new(vec![a, b]));
            let fresh = policy.register(a, fallback).unwrap();
            assert!(*old.cancelled.borrow());
            assert!(!*fresh.cancelled.borrow());
            assert!(!*survivor.cancelled.borrow());
            let socket = TcpSocket::new_v4()?;
            socket.bind((fallback, 0).into())?;
            assert!(
                old.connect(socket, listener.local_addr()?, cycle)
                    .await
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(10), listener.accept())
                    .await
                    .is_err()
            );
            drop((old, fresh));
            assert_eq!(policy.sessions(), 1);
        }
        drop(survivor);
        assert_eq!(policy.sessions(), 0);
        Ok(())
    }

    fn fixture() -> (Arc<Admission>, EndpointId, EndpointId) {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let admission = Admission::new(
            Policy::new(vec![a, b]),
            Limits {
                connections: 3,
                peer_connections: 2,
                streams: 2,
                peer_streams: 1,
                ..Limits::default()
            },
        );
        (admission, a, b)
    }
    fn empty(admission: &Admission) {
        let counts = admission.counts.lock().unwrap();
        assert_eq!(counts.total.connections, 0);
        assert_eq!(counts.total.streams, 0);
        assert!(counts.peers.is_empty());
        assert!(admission.policy.state.lock().unwrap().sessions.is_empty());
    }
    #[test]
    fn atomic_caps_denial_and_peer_map_cleanup() {
        let (admission, a, b) = fixture();
        for _ in 0..128 {
            assert!(
                admission
                    .connection(SecretKey::generate().public())
                    .is_none()
            );
        }
        empty(&admission);
        let a1 = admission.connection(a).unwrap();
        let a2 = admission.connection(a).unwrap();
        assert!(admission.connection(a).is_none());
        let a_stream = a1.stream().unwrap();
        assert!(a2.stream().is_none());
        let b1 = admission.connection(b).unwrap();
        let b_stream = b1.stream().unwrap();
        assert!(admission.connection(b).is_none()); // global cap
        drop((a_stream, b_stream, a1, a2, b1));
        empty(&admission);
        for _ in 0..128 {
            drop(admission.connection(a).unwrap());
        }
        empty(&admission);
        let counters = admission.policy.events.render_connections();
        assert!(counters.contains("connections_accepted_total 131\n"));
        assert!(counters.contains("reason=\"peer_denied\"} 128\n"));
        assert!(counters.contains("reason=\"connection_limit\"} 1\n"));
        assert!(counters.contains("reason=\"peer_connection_limit\"} 1\n"));
    }
    #[test]
    fn global_stream_cap_with_spare_connections_and_peer_capacity() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let admission = Admission::new(
            Policy::new(vec![a, b]),
            Limits {
                connections: 3,
                peer_connections: 2,
                streams: 1,
                peer_streams: 2,
                ..Limits::default()
            },
        );
        let a_conn = admission.connection(a).unwrap();
        let b_conn = admission.connection(b).unwrap();
        let a_stream = a_conn.stream().unwrap();
        assert!(b_conn.stream().is_none()); // global stream cap, not either peer cap
        drop(a_conn);
        assert_eq!(admission.usage(), (1, 1, 2)); // live stream retains A's entry
        drop(a_stream);
        assert_eq!(admission.usage(), (1, 0, 1));
        let b_stream = b_conn.stream().unwrap();
        drop((b_stream, b_conn));
        empty(&admission);
    }

    #[tokio::test]
    async fn permits_release_on_error_timeout_and_cancellation() {
        let (admission, a, _) = fixture();
        let denied = async {
            let conn = admission.connection(a).unwrap();
            let _stream = conn.stream().unwrap();
            let _session = admission
                .policy
                .register(a, "127.0.0.2".parse().unwrap())
                .unwrap();
            Err::<(), _>("denied before dial")
        }
        .await;
        assert!(denied.is_err());
        empty(&admission);
        assert!(
            tokio::time::timeout(Duration::from_millis(1), async {
                let conn = admission.connection(a).unwrap();
                let _stream = conn.stream().unwrap();
                let _session = admission
                    .policy
                    .register(a, "127.0.0.2".parse().unwrap())
                    .unwrap();
                std::future::pending::<()>().await;
            })
            .await
            .is_err()
        );
        empty(&admission);
        let cloned = admission.clone();
        let (ready, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let conn = cloned.connection(a).unwrap();
            let _stream = conn.stream().unwrap();
            let _session = cloned
                .policy
                .register(a, "127.0.0.2".parse().unwrap())
                .unwrap();
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        wait.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        empty(&admission);
    }
}

#[cfg(test)]
mod grant_tests {
    use super::*;
    use crate::grants::{now, tests::fixture};
    use tokio::{
        net::{TcpListener, TcpSocket},
        time::{Duration, timeout},
    };
    #[tokio::test]
    async fn signed_rejections_zero_dial_and_reload_registration_race() {
        let a = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let p = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let n = now().unwrap();
        let (b, text) = fixture(a, p, n - 1, n + 300, 1);
        let fallback = "127.0.0.2".parse().unwrap();
        let policy = Policy::parse(&text, fallback).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dial = |session: Session| async move {
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind((session.source, 0).into()).unwrap();
            session.connect(socket, address, 0).await
        };
        for i in [0, 8, 40, 72, 104, 120, 128, 136, 152, 215] {
            let mut bad = b;
            bad[i] ^= 1;
            if let Ok(s) = policy.register_grant(&bad, a, p) {
                let _ = dial(s).await;
                panic!("invalid grant registered");
            }
        }
        let mut wrong_signer = b;
        crate::grants::tests::resign(
            &mut wrong_signer,
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
        );
        assert!(policy.register_grant(&wrong_signer, a, p).is_err());
        let mut malformed = b;
        malformed[152..].fill(0);
        assert!(policy.register_grant(&malformed, a, p).is_err());
        let mut oversized = b.to_vec();
        oversized.push(0);
        assert!(policy.register_grant(&oversized, a, p).is_err());
        for len in [0, 1, 152, 215] {
            assert!(policy.register_grant(&b[..len], a, p).is_err());
        }
        let (expired, _) = fixture(a, p, n - 2, n, 1);
        assert!(policy.register_grant(&expired, a, p).is_err());
        assert!(policy.register_grant(&b, p, p).is_err());
        assert!(policy.register_grant(&b, a, a).is_err());
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        for time in [0, n - 2, n + 300, u64::MAX] {
            assert!(
                policy
                    .register_grant_at(&b, a, p, time, tokio::time::Instant::now())
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(5), listener.accept())
                    .await
                    .is_err()
            );
        }
        for (start, end, scope) in [
            (n, n + 3601, 1),
            (n + 1, n, 1),
            (n, n, 1),
            (u64::MAX, 0, 1),
            (n, n + 30, 9),
        ] {
            let (bad, _) = fixture(a, p, start, end, scope);
            assert!(policy.register_grant(&bad, a, p).is_err());
            assert!(
                timeout(Duration::from_millis(5), listener.accept())
                    .await
                    .is_err()
            );
        }
        let s = policy.register_grant(&b, a, p).unwrap();
        let deny = Policy::parse(&format!("{text}deny-peer {p}\n"), fallback).unwrap();
        policy.publish(&deny);
        assert!(dial(s).await.is_err());
        assert!(policy.register_grant(&b, a, p).is_err());
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        policy.publish(&Policy::parse(&text, fallback).unwrap());
        let s = policy.register_grant(&b, a, p).unwrap();
        let tcp = dial(s).await.unwrap();
        let (_, source) = listener.accept().await.unwrap();
        assert_eq!(source.ip().to_string(), "127.0.1.17");
        drop(tcp);
    }
}

#[cfg(test)]
mod grant_reload_tests {
    use super::*;
    #[tokio::test]
    async fn issuer_scope_source_and_denies_cancel_only_matching_authority() {
        let a = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let p = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let n = crate::grants::now().unwrap();
        let (b, text) = crate::grants::tests::fixture(a, p, n - 1, n + 300, 1);
        let fallback = "127.0.0.2".parse().unwrap();
        let issuer = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        for changed in [
            text.replace("127.0.1.17", "127.0.1.19"),
            text.lines()
                .filter(|l| !l.starts_with("issuer "))
                .collect::<Vec<_>>()
                .join("\n"),
            text.lines()
                .filter(|l| !l.starts_with("scope "))
                .collect::<Vec<_>>()
                .join("\n"),
            format!("{text}deny-issuer {issuer}\n"),
            format!("{text}deny-grant {}\n", "01".repeat(16)),
            format!("{text}deny-peer {p}\n"),
        ] {
            let policy = Policy::parse(&format!("{text}{p}\n"), fallback).unwrap();
            let s = policy.register_grant(&b, a, p).unwrap();
            let retained = policy.register(p, fallback).unwrap();
            let next = Policy::parse(&format!("{changed}\n{p}\n"), fallback).unwrap();
            policy.publish(&next);
            assert!(*s.cancelled.borrow());
            assert_eq!(*retained.cancelled.borrow(), changed.contains("deny-peer"));
            policy.publish(&Policy::parse(&format!("{text}{p}\n"), fallback).unwrap());
            assert!(*s.cancelled.borrow());
        }
        let policy = Policy::parse(&format!("{text}{p}\ndeny-peer {p}\n"), fallback).unwrap();
        assert!(!policy.allows(&p));
        assert!(policy.register(p, fallback).is_none());
        assert!(policy.register_grant(&b, a, p).is_err());
        for bad in [
            format!("{text}scope {} 127.0.1.17\n", "02".repeat(16)),
            format!("{text}{p} 127.0.1.17\n"),
            format!("{p} 127.0.1.17\n{text}"),
            format!("{text}issuer {issuer}\n"),
            format!("scope {} 127.0.0.2\n", "01".repeat(16)),
        ] {
            assert!(Policy::parse(&bad, fallback).is_err());
        }
    }
}
