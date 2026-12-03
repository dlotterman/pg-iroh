//! Fixed-size process-local admission counters and sampled logs; no per-peer state.
use iroh::EndpointId;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
struct Bucket {
    total: u64,
    reported: u64,
    last: Option<Instant>,
}
impl Bucket {
    fn record(&mut self, now: Instant) -> Option<(u64, u64)> {
        self.total = self.total.saturating_add(1);
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(1))
        {
            return None;
        }
        let since_report = self.total.saturating_sub(self.reported);
        self.reported = self.total;
        self.last = Some(now);
        Some((self.total, since_report))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ConnectionRejection {
    PeerDenied = 0,
    PendingHandshakeLimit = 1,
    ConnectionLimit = 2,
    PeerConnectionLimit = 3,
}

#[derive(Debug, Default)]
struct Connections {
    accepted: u64,
    rejected: [u64; 4],
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Destination {
    Backend = 0,
    Peer = 1,
}

// Fixed seconds boundaries; the only histogram label is Prometheus's `le`.
const SETUP_BUCKETS: [f64; 10] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0, 10.0, 120.0];

#[derive(Debug, Default)]
struct Setup {
    buckets: [u64; 10],
    count: u64,
    sum: f64,
}

#[derive(Debug, Default)]
pub(crate) struct Events {
    connections: Mutex<Connections>,
    setup: Mutex<Setup>,
    bytes: [AtomicU64; 2],
    denial: Mutex<Bucket>,
    pending: Mutex<Bucket>,
    ended: Mutex<Bucket>,
    reload: Mutex<Bucket>,
}
impl Events {
    // Independent counter groups; the histogram's bucket/count/sum is coherent.
    pub(crate) fn snapshot(&self) -> [u64; 19] {
        let counts = self.connections.lock().unwrap();
        let setup = self.setup.lock().unwrap();
        let mut out = [0; 19];
        out[0] = counts.accepted;
        out[1..5].copy_from_slice(&counts.rejected);
        out[5] = self.bytes[0].load(Ordering::Relaxed);
        out[6] = self.bytes[1].load(Ordering::Relaxed);
        out[7..17].copy_from_slice(&setup.buckets);
        out[17] = setup.count;
        out[18] = setup.sum.to_bits();
        out
    }

    pub(crate) fn setup_ready(&self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        let mut setup = self.setup.lock().unwrap();
        // Stop the whole observation at saturation to preserve bucket/count/sum coherence.
        if setup.count == u64::MAX {
            return;
        }
        setup.count += 1;
        setup.sum += seconds;
        for (bucket, bound) in setup.buckets.iter_mut().zip(SETUP_BUCKETS) {
            if seconds <= bound {
                *bucket += 1;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn render_setup(&self) -> String {
        use std::fmt::Write;
        // One lock covers observation and snapshot, including count and sum.
        let setup = self.setup.lock().unwrap();
        let name = "pg_iroh_server_setup_duration_seconds";
        let mut out = format!(
            "# HELP {name} Successful stream setup through backend TCP readiness; first stream includes handshake and client wait, later streams start at acceptance; excludes failed setup.\n# TYPE {name} histogram\n"
        );
        for (bound, count) in SETUP_BUCKETS.into_iter().zip(setup.buckets) {
            writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {count}").unwrap();
        }
        writeln!(
            out,
            "{name}_bucket{{le=\"+Inf\"}} {}\n{name}_count {}\n{name}_sum {}",
            setup.count, setup.count, setup.sum
        )
        .unwrap();
        out
    }

    pub(crate) fn forwarded(&self, destination: Destination, bytes: usize) {
        let _ = self.bytes[destination as usize].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |total| Some(total.saturating_add(bytes as u64)),
        );
    }
    #[cfg(test)]
    pub(crate) fn render_bytes(&self) -> String {
        let mut out = String::from(
            "# HELP pg_iroh_server_forwarded_bytes_total Bytes accepted by destination writes; not remote consumption or transport overhead.\n# TYPE pg_iroh_server_forwarded_bytes_total counter\n",
        );
        for (index, destination) in ["backend", "peer"].into_iter().enumerate() {
            use std::fmt::Write;
            writeln!(
                out,
                "pg_iroh_server_forwarded_bytes_total{{destination=\"{destination}\"}} {}",
                self.bytes[index].load(Ordering::Relaxed)
            )
            .unwrap();
        }
        out
    }

    pub(crate) fn accepted(&self) {
        let mut counts = self.connections.lock().unwrap();
        counts.accepted = counts.accepted.saturating_add(1);
    }
    pub(crate) fn rejected(&self, reason: ConnectionRejection) {
        let mut counts = self.connections.lock().unwrap();
        let count = &mut counts.rejected[reason as usize];
        *count = count.saturating_add(1);
    }
    #[cfg(test)]
    pub(crate) fn render_connections(&self) -> String {
        use std::fmt::Write;
        let counts = self.connections.lock().unwrap();
        let mut out = format!(
            "# HELP pg_iroh_server_connections_accepted_total Authenticated server connection permits granted; not backend success.\n# TYPE pg_iroh_server_connections_accepted_total counter\npg_iroh_server_connections_accepted_total {}\n# HELP pg_iroh_server_connections_rejected_total Server connection admission rejections by fixed reason; not stream or transport failures.\n# TYPE pg_iroh_server_connections_rejected_total counter\n",
            counts.accepted
        );
        for (reason, count) in [
            "peer_denied",
            "pending_handshake_limit",
            "connection_limit",
            "peer_connection_limit",
        ]
        .into_iter()
        .zip(counts.rejected)
        {
            writeln!(
                out,
                "pg_iroh_server_connections_rejected_total{{reason=\"{reason}\"}} {count}"
            )
            .unwrap();
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn denials(&self) -> u64 {
        self.denial.lock().unwrap().total
    }
    pub(crate) fn denied(&self, peer: EndpointId) {
        self.rejected(ConnectionRejection::PeerDenied);
        if let Some((total, count)) = self.denial.lock().unwrap().record(Instant::now()) {
            // The sampled authenticated ID is evidence of rejection in the hook,
            // before accept_bi/backend dial. It is not a list of every denied ID.
            println!("denied peer={peer} total={total} since_report={count}");
        }
    }
    pub(crate) fn overloaded(&self) {
        self.rejected(ConnectionRejection::PendingHandshakeLimit);
        if let Some((total, count)) = self.pending.lock().unwrap().record(Instant::now()) {
            println!("server_overload rejected={count} total={total}");
        }
    }
    pub(crate) fn reload_failed(&self, error: &anyhow::Error) {
        if let Some((total, count)) = self.reload.lock().unwrap().record(Instant::now()) {
            eprintln!(
                "policy_reload failed retained_last_valid=true error={error:#} total={total} since_report={count}"
            );
        }
    }
    pub(crate) fn ended(&self, error: &anyhow::Error) {
        if let Some((total, count)) = self.ended.lock().unwrap().record(Instant::now()) {
            eprintln!("server connection ended: {error:#}; total={total} since_report={count}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_histogram_exact_boundaries_cumulative_and_reset() {
        let events = Events::default();
        for elapsed in [
            Duration::ZERO,
            Duration::from_millis(5),
            Duration::from_millis(250),
            Duration::from_secs(121),
        ] {
            events.setup_ready(elapsed);
        }
        let setup = events.setup.lock().unwrap();
        assert_eq!(setup.buckets, [1, 2, 2, 2, 2, 2, 3, 3, 3, 3]);
        assert_eq!(setup.count, 4);
        assert_eq!(setup.sum, 121.255);
        drop(setup);
        let rendered = events.render_setup();
        assert!(rendered.contains("_bucket{le=\"+Inf\"} 4\n"));
        assert!(rendered.contains("_count 4\n"));
        assert_eq!(rendered, events.render_setup());
        assert!(Events::default().render_setup().contains("_sum 0\n"));
        events.setup.lock().unwrap().count = u64::MAX;
        let before = events.render_setup();
        events.setup_ready(Duration::from_secs(1));
        assert_eq!(before, events.render_setup());
    }

    #[test]
    fn byte_counters_saturate_and_reset() {
        let events = Events::default();
        for destination in [Destination::Backend, Destination::Peer] {
            events.bytes[destination as usize].store(u64::MAX - 2, Ordering::Relaxed);
            events.forwarded(destination, 7);
            events.forwarded(destination, 1);
            assert_eq!(
                events.bytes[destination as usize].load(Ordering::Relaxed),
                u64::MAX
            );
        }
        assert!(
            Events::default()
                .render_bytes()
                .contains("destination=\"backend\"} 0\n")
        );
        assert!(
            Events::default()
                .render_bytes()
                .contains("destination=\"peer\"} 0\n")
        );
    }

    #[test]
    fn connection_counters_saturate_without_wrapping() {
        let events = Events::default();
        {
            let mut counts = events.connections.lock().unwrap();
            counts.accepted = u64::MAX;
            counts.rejected = [u64::MAX; 4];
        }
        events.accepted();
        for reason in [
            ConnectionRejection::PeerDenied,
            ConnectionRejection::PendingHandshakeLimit,
            ConnectionRejection::ConnectionLimit,
            ConnectionRejection::PeerConnectionLimit,
        ] {
            events.rejected(reason);
        }
        let counts = events.connections.lock().unwrap();
        assert_eq!(counts.accepted, u64::MAX);
        assert_eq!(counts.rejected, [u64::MAX; 4]);
    }

    #[test]
    fn reporting_is_bounded_and_preserves_counts() {
        let mut bucket = Bucket::default();
        let now = Instant::now();
        assert_eq!(bucket.record(now), Some((1, 1)));
        for _ in 0..1000 {
            assert_eq!(bucket.record(now), None);
        }
        assert_eq!(
            bucket.record(now + Duration::from_secs(1)),
            Some((1002, 1001))
        );
        bucket.total = u64::MAX;
        assert_eq!(
            bucket.record(now + Duration::from_secs(2)),
            Some((u64::MAX, u64::MAX - 1002))
        );
        assert_eq!(
            bucket.record(now + Duration::from_secs(3)),
            Some((u64::MAX, 0))
        );
    }
}
