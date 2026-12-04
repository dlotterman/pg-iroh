//! Private supervisor startup events and bounded, nonblocking binary snapshots.
use anyhow::{Result, ensure};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Clone)]
pub struct Status(std::sync::Arc<OwnedFd>);

pub struct Publisher(tokio::task::JoinHandle<()>);
impl Drop for Publisher {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Status {
    pub fn take(args: &mut Vec<String>, supervised: bool) -> Result<Option<Self>> {
        if !supervised {
            return Ok(None);
        }
        let Some(index) = args.iter().position(|arg| arg == "--status-fd") else {
            return Ok(None);
        };
        ensure!(
            args.get(index + 1).map(String::as_str) == Some("3"),
            "--status-fd must be 3"
        );
        // The supervisor reserves exactly fd 3. Reject other descriptors and
        // wrong socket kinds before taking ownership of the launch descriptor.
        let mut kind: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&kind) as libc::socklen_t;
        unsafe {
            ensure!(
                libc::getsockopt(
                    3,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&mut kind as *mut libc::c_int).cast(),
                    &mut len
                ) == 0
                    && kind == libc::SOCK_DGRAM,
                "status fd must be a datagram socket"
            );
            ensure!(
                libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) == 0,
                "cannot protect status fd across exec"
            );
        }
        args.drain(index..index + 2);
        ensure!(
            !args.iter().any(|arg| arg == "--status-fd"),
            "duplicate --status-fd"
        );
        Ok(Some(Self(std::sync::Arc::new(unsafe {
            OwnedFd::from_raw_fd(3)
        }))))
    }

    pub fn publish(
        &self,
        ep: iroh::Endpoint,
        required: bool,
        events: std::sync::Arc<crate::events::Events>,
    ) -> Publisher {
        use iroh::Watcher;
        let status = self.clone();
        Publisher(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut sequence = 0u64;
            loop {
                interval.tick().await;
                sequence = sequence.saturating_add(1);
                let mut now: libc::timespec = unsafe { std::mem::zeroed() };
                if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
                    continue;
                }
                let sample_ms = now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000;
                let open = !ep.is_closed();
                let relay_words = if open {
                    let relays = ep.home_relay_status().get();
                    let connected = relays.iter().filter(|s| s.is_connected()).count();
                    let errors = relays.iter().filter(|s| s.last_error().is_some()).count();
                    let denied = relays
                        .iter()
                        .filter(|s| s.auth_denied_reason().is_some())
                        .count();
                    [
                        u64::from(!required || !relays.is_empty()),
                        relays.len() as u64,
                        connected as u64,
                        errors as u64,
                        denied as u64,
                    ]
                } else {
                    [0; 5]
                };
                // PGIS0001 wire order matches publish_packet in src/pg_iroh.c.
                let header_words = [sequence, sample_ms, u64::from(open), u64::from(required)];
                // Fixed slices panic on any length drift instead of zero-filling.
                let mut words = [0u64; 28];
                words[..4].copy_from_slice(&header_words);
                words[4..9].copy_from_slice(&relay_words);
                words[9..].copy_from_slice(&events.snapshot());
                let mut packet = [0u8; 232];
                packet[..8].copy_from_slice(b"PGIS0001");
                for (chunk, value) in packet[8..].chunks_exact_mut(8).zip(words) {
                    chunk.copy_from_slice(&value.to_le_bytes());
                }
                unsafe {
                    libc::send(
                        status.0.as_raw_fd(),
                        packet.as_ptr().cast(),
                        packet.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    );
                }
            }
        }))
    }

    pub fn send(&self, event: u8) {
        unsafe {
            // MSG_DONTWAIT is per-call: even a wrongly blocking inherited fd
            // cannot stall startup. A closed parent never raises SIGPIPE.
            libc::send(
                self.0.as_raw_fd(),
                (&event as *const u8).cast(),
                1,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixDatagram;
    #[tokio::test]
    async fn binary_snapshot_contains_real_events_and_closed_state() {
        use crate::events::{Destination, Events};
        let (writer, reader) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let status = Status(std::sync::Arc::new(unsafe {
            OwnedFd::from_raw_fd(writer.into_raw_fd())
        }));
        let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let events = std::sync::Arc::new(Events::default());
        events.accepted();
        events.forwarded(Destination::Backend, 101);
        events.forwarded(Destination::Peer, 43);
        events.setup_ready(std::time::Duration::from_millis(5));
        let publisher = status.publish(ep.clone(), false, events);
        async fn receive(reader: &UnixDatagram) -> [u64; 28] {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let mut packet = [0u8; 233];
                loop {
                    match reader.recv(&mut packet) {
                        Ok(n) => {
                            assert_eq!(n, 232);
                            assert_eq!(&packet[..8], b"PGIS0001");
                            return std::array::from_fn(|i| {
                                u64::from_le_bytes(
                                    packet[8 + i * 8..16 + i * 8].try_into().unwrap(),
                                )
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            })
            .await
            .unwrap()
        }
        let fields = receive(&reader).await;
        assert_eq!(&fields[2..9], &[1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&fields[9..16], &[1, 0, 0, 0, 0, 101, 43]);
        assert_eq!(&fields[16..26], &[0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(fields[26], 1);
        assert_eq!(f64::from_bits(fields[27]), 0.005);
        ep.close().await;
        let closed = receive(&reader).await;
        assert!(closed[0] > fields[0] && closed[1] >= fields[1]);
        assert_eq!(&closed[2..9], &[0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&closed[9..], &fields[9..]);
        drop(publisher);
    }

    #[test]
    fn standalone_positional_filenames_are_unchanged() {
        let mut args = vec!["keygen".to_owned(), "--status-fd".to_owned()];
        let original = args.clone();
        assert!(Status::take(&mut args, false).unwrap().is_none());
        assert_eq!(args, original);
    }
    #[test]
    fn absent_or_stalled_reader_never_blocks_or_signals() {
        let (writer, reader) = UnixDatagram::pair().unwrap();
        let status = Status(std::sync::Arc::new(unsafe {
            OwnedFd::from_raw_fd(writer.into_raw_fd())
        }));
        for _ in 0..100_000 {
            status.send(b'S');
        }
        drop(reader);
        for _ in 0..100 {
            status.send(b'R');
        }
    }
    #[test]
    fn messages_are_distinct_datagrams() {
        let (writer, reader) = UnixDatagram::pair().unwrap();
        let status = Status(std::sync::Arc::new(unsafe {
            OwnedFd::from_raw_fd(writer.into_raw_fd())
        }));
        status.send(b'S');
        status.send(b'R');
        let mut message = [0; 2];
        assert_eq!(reader.recv(&mut message).unwrap(), 1);
        assert_eq!(message[0], b'S');
        assert_eq!(reader.recv(&mut message).unwrap(), 1);
        assert_eq!(message[0], b'R');
    }
}
