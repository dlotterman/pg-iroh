//! Count destination acceptance, including partial progress before error/cancellation.
use crate::events::{Destination, Events};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite};

struct Counted<'a, W> {
    writer: &'a mut W,
    counter: Option<(&'a Events, Destination)>,
}
impl<W: AsyncWrite + Unpin> AsyncWrite for Counted<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.writer).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && let Some((events, destination)) = self.counter
        {
            events.forwarded(destination, n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_shutdown(cx)
    }
}

pub(crate) async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    counter: Option<(&Events, Destination)>,
) -> io::Result<u64> {
    // Retain Tokio's bounded buffer, partial-write handling and backpressure.
    tokio::io::copy(reader, &mut Counted { writer, counter }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn total(events: &Events, destination: &str) -> u64 {
        events
            .render_bytes()
            .lines()
            .find_map(|line| {
                line.strip_prefix(&format!(
                    "pg_iroh_server_forwarded_bytes_total{{destination=\"{destination}\"}} "
                ))
                .map(|n| n.parse().unwrap())
            })
            .unwrap()
    }

    #[tokio::test]
    async fn asymmetric_live_partial_writes_and_cancellation() {
        let events = Events::default();
        for (direction, name, size) in [
            (Destination::Backend, "backend", 17003),
            (Destination::Peer, "peer", 29011),
        ] {
            let payload = vec![size as u8; size];
            let (mut destination, mut receiver) = tokio::io::duplex(37);
            let mut input = payload.as_slice();
            let transfer = copy(&mut input, &mut destination, Some((&events, direction)));
            let consume = async {
                let mut received = vec![0; size];
                receiver.read_exact(&mut received).await.unwrap();
                assert_eq!(received, payload);
            };
            let (sent, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(transfer, consume)
            })
            .await
            .unwrap();
            assert_eq!(sent.unwrap(), size as u64);
            assert_eq!(total(&events, name), size as u64);
        }
        // A blocked destination accepts exactly its capacity, even while copy is
        // pending. Dropping that future must neither lose nor recount progress.
        let (mut writer, _reader) = tokio::io::duplex(43);
        let payload = [9; 1000];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                copy(
                    &mut payload.as_slice(),
                    &mut writer,
                    Some((&events, Destination::Backend))
                )
            )
            .await
            .is_err()
        );
        assert_eq!(total(&events, "backend"), 17003 + 43);
        assert_eq!(total(&events, "peer"), 29011);
    }

    struct Failing {
        accepted: usize,
        limit: usize,
    }
    impl AsyncWrite for Failing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.accepted == self.limit {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = buf.len().min(7).min(self.limit - self.accepted);
            self.accepted += n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn bounded_partial_failure_counts_only_successful_writes() {
        let events = Events::default();
        for direction in [Destination::Backend, Destination::Peer] {
            let mut destination = Failing {
                accepted: 0,
                limit: 101,
            };
            let error = tokio::time::timeout(
                Duration::from_secs(1),
                copy(
                    &mut [3; 4096].as_slice(),
                    &mut destination,
                    Some((&events, direction)),
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(destination.accepted, 101);
        }
        assert_eq!(total(&events, "backend"), 101);
        assert_eq!(total(&events, "peer"), 101);
        let mut sink = tokio::io::sink();
        copy(&mut [0; 67].as_slice(), &mut sink, None)
            .await
            .unwrap();
        sink.shutdown().await.unwrap();
        assert_eq!(total(&events, "peer"), 101);
    }
}
