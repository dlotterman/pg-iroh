//! Opt-in observation of pinned upstream relay status; no protocol or SQL changes.
use tracing::{Metadata, Subscriber};
use tracing_subscriber::{
    Layer, filter::filter_fn, fmt::MakeWriter, layer::SubscriberExt, util::SubscriberInitExt,
};

const TARGET: &str = "iroh::socket::transports::relay";

fn allowed(metadata: &Metadata<'_>) -> bool {
    let target = metadata.target();
    if target != TARGET && !target.starts_with("iroh::socket::transports::relay::") {
        return false;
    }
    // Keep the upstream active-relay URL context, never arbitrary span fields.
    if metadata.is_span() {
        return metadata.fields().iter().all(|field| field.name() == "url");
    }
    matches!(metadata.level().as_str(), "WARN" | "ERROR")
        && metadata
            .fields()
            .iter()
            .all(|field| field.name() == "message")
}

fn subscriber<W>(writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .with_filter(filter_fn(allowed)),
    )
}

pub(crate) fn init() -> anyhow::Result<()> {
    subscriber(std::io::stderr)
        .try_init()
        .map_err(|error| anyhow::anyhow!("initialize upstream relay diagnostics: {error}"))?;
    eprintln!("relay_diagnostics enabled=true target={TARGET} events=message-only-warnings");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn upstream_warning_has_time_and_relay_context_without_unrelated_secrets() {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone()), || {
            let unrelated = tracing::info_span!(target: "unrelated", "credentials", secret_key = "DO_NOT_LOG_KEY");
            let _unrelated = unrelated.enter();
            let relay = tracing::info_span!(target: "iroh::socket::transports::relay::actor", "active-relay", url = "https://relay.invalid/");
            let _relay = relay.enter();
            tracing::warn!(target: "iroh::socket::transports::relay::actor", "SYNTHETIC_RELAY_WARNING");
            tracing::error!(target: "iroh::socket::transports::relay::actor", "SYNTHETIC_RELAY_ERROR");
            tracing::info!(target: "iroh::socket::transports::relay::actor", "DO_NOT_LOG_INFO");
            tracing::warn!(target: "unrelated", secret_key = "DO_NOT_LOG_OTHER", "unrelated warning");
            tracing::warn!(target: "iroh::socket::transports::relay_secret", "DO_NOT_LOG_PREFIX");
            tracing::warn!(target: "iroh::socket::transports::relay::actor", payload = "DO_NOT_LOG_PAYLOAD", "sensitive fields");
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("SYNTHETIC_RELAY_WARNING"), "{output}");
        assert!(output.contains("SYNTHETIC_RELAY_ERROR"), "{output}");
        assert!(
            output.contains("active-relay") && output.contains("https://relay.invalid/"),
            "{output}"
        );
        assert!(!output.contains("DO_NOT_LOG"), "{output}");
        assert!(
            !output.contains("unrelated warning") && !output.contains("sensitive fields"),
            "{output}"
        );
        assert_eq!(output.lines().count(), 2, "{output}");
        assert!(
            output.lines().all(|line| line
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_digit())),
            "{output}"
        );
    }
}
