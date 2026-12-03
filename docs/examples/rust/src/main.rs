//! Run SQL on PostgreSQL over Iroh with tokio-postgres.
//!
//! tokio-postgres accepts any async stream, so the PostgreSQL session runs
//! directly inside an Iroh stream: no local socket, listener, or bridge.

use std::{env, fs, str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey,
    endpoint::{RecvStream, SendStream, presets},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use tokio::io::Join;
use tokio_postgres::{
    Config,
    config::{ChannelBinding, Host, SslMode},
    tls::MakeTlsConnect,
};
use tokio_postgres_rustls::MakeRustlsConnect;

const ALPN: &[u8] = b"pg-iroh/1";

/// One Iroh bi-stream, read and written as a single byte stream.
type IrohStream = Join<RecvStream, SendStream>;

#[tokio::main]
async fn main() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), run())
        .await
        .context("timed out after 30 seconds")?
}

async fn run() -> Result<()> {
    // Our Iroh identity, and the server we expect to reach.
    let key = fs::read(var("IROH_KEY_FILE")?)?;
    let key =
        SecretKey::try_from(key.as_slice()).map_err(|_| anyhow!("key must be 32 raw bytes"))?;
    let server = EndpointAddr::new(EndpointId::from_str(&var("IROH_SERVER_ID")?)?)
        .with_relay_url(RelayUrl::from_str(&var("IROH_SERVER_RELAY")?)?);

    // PostgreSQL settings. TLS and channel binding are required; rustls checks
    // the certificate against the CA file and the `host` in PG_IROH_CONNINFO.
    let mut config = Config::from_str(&var("PG_IROH_CONNINFO")?)?;
    config
        .ssl_mode(SslMode::Require)
        .channel_binding(ChannelBinding::Require);
    if let Ok(password) = env::var("PGPASSWORD") {
        config.password(password);
    }
    let [Host::Tcp(host)] = config.get_hosts() else {
        bail!("PG_IROH_CONNINFO needs one host=, the server certificate's hostname");
    };
    let mut tls = MakeRustlsConnect::new(tls_config(&var("PG_IROH_CA_FILE")?)?);
    let tls = MakeTlsConnect::<IrohStream>::make_tls_connect(&mut tls, host)?;

    // Open an Iroh stream to the server and run the PostgreSQL session inside it.
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Default)
        .bind()
        .await?;
    let connection = endpoint.connect(server, ALPN).await?;
    let (send, recv) = connection.open_bi().await?;
    let (client, session) = config.connect_raw(tokio::io::join(recv, send), tls).await?;
    let session = tokio::spawn(session);

    let row = client
        .query_one(
            "SELECT $1::text AS message, current_user",
            &[&"Hello over Iroh"],
        )
        .await?;
    let (message, user): (String, String) = (row.get(0), row.get(1));
    println!("({message:?}, {user:?})");

    drop(client); // ends the PostgreSQL session
    session.await??;
    endpoint.close().await;
    Ok(())
}

fn tls_config(ca_file: &str) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_file)? {
        roots.add(cert?)?;
    }
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn var(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("set {name}"))
}
