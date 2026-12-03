//! Disposable native Iroh reduction; no PostgreSQL, TCP bridge, or replay.
//! Loss mode requires the owned-namespace watchdog runner.
use anyhow::{Result, ensure};
use iroh::{
    Endpoint, RelayMode,
    endpoint::{Connection, QuicTransportConfig, presets},
};
use std::{
    net::SocketAddrV4,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const ALPN: &[u8] = b"pg-iroh/1";
const NONCE: u64 = 0x30_20261203;

async fn endpoint(port: u16) -> Result<Endpoint> {
    // Match the helper's transport settings; retain Iroh path defaults.
    endpoint_mode(port, false, false).await
}

async fn endpoint_mode(port: u16, relay: bool, relay_only: bool) -> Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(8u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(262144u32.into())
        .receive_window(262144u32.into())
        .send_window(262144)
        .keep_alive_interval(Duration::from_secs(1))
        .max_idle_timeout(Some(Duration::from_secs(10).try_into()?))
        .build();
    let mut builder = Endpoint::builder(presets::Minimal)
        .transport_config(transport)
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports();
    if !relay_only {
        builder = builder.bind_addr(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port))?;
    }
    let mode = if relay {
        RelayMode::Custom(
            ["https://iroh-relay.us-east-1.datumconnect.net/".parse::<iroh::RelayUrl>()?]
                .into_iter()
                .collect(),
        )
    } else {
        RelayMode::Disabled
    };
    Ok(builder.relay_mode(mode).proxy_from_env().bind().await?)
}

fn observe(start: Instant, role: &str, conn: &Connection) {
    println!(
        "sample us={} role={} connection={} remote={} close={:?}",
        start.elapsed().as_micros(),
        role,
        conn.stable_id(),
        conn.remote_id(),
        conn.close_reason()
    );
    // Enumerate every API-visible open path, not only the selected path.
    // This API does not expose candidate validation state or exact PTO deadlines.
    for path in conn.paths().iter() {
        println!(
            "path role={} id={:?} selected={} remote={:?} rtt={:?}",
            role,
            path.id(),
            path.is_selected(),
            path.remote_addr(),
            conn.rtt(path.id())
        );
        println!(
            "path_stats role={} id={:?} local={:?} stats={:?}",
            role,
            path.id(),
            path.local_addr(),
            path.stats()
        );
    }
    println!("stats role={} {:?}", role, conn.stats());
}

async fn baseline() -> Result<()> {
    let start = Instant::now();
    let server = endpoint(7432).await?;
    let client = endpoint(0).await?;
    println!(
        "config mode=direct-no-loss alpn=pg-iroh/1 idle_ms=10000 keepalive_ms=1000 path_defaults=unchanged server={} client={}",
        server.id(),
        client.id()
    );
    let (outgoing, incoming) = tokio::join!(client.connect(server.addr(), ALPN), async {
        server.accept().await.expect("endpoint open").await
    });
    let outgoing = outgoing?;
    let incoming = incoming?;
    ensure!(outgoing.remote_id() == server.id() && incoming.remote_id() == client.id());
    let connection_id = outgoing.stable_id();
    observe(start, "client", &outgoing);
    observe(start, "server", &incoming);
    let server_task = tokio::spawn(async move {
        let (mut send, mut recv) = incoming.accept_bi().await?;
        for seq in 0..3u64 {
            let mut frame = [0u8; 16];
            recv.read_exact(&mut frame).await?;
            ensure!(frame[..8] == NONCE.to_be_bytes() && frame[8..] == seq.to_be_bytes());
            println!(
                "received role=server connection={} stream={:?} nonce={} seq={}",
                incoming.stable_id(),
                recv.id(),
                NONCE,
                seq
            );
            send.write_all(&frame).await?;
        }
        send.finish()?;
        let mut eof = [0u8; 1];
        ensure!(
            recv.read(&mut eof).await?.is_none(),
            "unexpected extra request"
        );
        observe(start, "server-final", &incoming);
        Ok::<_, anyhow::Error>(incoming)
    });
    let (mut send, mut recv) = outgoing.open_bi().await?;
    let stream_id = send.id();
    for seq in 0..3u64 {
        let mut frame = [0u8; 16];
        frame[..8].copy_from_slice(&NONCE.to_be_bytes());
        frame[8..].copy_from_slice(&seq.to_be_bytes());
        println!(
            "sent us={} role=client connection={} stream={:?} nonce={} seq={}",
            start.elapsed().as_micros(),
            connection_id,
            stream_id,
            NONCE,
            seq
        );
        send.write_all(&frame).await?; // Once only. QUIC owns retransmission.
        let mut reply = [0u8; 16];
        recv.read_exact(&mut reply).await?;
        ensure!(reply == frame && outgoing.stable_id() == connection_id);
        println!(
            "reply us={} connection={} stream={:?} nonce={} seq={}",
            start.elapsed().as_micros(),
            connection_id,
            recv.id(),
            NONCE,
            seq
        );
    }
    send.finish()?;
    let mut eof = [0u8; 1];
    ensure!(recv.read(&mut eof).await?.is_none());
    let incoming = server_task.await??;
    observe(start, "client-final", &outgoing);
    ensure!(
        outgoing
            .paths()
            .iter()
            .any(|p| p.is_selected() && !p.remote_addr().is_relay())
    );
    outgoing.close(0u32.into(), b"baseline complete");
    drop(incoming);
    client.close().await;
    server.close().await;
    println!(
        "result baseline=pass requests=3 replay=false impairment=false fresh_relay=not-tested"
    );
    Ok(())
}

async fn serve_one(start: Instant, conn: Connection, count: u64) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    for seq in 0..count {
        let mut frame = [0u8; 16];
        let read = recv.read_exact(&mut frame).await;
        println!(
            "server_read us={} connection={} stream={:?} expected_seq={} result={:?}",
            start.elapsed().as_micros(),
            conn.stable_id(),
            recv.id(),
            seq,
            read
        );
        read?;
        println!(
            "server_frame nonce={} seq={}",
            u64::from_be_bytes(frame[..8].try_into()?),
            u64::from_be_bytes(frame[8..].try_into()?)
        );
        send.write_all(&frame).await?;
    }
    Ok(())
}

async fn loss() -> Result<()> {
    let start = Instant::now();
    let server = endpoint_mode(7432, true, false).await?;
    let client = endpoint_mode(0, true, false).await?;
    println!(
        "config mode=mixed-loss idle_ms=10000 keepalive_ms=1000 path_defaults=unchanged server={} client={}",
        server.id(),
        client.id()
    );
    let addr = server
        .addr()
        .with_relay_url("https://iroh-relay.us-east-1.datumconnect.net/".parse()?);
    println!("original_address {:?}", addr);
    let (outgoing, incoming) = tokio::join!(client.connect(addr, ALPN), async {
        server.accept().await.expect("open").await
    });
    let outgoing = outgoing?;
    let incoming = incoming?;
    let server_conn = incoming.clone();
    tokio::spawn(async move {
        println!(
            "original_server_result {:?}",
            serve_one(start, server_conn, 2).await
        );
    });
    let (mut send, mut recv) = outgoing.open_bi().await?;
    let frame0 = [0u8; 16];
    send.write_all(&frame0).await?;
    let mut reply = [0u8; 16];
    recv.read_exact(&mut reply).await?;
    ensure!(reply == frame0);
    for _ in 0..100 {
        if outgoing
            .paths()
            .iter()
            .any(|p| p.is_selected() && p.is_ip())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ensure!(
        outgoing
            .paths()
            .iter()
            .any(|p| p.is_selected() && p.is_ip()),
        "no established direct"
    );
    observe(start, "original-client-pre", &outgoing);
    observe(start, "original-server-pre", &incoming);
    println!(
        "ready connection={} stream={:?}",
        outgoing.stable_id(),
        send.id()
    );
    std::fs::write("/evidence/native-ready", b"ready")?;
    while !std::path::Path::new("/evidence/drop-ready").exists() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let loss_start = Instant::now();
    let frame = [NONCE.to_be_bytes(), 1u64.to_be_bytes()].concat();
    println!(
        "request us={} connection={} stream={:?} nonce={} seq=1 attempt=1",
        start.elapsed().as_micros(),
        outgoing.stable_id(),
        send.id(),
        NONCE
    );
    send.write_all(&frame).await?;
    let observed_client = outgoing.clone();
    let original = tokio::spawn(async move {
        let result = recv.read_exact(&mut reply).await;
        println!(
            "original_result us={} connection={} stream={:?} result={:?} exact={}",
            start.elapsed().as_micros(),
            outgoing.stable_id(),
            recv.id(),
            result,
            result.is_ok() && reply.as_slice() == frame
        );
    });
    // Fresh endpoint/connection/request, relay-only, never a replay of seq=1.
    let fresh_server = server.clone();
    let fresh = tokio::spawn(async move {
        let operation = async {
            let fresh_client = endpoint_mode(0, true, true).await?;
            let addr = iroh::EndpointAddr::new(fresh_server.id())
                .with_relay_url("https://iroh-relay.us-east-1.datumconnect.net/".parse()?);
            let (c, s) = tokio::join!(fresh_client.connect(addr, ALPN), async {
                fresh_server.accept().await.expect("open").await
            });
            let c = c?;
            let s = s?;
            observe(start, "fresh-client", &c);
            observe(start, "fresh-server", &s);
            ensure!(c.paths().iter().any(|p| p.is_selected() && p.is_relay()));
            let task = tokio::spawn(serve_one(start, s.clone(), 1));
            let (mut tx, mut rx) = c.open_bi().await?;
            let frame = [NONCE.to_be_bytes(), 2u64.to_be_bytes()].concat();
            println!(
                "fresh_request us={} connection={} stream={:?} nonce={} seq=2 attempt=1",
                start.elapsed().as_micros(),
                c.stable_id(),
                tx.id(),
                NONCE
            );
            tx.write_all(&frame).await?;
            let mut response = [0u8; 16];
            rx.read_exact(&mut response).await?;
            ensure!(response.as_slice() == frame);
            task.await??;
            println!(
                "fresh_reply us={} connection={} stream={:?} exact=true",
                start.elapsed().as_micros(),
                c.stable_id(),
                rx.id()
            );
            observe(start, "fresh-client-final", &c);
            // Keep endpoints alive through the observation; no teardown confound.
            tokio::time::sleep(Duration::from_secs(32)).await;
            Ok::<_, anyhow::Error>(())
        };
        println!("fresh_result {:?}", operation.await);
    });
    // Snapshot every open path at each half second. Trace retains transitions/timers.
    while loss_start.elapsed() < Duration::from_secs(30) {
        observe(start, "original-server", &incoming);
        observe(start, "original-client", &observed_client);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!(
        "observation_end us={} original_task_finished={} fresh_task_finished={} replay=false",
        start.elapsed().as_micros(),
        original.is_finished(),
        fresh.is_finished()
    );
    original.abort();
    fresh.abort();
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--loss") {
        #[cfg(feature = "relay-diagnostics")]
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init();
        timeout(Duration::from_secs(60), loss()).await??;
    } else {
        ensure!(std::env::args().len() == 1);
        timeout(Duration::from_secs(20), baseline()).await??;
    }
    Ok(())
}
