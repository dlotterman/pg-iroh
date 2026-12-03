
#[cfg(test)]
mod issue32_baseline {
    use super::*;
    use iroh::endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks};
    #[derive(Debug)]
    struct StallOnePeer { peer: EndpointId, entered: Arc<tokio::sync::Notify> }
    impl EndpointHooks for StallOnePeer {
        async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
            if conn.remote_id() == self.peer {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            AfterHandshakeOutcome::Accept
        }
    }
    #[tokio::test]
    async fn prior_global_exhaustion_with_one_stalled_accept() -> Result<()> {
        let client = || async { Endpoint::builder(presets::Minimal).clear_ip_transports()
            .bind_addr(loopback("127.0.0.1:0")?)?.relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()]).bind().await.map_err(anyhow::Error::from) };
        let a = client().await?;
        let b = client().await?;
        let entered = Arc::new(tokio::sync::Notify::new());
        let server = Endpoint::builder(presets::Minimal).clear_ip_transports()
            .bind_addr(loopback("127.0.0.1:0")?)?.relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()])
            .hooks(StallOnePeer { peer: a.id(), entered: entered.clone() }).bind().await?;
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let addr = match backend.local_addr()? { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        let serving = tokio::spawn(serve(server.clone(), vec![b.id()], addr,
            source("127.0.0.2")?, Limits { connections: 1, setup: Duration::from_secs(5), ..Limits::default() }));
        let stalled = a.connect(server.addr(), ALPN).await?;
        timeout(Duration::from_secs(3), entered.notified()).await?;
        let result = timeout(Duration::from_secs(2), b.connect(server.addr(), ALPN)).await?;
        let error = result.expect_err("baseline unexpectedly admitted B");
        let diagnostic = format!("{error:#}");
        println!("baseline B rejection: {diagnostic}");
        ensure!(diagnostic.to_lowercase().contains("refused"), "expected capacity refusal: {diagnostic}");
        assert!(timeout(Duration::from_millis(50), backend.accept()).await.is_err());
        println!("REPRODUCED fe177ef: one stalled Incoming::accept holds max_connections=1; allowed B refused before 5s setup deadline; zero backend dials. Test hook stalls completion after TLS, not a wire-level flood.");
        serving.abort();
        let _ = serving.await;
        // Baseline detaches its child, so close endpoint explicitly for cleanup.
        server.close().await;
        let _ = timeout(Duration::from_secs(3), stalled.closed()).await?;
        a.close().await;
        b.close().await;
        Ok(())
    }
}
