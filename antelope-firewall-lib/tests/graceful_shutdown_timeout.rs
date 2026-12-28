mod common;

use antelope_firewall_lib::config::{from_config, Config};
use common::*;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const PORT: u16 = 3132;

// A request that outlives the drain timeout does not hold the shutdown open.
#[tokio::test]
async fn shutdown_stops_waiting_at_the_drain_timeout() {
    // An upstream that reads the request and never answers.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = listener.local_addr().expect("upstream address").to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            held.push(stream);
        }
    });

    let config = toml::from_str::<Config>(&config_toml(
        PORT,
        "round_robin",
        false,
        1000,
        &get_node("a", &upstream, None),
    ))
    .expect("test config contains an error");
    let firewall = from_config(config)
        .await
        .expect("test config unable to build")
        .build();

    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        firewall
            .run_until(
                async {
                    let _ = stopped.await;
                },
                Duration::from_secs(1),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let _stuck = tokio::spawn(post(PORT, "/v1/chain/get_info"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    stop.send(()).expect("server stopped early");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server ignored its drain timeout")
        .expect("server task panicked")
        .expect("server returned an error");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(3),
        "the server returned after {:?}, not at its 1 s drain timeout",
        elapsed
    );
}
