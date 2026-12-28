mod common;

use antelope_firewall_lib::config::{from_config, Config};
use common::*;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const PORT: u16 = 3131;

// An upstream that reads one request per connection and answers after `delay`.
async fn slow_upstream(delay: Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let address = listener.local_addr().expect("upstream address").to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                tokio::time::sleep(delay).await;
                let body = "{\"ok\":true}";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    address
}

// Read one HTTP/1.1 response with a content-length body and leave the
// connection open.
async fn read_one_response(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.expect("read response");
        assert!(read > 0, "connection closed before the response ended");
        data.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&data).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .expect("response has no content-length");
            if body.len() >= length {
                return text;
            }
        }
    }
}

// One test function, because each test binary can build only one firewall.
#[tokio::test]
async fn shutdown_drains_in_flight_requests_and_stops_accepting() {
    let upstream = slow_upstream(Duration::from_millis(1500)).await;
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
                Duration::from_secs(5),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    // A keep-alive connection that served one request and now sits idle, as
    // a proxy's pooled upstream connection does.
    let mut idle = TcpStream::connect(("127.0.0.1", PORT))
        .await
        .expect("connect");
    idle.write_all(
        b"POST /v1/chain/get_info HTTP/1.1\r\nhost: firewall\r\ncontent-length: 2\r\n\r\n{}",
    )
    .await
    .expect("write keep-alive request");
    let first = read_one_response(&mut idle).await;
    assert!(
        first.starts_with("HTTP/1.1 200"),
        "keep-alive request failed: {first}"
    );

    let in_flight = tokio::spawn(post(PORT, "/v1/chain/get_info"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    stop.send(()).expect("server stopped early");
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(
        TcpStream::connect(("127.0.0.1", PORT)).await.is_err(),
        "the listener still accepts after the shutdown signal"
    );

    // The idle connection closes at once, long before the 5 s drain timeout.
    let mut buffer = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(1), idle.read(&mut buffer))
        .await
        .expect("the idle keep-alive connection stayed open after the shutdown signal");
    assert_eq!(read.expect("read error on the idle connection"), 0);

    let response = in_flight.await.expect("request task panicked");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.expect("no body"), "{\"ok\":true}");

    server
        .await
        .expect("server task panicked")
        .expect("server returned an error");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "the server waited {:?}, past the drained connection",
        elapsed
    );
}
