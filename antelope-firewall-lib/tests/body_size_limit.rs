mod common;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PORT: u16 = 3117;

async fn send_raw(request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", PORT))
        .await
        .expect("failed to connect to firewall");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("failed to write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("failed to read response");
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("missing HTTP status line");
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or("")
        .to_string();
    (status, body)
}

#[tokio::test]
async fn handles_chunked_and_fixed_length_body_limits() {
    let mut node = mockito::Server::new_async().await;
    mock_json(&mut node, "/v1/chain/get_info", "{\"ok\":true}");

    let nodes = get_node("a", &node.host_with_port(), None);
    let ratelimit = "[[ratelimit]]\nname = \"base\"\nlimit_on = \"attempt\"\nbucket_type = \"ip\"\nlimit = 1000\nwindow_duration = 60\n\n";
    start(&config_toml_parts(
        PORT,
        "round_robin",
        false,
        "max_request_body_size = 64\n",
        ratelimit,
        &nodes,
        None,
    ))
    .await;

    // 1. Empty chunked POST (matches Envoy Gateway forwarding empty HTTP/2 POSTs from cleos).
    let (status, body) = send_raw(
        "POST /v1/chain/get_info HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "empty chunked POST failed with body: {}", body);
    assert_eq!(body, "{\"ok\":true}");

    // 2. Small chunked POST within max_request_body_size.
    let (status, body) = send_raw(
        "POST /v1/chain/get_info HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "small chunked POST failed with body: {}", body);
    assert_eq!(body, "{\"ok\":true}");

    // 3. Oversized chunked POST exceeding max_request_body_size.
    let oversized = format!("{{\"pad\":\"{}\"}}", "x".repeat(80));
    let chunked_oversized = format!(
        "POST /v1/chain/get_info HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        oversized.len(),
        oversized
    );
    let (status, body) = send_raw(&chunked_oversized).await;
    assert_eq!(
        status, 413,
        "oversized chunked POST should return 413, got: {}",
        body
    );
    assert_eq!(body, "Body too big");

    // 4. Oversized Content-Length POST still fast-rejects with 413.
    let fixed_oversized = format!(
        "POST /v1/chain/get_info HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        oversized.len(),
        oversized
    );
    let (status, body) = send_raw(&fixed_oversized).await;
    assert_eq!(
        status, 413,
        "oversized Content-Length POST should return 413, got: {}",
        body
    );
    assert_eq!(body, "Body too big");
}
