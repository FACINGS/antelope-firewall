// A push reaches the upstream without the client address and proxy headers.

mod common;

use common::*;

const PORT: u16 = 3122;

#[tokio::test]
async fn push_request_drops_proxy_headers() {
    let host = start_strict_upstream().await;
    start(&config_toml_parts(
        PORT,
        "round_robin",
        false,
        "client_ip_header = \"X-Example-Client\"\nget_nodes = []\n",
        "ratelimit = []\n",
        "",
        Some(&push_node("a", &host, None)),
    ))
    .await;

    assert_proxy_headers_removed(PORT, "/v1/chain/push_transaction").await;
}
