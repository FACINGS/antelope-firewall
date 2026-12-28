// A read reaches the upstream without the client address and proxy headers.

mod common;

use common::*;

const PORT: u16 = 3121;

#[tokio::test]
async fn read_request_drops_proxy_headers() {
    let host = start_strict_upstream().await;
    start(&config_toml_parts(
        PORT,
        "round_robin",
        false,
        "client_ip_header = \"X-Example-Client\"\n",
        "ratelimit = []\n",
        &get_node("a", &host, None),
        None,
    ))
    .await;

    assert_proxy_headers_removed(PORT, "/v1/chain/get_info").await;
}
