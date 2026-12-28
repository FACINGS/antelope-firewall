// The rate limiter keys on the configured header even though the upstream never
// receives it.

mod common;

use common::*;

const PORT: u16 = 3123;

#[tokio::test]
async fn rate_limit_keys_on_the_header_the_upstream_does_not_get() {
    let host = start_strict_upstream().await;
    // The limiter admits limit + 1 requests in the first window.
    let ratelimit = "[[ratelimit]]\nname = \"base\"\nlimit_on = \"attempt\"\nbucket_type = \"ip\"\nlimit = 1\nwindow_duration = 60\n\n";
    start(&config_toml_parts(
        PORT,
        "round_robin",
        false,
        "client_ip_header = \"x-forwarded-for\"\n",
        ratelimit,
        &get_node("a", &host, None),
        None,
    ))
    .await;

    for client_ip in ["203.0.113.7", "203.0.113.8"] {
        for expected in [200, 200, 429] {
            let response = post_as(PORT, "/v1/chain/get_info", client_ip).await;
            assert_eq!(response.status(), expected, "client {}", client_ip);
        }
    }
}
