#![allow(dead_code)]

// Shared helpers for the upstream-affinity integration tests. Each test binary
// builds one firewall, because `from_config` registers process-wide Prometheus
// counters and a second registration of the same counter name fails.

use antelope_firewall_lib::config::{from_config, Config};
use chrono::Utc;
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn};
use reqwest::Client;
use std::{convert::Infallible, time::Duration};

// A config with an empty push list, one rate limiter, and the caller's get nodes.
pub fn config_toml(
    port: u16,
    mode: &str,
    healthcheck: bool,
    limit: u64,
    get_nodes: &str,
) -> String {
    let ratelimit = format!(
        "[[ratelimit]]\nname = \"base\"\nlimit_on = \"attempt\"\nbucket_type = \"ip\"\nlimit = {}\nwindow_duration = 60\n\n",
        limit
    );
    config_toml_parts(port, mode, healthcheck, "", &ratelimit, get_nodes, None)
}

// The same config with each block supplied by the caller. `root_extra` carries
// root keys, which toml requires before any table header.
pub fn config_toml_parts(
    port: u16,
    mode: &str,
    healthcheck: bool,
    root_extra: &str,
    ratelimit: &str,
    get_nodes: &str,
    push_nodes: Option<&str>,
) -> String {
    let healthcheck_block = if healthcheck {
        "[healthcheck]\ninterval = 2\ngrace_period = 600\n\n"
    } else {
        ""
    };
    let push_key = match push_nodes {
        Some(_) => String::new(),
        None => "push_nodes = []\n".to_string(),
    };
    format!(
        "routing_mode = \"{}\"\naddress = \"127.0.0.1:{}\"\n{}{}\n{}{}{}{}",
        mode,
        port,
        push_key,
        root_extra,
        healthcheck_block,
        ratelimit,
        get_nodes,
        push_nodes.unwrap_or("")
    )
}

pub fn push_node(name: &str, host: &str, pinnable: Option<bool>) -> String {
    let pinnable_line = match pinnable {
        Some(value) => format!("pinnable = {}\n", value),
        None => String::new(),
    };
    format!(
        "[[push_nodes]]\nname = \"{}\"\nurl = \"http://{}/\"\n{}\n",
        name, host, pinnable_line
    )
}

pub fn get_node(name: &str, host: &str, pinnable: Option<bool>) -> String {
    get_node_with_weight(name, host, pinnable, None)
}

pub fn get_node_with_weight(
    name: &str,
    host: &str,
    pinnable: Option<bool>,
    weight: Option<u64>,
) -> String {
    let pinnable_line = match pinnable {
        Some(value) => format!("pinnable = {}\n", value),
        None => String::new(),
    };
    let weight_line = match weight {
        Some(value) => format!("weight = {}\n", value),
        None => String::new(),
    };
    format!(
        "[[get_nodes]]\nname = \"{}\"\nurl = \"http://{}/\"\n{}{}\n",
        name, host, pinnable_line, weight_line
    )
}

pub async fn start(config_text: &str) {
    let config = toml::from_str::<Config>(config_text).expect("test config contains an error");
    let firewall = from_config(config)
        .await
        .expect("test config unable to build");
    tokio::spawn(async move {
        let _ = firewall.build().run().await;
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
}

// Answer the health checker with a head time inside the grace period.
pub fn mock_healthy_get_info(server: &mut mockito::Server) {
    let body = format!(
        "{{\"head_block_time\":\"{}\"}}",
        Utc::now().format("%Y-%m-%dT%H:%M:%S.%f")
    );
    server
        .mock("POST", "/v1/chain/get_info")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create();
}

pub fn mock_json(server: &mut mockito::Server, path: &str, body: &str) {
    server
        .mock("POST", path)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create();
}

pub async fn post(port: u16, path_and_query: &str) -> reqwest::Response {
    post_body(port, path_and_query, "{}").await
}

pub async fn post_body(port: u16, path_and_query: &str, body: &str) -> reqwest::Response {
    Client::new()
        .post(format!("http://127.0.0.1:{}{}", port, path_and_query))
        .body(body.to_string())
        .send()
        .await
        .expect("error sending request to the firewall")
}

// Send as a client the firewall reads from the forwarded header, which the
// caller's config names in client_ip_header.
pub async fn post_as(port: u16, path_and_query: &str, client_ip: &str) -> reqwest::Response {
    Client::new()
        .post(format!("http://127.0.0.1:{}{}", port, path_and_query))
        .header("x-forwarded-for", client_ip)
        .body("{}")
        .send()
        .await
        .expect("error sending request to the firewall")
}

pub fn upstream_header(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-antelope-upstream")
        .map(|value| value.to_str().expect("header not text").to_string())
}

pub fn expose_header(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("access-control-expose-headers")
        .map(|value| value.to_str().expect("header not text").to_string())
}

// Every header the firewall removes whatever the config says. A request that
// came through a reverse proxy carries some of them.
pub const PROXY_HEADERS: [(&str, &str); 17] = [
    ("cf-connecting-ip", "203.0.113.7"),
    ("cf-connecting-ipv6", "2001:db8::7"),
    ("cf-pseudo-ipv4", "203.0.113.7"),
    ("cf-ray", "0000000000000000-AAA"),
    ("cf-ipcountry", "XX"),
    ("cf-visitor", "{\"scheme\":\"https\"}"),
    ("cf-worker", "example.com"),
    ("true-client-ip", "203.0.113.7"),
    ("x-forwarded-for", "203.0.113.7"),
    ("x-forwarded-host", "example.com"),
    ("x-forwarded-proto", "https"),
    ("x-real-ip", "203.0.113.7"),
    ("x-client-ip", "203.0.113.7"),
    ("x-cluster-client-ip", "203.0.113.7"),
    ("x-original-forwarded-for", "203.0.113.7"),
    ("forwarded", "for=203.0.113.7"),
    ("x-envoy-external-address", "203.0.113.7"),
];

// A header no fixed list can know, named by client_ip_header in the tests.
pub const CONFIGURED_HEADER: &str = "x-example-client";

// An upstream that answers 403 to a request with a proxy header or the
// configured header, as a node behind a CDN does. Returns its host and port.
pub async fn start_strict_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("unable to bind the upstream");
    let host = listener.local_addr().expect("no address").to_string();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept failed");
            tokio::spawn(http1::Builder::new().serve_connection(stream, service_fn(strict_answer)));
        }
    });
    host
}

async fn strict_answer(
    request: hyper::Request<hyper::body::Incoming>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let headers = request.headers();
    let refused: Vec<&str> = PROXY_HEADERS
        .iter()
        .map(|(name, _)| *name)
        .chain([CONFIGURED_HEADER])
        .filter(|name| headers.contains_key(*name))
        .collect();
    let kept = headers.get("x-example-kept").and_then(|v| v.to_str().ok());
    let body = serde_json::json!({ "refused": refused, "kept": kept }).to_string();
    let status = if refused.is_empty() { 200 } else { 403 };
    Ok(hyper::Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(body)))
        .expect("invalid response"))
}

// Send each header on its own, then all of them together, and expect the strict
// upstream to accept every request and to see the unrelated header.
pub async fn assert_proxy_headers_removed(port: u16, path: &str) {
    let mut cases: Vec<Vec<(&str, &str)>> = PROXY_HEADERS.iter().map(|h| vec![*h]).collect();
    cases.push(vec![(CONFIGURED_HEADER, "203.0.113.7")]);
    cases.push(cases.concat());

    for case in cases {
        let mut request = Client::new()
            .post(format!("http://127.0.0.1:{}{}", port, path))
            .header("x-example-kept", "yes")
            .body("{}");
        for (name, value) in &case {
            // Two values, because a proxy chain can repeat a header.
            request = request.header(*name, *value).header(*name, *value);
        }
        let response = request.send().await.expect("error sending request");
        let status = response.status();
        let body = response.text().await.expect("no body");
        assert_eq!(status, 200, "sent {:?}, upstream answered {}", case, body);
        assert_eq!(body, "{\"kept\":\"yes\",\"refused\":[]}");
    }
}
