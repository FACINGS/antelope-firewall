use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};
use reqwest::Url;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::sync::RwLock;

use log::{error as err, info};

// Covers the connection, the headers and the body of one check.
const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug)]
pub struct HealthChecker {
    nodes: Vec<Url>,
    duration: Duration,
    grace_period: Duration,
    healthy_map: RwLock<HashMap<Url, bool>>,
}

use crate::api_responses::GetInfoReponse;
use crate::NodeEntry;

impl HealthChecker {
    pub async fn start(nodes: Vec<Url>, duration: Duration, grace_period: Duration) -> Arc<Self> {
        let checker = Arc::new(HealthChecker {
            nodes,
            duration,
            grace_period,
            healthy_map: RwLock::new(HashMap::new()),
        });

        {
            let mut healthy_map_guard = checker.healthy_map.write().await;
            for node_url in &checker.nodes {
                healthy_map_guard.insert(node_url.clone(), true);
            }
        }

        let client = reqwest::Client::builder()
            .timeout(CHECK_TIMEOUT)
            .build()
            .expect("the health check client has a valid configuration");
        // Each node has its own task, so a slow node cannot delay the check of another one.
        for node_url in checker.nodes.clone() {
            let checker = Arc::clone(&checker);
            let client = client.clone();
            tokio::task::spawn(async move {
                let get_info_url = format!("{}v1/chain/get_info", node_url);
                loop {
                    let node_res = client.post(get_info_url.clone()).send().await;
                    // Reads the body before the lock, because every request waits for the lock.
                    let result = categorize_response_healthy(node_res, grace_period).await;
                    checker
                        .healthy_map
                        .write()
                        .await
                        .insert(node_url.clone(), result.is_ok());
                    match result {
                        Ok(_) => info!("Healthcheck on node at {} succeeded", get_info_url),
                        Err(e) => err!(
                            "Healthcheck on node at {} failed with error: {}",
                            get_info_url,
                            e
                        ),
                    }
                    tokio::time::sleep(checker.duration.to_std().unwrap()).await;
                }
            });
        }
        checker
    }

    // Report the health of one node. Reads the same map the filter reads.
    pub async fn is_healthy(&self, url: &Url) -> bool {
        *self.healthy_map.read().await.get(url).unwrap_or(&false)
    }

    pub async fn filter_healthy_urls(self: &Self, nodes: HashSet<NodeEntry>) -> HashSet<NodeEntry> {
        let healthy_map = self.healthy_map.read().await;
        nodes
            .into_iter()
            .filter(|node| *healthy_map.get(&node.url).unwrap_or(&false))
            .collect()
    }
}

async fn categorize_response_healthy(
    node_response: Result<reqwest::Response, reqwest::Error>,
    healthy_after: chrono::Duration,
) -> Result<(), String> {
    match node_response.and_then(|r| r.error_for_status()) {
        Ok(res) => {
            let body = res
                .json::<GetInfoReponse>()
                .await
                .map_err(|e| e.to_string())?;
            let healthy_after = Utc::now() - healthy_after;
            let parsed_datetime = Utc.from_utc_datetime(
                &NaiveDateTime::parse_from_str(&body.head_block_time, "%Y-%m-%dT%H:%M:%S.%f")
                    .map_err(|e| format!("error while parsing datetime: {}", e.to_string()))?,
            );
            if parsed_datetime >= healthy_after {
                Ok(())
            } else {
                Err(format!(
                    "Parsed head_block_time of {}, which was older than healthy time of {}",
                    parsed_datetime, healthy_after
                ))
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn entry(url: Url, weight: u64) -> NodeEntry {
        NodeEntry {
            url,
            weight,
            name: "node".into(),
            pinnable: true,
        }
    }

    // Polls in real time, because the answers of the test nodes come from real sockets.
    async fn wait_for_health(checker: &HealthChecker, url: &Url, healthy: bool) {
        let limit = CHECK_TIMEOUT + std::time::Duration::from_secs(5);
        tokio::time::timeout(limit, async {
            while checker.is_healthy(url).await != healthy {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the node did not reach the expected health in time");
    }

    #[tokio::test]
    async fn parses_response() {
        let mut server = mockito::Server::new_async().await;
        let url = healthy_node(&mut server).await;
        let checker = HealthChecker::start(
            vec![url.clone()],
            Duration::milliseconds(100),
            Duration::seconds(5),
        )
        .await;
        checker.healthy_map.write().await.insert(url.clone(), false);

        wait_for_health(&checker, &url, true).await;
        let result = checker
            .filter_healthy_urls(HashSet::from([entry(url, 4)]))
            .await;
        assert_eq!(result.len(), 1);
    }

    #[tokio::test]
    async fn removes_before_grace_period() {
        let old_time = chrono::Utc::now()
            .checked_sub_signed(Duration::seconds(3))
            .expect("Invalid time");

        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                "{{\"head_block_time\":\"{}\"}}",
                old_time.format("%Y-%m-%dT%H:%M:%S.%f")
            ))
            .create();

        let url = Url::parse(format!("http://{}/", server.host_with_port()).as_str())
            .expect("Invalid url");

        let healthchecker = HealthChecker::start(
            Vec::from([url.clone()]),
            Duration::seconds(5),
            Duration::seconds(1),
        )
        .await;

        for _ in 0..1000 {
            let result = healthchecker
                .filter_healthy_urls(HashSet::from([entry(url.clone(), 4)]))
                .await;
            if result.len() == 0 {
                return;
            } else if result.len() == 1 {
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            } else {
                panic!("Unexpected number of results");
            }
        }
        panic!("Never removed item");
    }

    #[tokio::test]
    async fn removes_invalid_json() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("abc")
            .create();

        let url = Url::parse(format!("http://{}/", server.host_with_port()).as_str())
            .expect("Invalid url");

        let healthchecker = HealthChecker::start(
            Vec::from([url.clone()]),
            Duration::seconds(5),
            Duration::seconds(1),
        )
        .await;

        for _ in 0..1000 {
            let result = healthchecker
                .filter_healthy_urls(HashSet::from([entry(url.clone(), 4)]))
                .await;
            if result.len() == 0 {
                return;
            } else if result.len() == 1 {
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            } else {
                panic!("Unexpected number of results");
            }
        }
        panic!("Never removed item");
    }

    #[tokio::test]
    async fn removes_bad_format() {
        let old_time = chrono::Utc::now()
            .checked_sub_signed(Duration::milliseconds(500))
            .expect("Invalid time");
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                "{{\"head_block_time\":\"{}\"}}",
                old_time.format("%Y-%m-%dBADFORMAT%H:%M:%S.%f")
            ))
            .create();

        let url = Url::parse(format!("http://{}/", server.host_with_port()).as_str())
            .expect("Invalid url");

        let healthchecker = HealthChecker::start(
            Vec::from([url.clone()]),
            Duration::seconds(5),
            Duration::seconds(1),
        )
        .await;

        for _ in 0..1000 {
            let result = healthchecker
                .filter_healthy_urls(HashSet::from([entry(url.clone(), 4)]))
                .await;
            if result.len() == 0 {
                return;
            } else if result.len() == 1 {
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            } else {
                panic!("Unexpected number of results");
            }
        }
        panic!("Never removed item");
    }

    #[tokio::test]
    async fn only_removes_invalid() {
        let old_time_one = chrono::Utc::now()
            .checked_sub_signed(Duration::milliseconds(0))
            .expect("Invalid time");
        let old_time_two = chrono::Utc::now()
            .checked_sub_signed(Duration::milliseconds(5000))
            .expect("Invalid time");

        let mut server_one = mockito::Server::new_async().await;
        server_one
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                "{{\"head_block_time\":\"{}\"}}",
                old_time_one.format("%Y-%m-%dT%H:%M:%S.%f")
            ))
            .create();
        let mut server_two = mockito::Server::new_async().await;
        server_two
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                "{{\"head_block_time\":\"{}\"}}",
                old_time_two.format("%Y-%m-%dT%H:%M:%S.%f")
            ))
            .create();

        let url_one = Url::parse(format!("http://{}/", server_one.host_with_port()).as_str())
            .expect("Invalid url");
        let url_two = Url::parse(format!("http://{}/", server_two.host_with_port()).as_str())
            .expect("Invalid url");

        let healthchecker = HealthChecker::start(
            Vec::from([url_one.clone(), url_two.clone()]),
            Duration::seconds(5),
            Duration::seconds(1),
        )
        .await;

        for _ in 0..1000 {
            let result = healthchecker
                .filter_healthy_urls(HashSet::from([
                    entry(url_one.clone(), 4),
                    entry(url_two.clone(), 1),
                ]))
                .await;
            if result.len() == 1 {
                return;
            } else if result.len() == 2 {
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            } else {
                println!("{:?}", healthchecker);
                panic!("Unexpected number of results");
            }
        }
        panic!("Never removed item");
    }

    // Accepts connections, sends the given bytes, and keeps each connection open.
    async fn stalled_node(sent: &'static [u8]) -> Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut socket, sent)
                    .await
                    .unwrap();
                open.push(socket);
            }
        });
        url
    }

    async fn healthy_node(server: &mut mockito::ServerGuard) -> Url {
        server
            .mock("POST", "/v1/chain/get_info")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(|_| {
                format!(
                    "{{\"head_block_time\":\"{}\"}}",
                    Utc::now().format("%Y-%m-%dT%H:%M:%S.%f")
                )
                .into()
            })
            .create_async()
            .await;
        Url::parse(&format!("http://{}/", server.host_with_port())).unwrap()
    }

    #[tokio::test]
    async fn a_node_that_never_answers_becomes_unhealthy() {
        let silent = stalled_node(b"").await;
        let checker = HealthChecker::start(
            vec![silent.clone()],
            Duration::seconds(1),
            Duration::seconds(5),
        )
        .await;

        wait_for_health(&checker, &silent, false).await;
    }

    #[tokio::test]
    async fn a_stalled_node_delays_no_other_check_and_no_request() {
        let stalled = stalled_node(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{").await;
        let mut server = mockito::Server::new_async().await;
        let recovered = healthy_node(&mut server).await;
        let checker = HealthChecker::start(
            vec![stalled, recovered.clone()],
            Duration::milliseconds(100),
            Duration::seconds(5),
        )
        .await;
        checker
            .healthy_map
            .write()
            .await
            .insert(recovered.clone(), false);

        let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !checker.is_healthy(&recovered).await {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(result.is_ok());
    }
}
