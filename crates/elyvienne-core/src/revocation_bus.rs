use elyvienne_common::api::RevocationEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tracing::{info, warn};

/// Distributed or local real-time revocation event bus (DIP).
pub trait RevocationBus: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn publish(&self, event: RevocationEvent);
    fn subscribe(&self) -> broadcast::Receiver<RevocationEvent>;
}

/// Single-node in-memory broadcast bus (default).
pub struct InMemoryRevocationBus {
    tx: broadcast::Sender<RevocationEvent>,
}

impl InMemoryRevocationBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }

    pub fn from_sender(tx: broadcast::Sender<RevocationEvent>) -> Self {
        Self { tx }
    }
}

impl RevocationBus for InMemoryRevocationBus {
    fn backend_name(&self) -> &'static str {
        "in-memory-broadcast"
    }

    fn publish(&self, event: RevocationEvent) {
        let _ = self.tx.send(event);
    }

    fn subscribe(&self) -> broadcast::Receiver<RevocationEvent> {
        self.tx.subscribe()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedisEnvelope {
    pub origin_node_id: String,
    pub event: RevocationEvent,
}

/// Multi-node Redis Pub/Sub revocation bus using pure-Rust RESP2 over TCP.
pub struct RedisRevocationBus {
    redis_addr: String,
    channel: String,
    local_tx: broadcast::Sender<RevocationEvent>,
}

impl RedisRevocationBus {
    pub fn new(redis_addr: impl Into<String>, channel: impl Into<String>, capacity: usize) -> Self {
        let (local_tx, _) = broadcast::channel(capacity);
        Self {
            redis_addr: redis_addr.into(),
            channel: channel.into(),
            local_tx,
        }
    }

    /// Spawns a background subscriber loop bridging Redis Pub/Sub messages into `local_tx`.
    pub fn spawn_subscriber(&self) -> tokio::task::JoinHandle<()> {
        let (sub_handle, _pub_handle) = spawn_redis_bridge(
            self.redis_addr.clone(),
            self.channel.clone(),
            uuid::Uuid::now_v7().to_string(),
            self.local_tx.clone(),
        );
        sub_handle
    }
}

impl RevocationBus for RedisRevocationBus {
    fn backend_name(&self) -> &'static str {
        "redis-pubsub"
    }

    fn publish(&self, event: RevocationEvent) {
        let _ = self.local_tx.send(event.clone());
        let addr = self.redis_addr.clone();
        let channel = self.channel.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = TcpStream::connect(&addr).await
                && let Ok(payload) = serde_json::to_string(&event)
            {
                let cmd = format_resp_publish(&channel, &payload);
                let _ = stream.write_all(&cmd).await;
            }
        });
    }

    fn subscribe(&self) -> broadcast::Receiver<RevocationEvent> {
        self.local_tx.subscribe()
    }
}

/// Spawns bi-directional Redis Pub/Sub bridge tasks for a `CoreState` broadcast channel
/// without echoing locally-originated or remotely-delivered events in loops.
pub fn spawn_redis_bridge(
    redis_addr: String,
    channel: String,
    node_id: String,
    local_tx: broadcast::Sender<RevocationEvent>,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let recent_remote: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

    let sub_addr = redis_addr.clone();
    let sub_channel = channel.clone();
    let sub_node_id = node_id.clone();
    let sub_tx = local_tx.clone();
    let sub_recent = recent_remote.clone();

    let sub_handle = tokio::spawn(async move {
        loop {
            match TcpStream::connect(&sub_addr).await {
                Ok(stream) => {
                    info!(redis = %sub_addr, channel = %sub_channel, "connected to Redis revocation Pub/Sub");
                    let (reader_half, mut writer_half) = stream.into_split();
                    let sub_cmd = format_resp_subscribe(&sub_channel);
                    if writer_half.write_all(&sub_cmd).await.is_err() {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        continue;
                    }
                    let mut reader = BufReader::new(reader_half);
                    while let Some(ev) = read_next_pubsub_event(&mut reader, &sub_node_id).await {
                        if let Ok(key) = serde_json::to_string(&ev)
                            && let Ok(mut guard) = sub_recent.lock()
                        {
                            if guard.len() > 1024 {
                                guard.clear();
                            }
                            guard.insert(key);
                        }
                        let _ = sub_tx.send(ev);
                    }
                }
                Err(e) => {
                    warn!(redis = %sub_addr, error = %e, "Redis revocation subscriber reconnecting");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    let mut rx = local_tx.subscribe();
    let pub_handle = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let Ok(key) = serde_json::to_string(&ev)
                        && let Ok(mut guard) = recent_remote.lock()
                        && guard.remove(&key)
                    {
                        continue;
                    }

                    let envelope = RedisEnvelope {
                        origin_node_id: node_id.clone(),
                        event: ev,
                    };
                    if let Ok(payload) = serde_json::to_string(&envelope)
                        && let Ok(mut stream) = TcpStream::connect(&redis_addr).await
                    {
                        let cmd = format_resp_publish(&channel, &payload);
                        let _ = stream.write_all(&cmd).await;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    (sub_handle, pub_handle)
}

pub fn format_resp_publish(channel: &str, payload: &str) -> Vec<u8> {
    format!(
        "*3\r\n$7\r\nPUBLISH\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
        channel.len(),
        channel,
        payload.len(),
        payload
    )
    .into_bytes()
}

pub fn format_resp_subscribe(channel: &str) -> Vec<u8> {
    format!(
        "*2\r\n$9\r\nSUBSCRIBE\r\n${}\r\n{}\r\n",
        channel.len(),
        channel
    )
    .into_bytes()
}

async fn read_next_pubsub_event<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    self_node_id: &str,
) -> Option<RevocationEvent> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if !trimmed.starts_with('*') {
            continue;
        }
        let count: usize = trimmed[1..].parse().ok()?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let mut item_hdr = String::new();
            reader.read_line(&mut item_hdr).await.ok()?;
            let hdr_trim = item_hdr.trim_end_matches(&['\r', '\n'][..]);
            if let Some(len_str) = hdr_trim.strip_prefix('$') {
                let len: isize = len_str.parse().ok()?;
                if len < 0 {
                    items.push(String::new());
                    continue;
                }
                let mut buf = vec![0u8; len as usize];
                reader.read_exact(&mut buf).await.ok()?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await.ok()?;
                items.push(String::from_utf8_lossy(&buf).into_owned());
            } else {
                items.push(hdr_trim.to_string());
            }
        }
        if items.len() == 3 && items[0] == "message" {
            if let Ok(env) = serde_json::from_str::<RedisEnvelope>(&items[2]) {
                if env.origin_node_id != self_node_id {
                    return Some(env.event);
                }
                continue;
            }
            if let Some(ev) = parse_resp_pubsub_array(&items) {
                return Some(ev);
            }
        }
    }
}

pub fn parse_resp_pubsub_array(items: &[String]) -> Option<RevocationEvent> {
    if items.len() == 3 && items[0] == "message" {
        serde_json::from_str::<RevocationEvent>(&items[2]).ok()
    } else {
        None
    }
}
