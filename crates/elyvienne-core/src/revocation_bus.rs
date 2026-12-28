use elyvienne_common::api::RevocationEvent;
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
        let addr = self.redis_addr.clone();
        let channel = self.channel.clone();
        let tx = self.local_tx.clone();

        tokio::spawn(async move {
            loop {
                match TcpStream::connect(&addr).await {
                    Ok(stream) => {
                        info!(redis = %addr, channel = %channel, "connected to Redis revocation Pub/Sub");
                        let (reader_half, mut writer_half) = stream.into_split();
                        let sub_cmd = format_resp_subscribe(&channel);
                        if writer_half.write_all(&sub_cmd).await.is_err() {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            continue;
                        }
                        let mut reader = BufReader::new(reader_half);
                        while let Some(ev) = read_next_pubsub_event(&mut reader).await {
                            let _ = tx.send(ev);
                        }
                    }
                    Err(e) => {
                        warn!(redis = %addr, error = %e, "Redis revocation subscriber reconnecting");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        })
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
        if let Some(ev) = parse_resp_pubsub_array(&items) {
            return Some(ev);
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
