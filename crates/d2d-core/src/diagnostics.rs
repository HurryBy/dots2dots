//! Bounded connection metadata only. No configuration/passwords, tokens, keys or
//! application payloads are accepted by this collector.
use d2d_protocol::control::DebugEvent;
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub struct Log {
    events: VecDeque<DebugEvent>,
    next: u64,
}
pub type Shared = Arc<Mutex<Log>>;
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl Log {
    pub fn record(&mut self, kind: &str, detail: Value) {
        if serde_json::to_vec(&detail).is_ok_and(|v| v.len() > 8000) {
            if let Some(peers) = detail.get("peers").and_then(Value::as_array) {
                let mut summary = detail.clone();
                summary["peers"] = serde_json::json!([]);
                self.record(kind, summary);
                for peer in peers {
                    self.record("peer_detail", peer.clone());
                }
            } else {
                self.record(
                    "event_size_limited",
                    serde_json::json!({"kind":kind,"reason":"exceeded 8000 bytes"}),
                );
            }
            return;
        }
        self.next += 1;
        self.events.push_back(DebugEvent {
            seq: self.next,
            at_ms: now_ms(),
            kind: kind.into(),
            detail,
        });
        while self.events.len() > 4096 {
            self.events.pop_front();
        }
    }
    pub fn batch(&self, after: u64) -> Vec<DebugEvent> {
        let mut result = Vec::new();
        let mut bytes = 0;
        for event in self.events.iter().filter(|e| e.seq > after) {
            let len = serde_json::to_vec(event).map(|v| v.len()).unwrap_or(0);
            if bytes + len > 10000 || result.len() >= 48 {
                break;
            }
            bytes += len;
            result.push(event.clone());
        }
        result
    }
    pub fn export(&self) -> Value {
        serde_json::json!({"events":self.events,"retained_limit":4096,"last_sequence":self.next})
    }
}

#[derive(Default)]
pub struct RoomLog {
    next: u64,
    events: VecDeque<Value>,
}
impl RoomLog {
    pub fn record(&mut self, node: &str, kind: &str, detail: Value) {
        self.next += 1;
        self.events.push_back(serde_json::json!({"id":self.next,"server_ms":now_ms(),"node":node,"kind":kind,"detail":redact(detail,0)}));
        while self.events.len() > 8192 {
            self.events.pop_front();
        }
    }
    pub fn page(&self, cursor: u64) -> (Vec<Value>, Option<u64>) {
        let mut events = Vec::new();
        let mut bytes = 0;
        let mut next = None;
        for event in self
            .events
            .iter()
            .filter(|e| e["id"].as_u64().unwrap_or(0) > cursor)
        {
            let len = serde_json::to_vec(event).map(|v| v.len()).unwrap_or(0);
            if bytes + len > 48000 || events.len() >= 100 {
                next = events.last().and_then(|v: &Value| v["id"].as_u64());
                break;
            }
            bytes += len;
            events.push(event.clone());
        }
        (events, next)
    }
}
fn redact(value: Value, depth: usize) -> Value {
    if depth > 8 {
        return Value::Null;
    }
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(key, _)| {
                    let k = key.to_ascii_lowercase();
                    ![
                        "password",
                        "credential",
                        "token",
                        "secret",
                        "private_key",
                        "public_key",
                        "proof",
                        "ciphertext",
                        "payload",
                    ]
                    .iter()
                    .any(|x| k.contains(x))
                })
                .map(|(k, v)| (k, redact(v, depth + 1)))
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .take(128)
                .map(|v| redact(v, depth + 1))
                .collect(),
        ),
        other => other,
    }
}
