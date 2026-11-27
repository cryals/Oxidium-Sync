use axum::http::HeaderMap;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Thread-safe sliding-window rate limiter keyed by client IP or device ID.
pub struct RateLimiter {
    max_per_window: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn per_minute(max_per_minute: u32) -> Self {
        Self {
            max_per_window: max_per_minute,
            window: Duration::from_secs(60),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, key: &str) -> Result<(), u64> {
        if self.max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut guard = self.buckets.lock().expect("rate limiter mutex");

        // Bound memory under distributed scan traffic
        if guard.len() > 8192 {
            let window = self.window;
            guard.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let bucket = guard.entry(key.to_string()).or_default();
        while let Some(&front) = bucket.front() {
            if now.duration_since(front) >= self.window {
                bucket.pop_front();
            } else {
                break;
            }
        }

        if bucket.len() >= self.max_per_window as usize {
            let retry_after = bucket
                .front()
                .map(|&oldest| {
                    self.window
                        .saturating_sub(now.duration_since(oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(retry_after);
        }

        bucket.push_back(now);
        Ok(())
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(first) = xff.split(',').next()
            && let Some(trimmed) = clean_ip(first)
        {
            return trimmed;
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
            && let Some(trimmed) = clean_ip(xri)
        {
            return trimmed;
        }
    }
    peer_addr.ip().to_string()
}

fn clean_ip(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.parse::<std::net::IpAddr>().is_ok() {
        Some(s.to_string())
    } else {
        None
    }
}
