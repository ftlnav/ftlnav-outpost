//! In-memory, non-blocking, zero-restart live proxy flow capture for Outpost.
//!
//! Architectural invariants (ADR-0010 / 008D):
//! - Strictly in-memory bounded ring buffer (`<= 500` events / `<= 512 KiB`): NEVER writes to
//!   `telemetry.sqlite` or disk logs.
//! - Non-blocking pipe drain: proxy core stdout/stderr pipes are continuously drained; when
//!   `capturing == false` (`off` mode or idle `on_demand`), drained lines are discarded without
//!   parsing or locking so proxy throughput is never impacted.
//! - Zero core restart: switching `off` / `on_demand` / `always_on` or touching/stopping a lease
//!   flips an atomic flag and never restarts Hysteria2 or Xray processes.
//! - Server-side lease watchdog: in `on_demand` mode, once Console stops heartbeating, capture
//!   automatically extinguishes after `grace_secs` (default `300s`, clamped `60..=1800s`) and
//!   optionally clears the in-memory ring buffer (`clear_on_idle`).
//! - Honest scope: captures proxy traffic traversing this Outpost (`PROXY`); client-local
//!   `DIRECT` and `REJECT` decisions never reach Outpost (`includes_direct_traffic = false`).

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ftlnav_ops::local_admin_v2::{
    DEFAULT_LIVE_FLOW_BUFFER_EVENTS, DEFAULT_LIVE_FLOW_GRACE_SECS, LiveFlowAuthOnline,
    LiveFlowCapabilities, LiveFlowEvent, LiveFlowMode, LiveFlowQueryParams, LiveFlowSnapshot,
    MAX_LIVE_FLOW_BUFFER_BYTES, MAX_LIVE_FLOW_GRACE_SECS, MIN_LIVE_FLOW_GRACE_SECS,
    sanitize_message,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use uuid::Uuid;

const CLIENT_ORIGIN_TTL_SECS: i64 = 1_200;
const MAX_CLIENT_ORIGINS: usize = 64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ObservedClientOrigin {
    pub region_key: String,
    pub label: String,
    pub country_code: String,
    pub country_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    pub lat: f64,
    pub lon: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    pub source: String,
    pub endpoint_id: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<String>,
    pub active_connections: u32,
    pub last_seen_ts: i64,
}

fn now_unix_secs() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn utc_now_string() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn utc_after_secs(secs: u64) -> String {
    let dt = OffsetDateTime::now_utc() + time::Duration::seconds(secs as i64);
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn clamp_grace_secs(raw: u64) -> u64 {
    raw.clamp(MIN_LIVE_FLOW_GRACE_SECS, MAX_LIVE_FLOW_GRACE_SECS)
}

#[derive(Debug)]
struct Inner {
    mode: LiveFlowMode,
    grace_secs: u64,
    clear_on_idle: bool,
    lease_until: Option<Instant>,
    lease_expires_at: Option<String>,
    next_seq: u64,
    dropped_events: u64,
    total_bytes: usize,
    max_events: usize,
    max_bytes: usize,
    events: VecDeque<LiveFlowEvent>,
    online_by_auth: Vec<LiveFlowAuthOnline>,
    client_origins: BTreeMap<String, ObservedClientOrigin>,
}

pub struct LiveFlowHub {
    capturing: AtomicBool,
    geoip: Option<Arc<crate::geoip::GeoIpResolver>>,
    inner: Mutex<Inner>,
}

impl LiveFlowHub {
    #[cfg(test)]
    pub fn new(mode: LiveFlowMode, grace_secs: u64, clear_on_idle: bool) -> Arc<Self> {
        Self::create(mode, grace_secs, clear_on_idle, None)
    }

    pub fn with_geoip(
        mode: LiveFlowMode,
        grace_secs: u64,
        clear_on_idle: bool,
        geoip: Arc<crate::geoip::GeoIpResolver>,
    ) -> Arc<Self> {
        Self::create(mode, grace_secs, clear_on_idle, Some(geoip))
    }

    fn create(
        mode: LiveFlowMode,
        grace_secs: u64,
        clear_on_idle: bool,
        geoip: Option<Arc<crate::geoip::GeoIpResolver>>,
    ) -> Arc<Self> {
        let capturing = matches!(mode, LiveFlowMode::AlwaysOn);
        Arc::new(Self {
            capturing: AtomicBool::new(capturing),
            geoip,
            inner: Mutex::new(Inner {
                mode,
                grace_secs: clamp_grace_secs(grace_secs),
                clear_on_idle,
                lease_until: None,
                lease_expires_at: None,
                next_seq: 1,
                dropped_events: 0,
                total_bytes: 0,
                max_events: DEFAULT_LIVE_FLOW_BUFFER_EVENTS,
                max_bytes: MAX_LIVE_FLOW_BUFFER_BYTES,
                events: VecDeque::new(),
                online_by_auth: Vec::new(),
                client_origins: BTreeMap::new(),
            }),
        })
    }

    pub fn geoip(&self) -> Option<&Arc<crate::geoip::GeoIpResolver>> {
        self.geoip.as_ref()
    }

    pub fn capabilities_with_geo(&self) -> LiveFlowCapabilities {
        let mut caps = Self::capabilities();
        caps.geoip_mmdb_loaded = self.geoip.as_ref().is_some_and(|g| g.mmdb_loaded());
        caps
    }

    pub fn capabilities() -> LiveFlowCapabilities {
        LiveFlowCapabilities {
            api_version: 1,
            supported: true,
            modes: vec!["off".into(), "on_demand".into(), "always_on".into()],
            max_buffer_events: DEFAULT_LIVE_FLOW_BUFFER_EVENTS,
            max_buffer_bytes: MAX_LIVE_FLOW_BUFFER_BYTES,
            default_grace_secs: DEFAULT_LIVE_FLOW_GRACE_SECS,
            min_grace_secs: MIN_LIVE_FLOW_GRACE_SECS,
            max_grace_secs: MAX_LIVE_FLOW_GRACE_SECS,
            protocols: vec!["hysteria2".into(), "vless_reality".into()],
            in_memory_only: true,
            includes_direct_traffic: false,
            geoip_mmdb_loaded: false,
        }
    }

    #[inline]
    pub fn is_capturing(&self) -> bool {
        self.capturing.load(Ordering::Relaxed)
    }

    pub fn configure(
        &self,
        mode: LiveFlowMode,
        grace_secs: Option<u64>,
        clear_on_idle: Option<bool>,
    ) -> LiveFlowSnapshot {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.mode = mode;
        if let Some(secs) = grace_secs {
            g.grace_secs = clamp_grace_secs(secs);
        }
        if let Some(clear) = clear_on_idle {
            g.clear_on_idle = clear;
        }
        match mode {
            LiveFlowMode::Off => {
                g.lease_until = None;
                g.lease_expires_at = None;
                g.events.clear();
                g.total_bytes = 0;
                self.capturing.store(false, Ordering::Release);
            }
            LiveFlowMode::AlwaysOn => {
                g.lease_until = None;
                g.lease_expires_at = None;
                self.capturing.store(true, Ordering::Release);
            }
            LiveFlowMode::OnDemand => {
                let active = g
                    .lease_until
                    .is_some_and(|deadline| Instant::now() < deadline);
                if !active {
                    g.lease_until = None;
                    g.lease_expires_at = None;
                    if g.clear_on_idle {
                        g.events.clear();
                        g.total_bytes = 0;
                    }
                }
                self.capturing.store(active, Ordering::Release);
            }
        }
        self.build_snapshot(&g, &LiveFlowQueryParams::default())
    }

    pub fn touch_lease(&self, ttl_secs: Option<u64>) -> LiveFlowSnapshot {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        if g.mode == LiveFlowMode::OnDemand {
            let ttl = ttl_secs
                .map(|s| s.clamp(1, MAX_LIVE_FLOW_GRACE_SECS))
                .unwrap_or(g.grace_secs);
            g.lease_until = Some(Instant::now() + Duration::from_secs(ttl));
            g.lease_expires_at = Some(utc_after_secs(ttl));
            self.capturing.store(true, Ordering::Release);
        }
        self.build_snapshot(&g, &LiveFlowQueryParams::default())
    }

    pub fn stop_lease(&self, clear: bool) -> LiveFlowSnapshot {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.lease_until = None;
        g.lease_expires_at = None;
        if g.mode == LiveFlowMode::OnDemand {
            self.capturing.store(false, Ordering::Release);
        }
        if clear || (g.mode == LiveFlowMode::OnDemand && g.clear_on_idle) {
            g.events.clear();
            g.total_bytes = 0;
        }
        self.build_snapshot(&g, &LiveFlowQueryParams::default())
    }

    pub fn clear(&self) -> LiveFlowSnapshot {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.events.clear();
        g.total_bytes = 0;
        if let Some(geo) = &self.geoip {
            geo.clear_cache();
        }
        self.build_snapshot(&g, &LiveFlowQueryParams::default())
    }

    /// Expire an `on_demand` lease if past deadline. Returns `true` if a lease just expired.
    pub fn expire_if_needed(&self) -> bool {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        if g.mode == LiveFlowMode::OnDemand
            && let Some(deadline) = g.lease_until
            && Instant::now() >= deadline
        {
            g.lease_until = None;
            g.lease_expires_at = None;
            self.capturing.store(false, Ordering::Release);
            if g.clear_on_idle {
                g.events.clear();
                g.total_bytes = 0;
            }
            return true;
        }
        false
    }

    pub fn update_online(&self, endpoint_id: &str, protocol: &str, entries: Vec<(String, u64)>) {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.online_by_auth
            .retain(|item| !(item.endpoint_id == endpoint_id && item.protocol == protocol));
        for (authorization_id, online_count) in entries {
            if online_count > 0 {
                g.online_by_auth.push(LiveFlowAuthOnline {
                    authorization_id,
                    protocol: protocol.to_owned(),
                    endpoint_id: endpoint_id.to_owned(),
                    online_count,
                });
            }
        }
    }

    pub fn online_by_auth(&self) -> Vec<LiveFlowAuthOnline> {
        let g = self.inner.lock().expect("live flow mutex poisoned");
        g.online_by_auth.clone()
    }

    /// Resolves a connecting proxy client peer IP strictly in memory into city-level coordinates
    /// and IANA timezone, discarding the raw client IP immediately (never persisted to disk).
    pub fn observe_client_peer(
        &self,
        client_ip: IpAddr,
        endpoint_id: &str,
        protocol: &str,
        authorization_id: Option<&str>,
        now_ts: i64,
    ) {
        let Some(geo_resolver) = &self.geoip else {
            return;
        };
        let Some(geo) = geo_resolver.lookup_ip_info(client_ip) else {
            return;
        };
        let region_key = format!("{}:{}", geo.country_code, geo.city.as_deref().unwrap_or(""));
        let map_key = format!(
            "{region_key}|{}|{endpoint_id}|{protocol}",
            authorization_id.unwrap_or("")
        );
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.client_origins
            .retain(|_, item| now_ts.saturating_sub(item.last_seen_ts) <= CLIENT_ORIGIN_TTL_SECS);
        if let Some(existing) = g.client_origins.get_mut(&map_key) {
            existing.last_seen_ts = now_ts;
            existing.active_connections = existing.active_connections.saturating_add(1).min(9_999);
            return;
        }
        if g.client_origins.len() >= MAX_CLIENT_ORIGINS
            && let Some(oldest_key) = g
                .client_origins
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ts)
                .map(|(k, _)| k.clone())
        {
            g.client_origins.remove(&oldest_key);
        }
        let label = geo.label();
        g.client_origins.insert(
            map_key,
            ObservedClientOrigin {
                region_key,
                label,
                country_code: geo.country_code,
                country_name: geo.country_name,
                city: geo.city,
                lat: geo.lat,
                lon: geo.lon,
                time_zone: geo.time_zone,
                source: geo.source,
                endpoint_id: endpoint_id.to_owned(),
                protocol: protocol.to_owned(),
                authorization_id: authorization_id.map(ToOwned::to_owned),
                active_connections: 1,
                last_seen_ts: now_ts,
            },
        );
    }

    pub fn active_client_origins(&self, now_ts: i64) -> Vec<ObservedClientOrigin> {
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        g.client_origins
            .retain(|_, item| now_ts.saturating_sub(item.last_seen_ts) <= CLIENT_ORIGIN_TTL_SECS);
        g.client_origins.values().cloned().collect()
    }

    /// Scans Linux `/proc/net/tcp` and `/proc/net/tcp6` for ESTABLISHED (`01`) client sockets
    /// connected to Outpost's configured proxy `bind` ports and geolocates peer IPs in memory.
    pub fn scan_proc_net_established_peers(
        &self,
        bind_ports: &[(u16, String, &'static str)],
        now_ts: i64,
    ) {
        if bind_ports.is_empty() || self.geoip.is_none() {
            return;
        }
        for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let _sl = cols.next();
                let Some(local_hex) = cols.next() else {
                    continue;
                };
                let Some(rem_hex) = cols.next() else {
                    continue;
                };
                let Some(st_hex) = cols.next() else {
                    continue;
                };
                if st_hex != "01" {
                    continue;
                }
                let Some((_, local_port)) = parse_proc_net_addr(local_hex, is_v6) else {
                    continue;
                };
                let Some((_, ep_id, proto)) = bind_ports.iter().find(|(p, _, _)| *p == local_port)
                else {
                    continue;
                };
                let Some((rem_ip, _)) = parse_proc_net_addr(rem_hex, is_v6) else {
                    continue;
                };
                self.observe_client_peer(rem_ip, ep_id, proto, None, now_ts);
            }
        }
    }

    pub fn record(&self, mut event: LiveFlowEvent) {
        if !self.is_capturing() {
            return;
        }
        let mut g = self.inner.lock().expect("live flow mutex poisoned");
        if g.mode == LiveFlowMode::OnDemand
            && g.lease_until
                .is_none_or(|deadline| Instant::now() >= deadline)
        {
            g.lease_until = None;
            g.lease_expires_at = None;
            self.capturing.store(false, Ordering::Release);
            if g.clear_on_idle {
                g.events.clear();
                g.total_bytes = 0;
            }
            return;
        }
        if g.mode == LiveFlowMode::Off {
            self.capturing.store(false, Ordering::Release);
            return;
        }
        event.seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        let est = estimate_event_bytes(&event);
        g.events.push_back(event);
        g.total_bytes = g.total_bytes.saturating_add(est);
        while g.events.len() > g.max_events || g.total_bytes > g.max_bytes {
            if let Some(old) = g.events.pop_front() {
                g.total_bytes = g.total_bytes.saturating_sub(estimate_event_bytes(&old));
                g.dropped_events = g.dropped_events.saturating_add(1);
            } else {
                break;
            }
        }
    }

    pub fn snapshot(&self, query: &LiveFlowQueryParams) -> LiveFlowSnapshot {
        self.expire_if_needed();
        let g = self.inner.lock().expect("live flow mutex poisoned");
        self.build_snapshot(&g, query)
    }

    fn build_snapshot(&self, g: &Inner, query: &LiveFlowQueryParams) -> LiveFlowSnapshot {
        let limit = query.limit.unwrap_or(200).clamp(1, g.max_events);
        let since = query.since_seq.unwrap_or(0);
        let needle = query
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let proto_f = query
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let ep_f = query
            .endpoint_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let auth_f = query
            .authorization_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let net_f = query
            .network
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");

        let mut items: Vec<LiveFlowEvent> = g
            .events
            .iter()
            .rev()
            .filter(|ev| ev.seq > since)
            .filter(|ev| proto_f.is_none_or(|p| ev.protocol.eq_ignore_ascii_case(p)))
            .filter(|ev| ep_f.is_none_or(|e| ev.endpoint_id == e))
            .filter(|ev| auth_f.is_none_or(|a| ev.authorization_id.as_deref() == Some(a)))
            .filter(|ev| net_f.is_none_or(|n| ev.network.eq_ignore_ascii_case(n)))
            .filter(|ev| {
                needle.as_deref().is_none_or(|q| {
                    ev.target_host.to_ascii_lowercase().contains(q)
                        || ev.target_port.to_string().contains(q)
                        || ev
                            .authorization_id
                            .as_deref()
                            .is_some_and(|a| a.to_ascii_lowercase().contains(q))
                })
            })
            .take(limit)
            .cloned()
            .collect();
        items.reverse();

        let lease_remaining_secs = g.lease_until.and_then(|deadline| {
            let now = Instant::now();
            (deadline > now).then(|| (deadline - now).as_secs())
        });

        LiveFlowSnapshot {
            mode: g.mode,
            capturing: self.is_capturing(),
            grace_secs: g.grace_secs,
            clear_on_idle: g.clear_on_idle,
            lease_expires_at: g.lease_expires_at.clone(),
            lease_remaining_secs,
            latest_seq: g.next_seq.saturating_sub(1),
            dropped_events: g.dropped_events,
            buffered_events: g.events.len(),
            max_buffer_events: g.max_events,
            includes_direct_traffic: false,
            online_by_auth: g.online_by_auth.clone(),
            items,
        }
    }
}

fn estimate_event_bytes(ev: &LiveFlowEvent) -> usize {
    128 + ev.observed_at.len()
        + ev.endpoint_id.len()
        + ev.protocol.len()
        + ev.network.len()
        + ev.target_host.len()
        + ev.authorization_id.as_ref().map_or(0, String::len)
        + ev.status.len()
        + ev.detail.as_ref().map_or(0, String::len)
}

pub fn spawn_core_pipe_drain<R>(
    reader: R,
    hub: Arc<LiveFlowHub>,
    endpoint_id: Uuid,
    protocol: &'static str,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let ep = endpoint_id.to_string();
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            // Privacy-preserving client origin geolocation: extracts ONLY client peer IP + auth UUID
            // (never touches destination `reqAddr` when live flow capture is off/idle) and discards raw IP.
            if hub.geoip().is_some()
                && let Some((client_ip, auth_id)) = extract_client_peer_only(&line, protocol)
            {
                hub.observe_client_peer(
                    client_ip,
                    &ep,
                    protocol,
                    auth_id.as_deref(),
                    now_unix_secs(),
                );
            }
            // Fast path: zero destination parsing / zero ring buffer lock when capture is off or idle.
            if !hub.is_capturing() {
                continue;
            }
            let parsed = match protocol {
                "hysteria2" => parse_hysteria_line(&line, &ep),
                "vless_reality" => parse_xray_line(&line, &ep),
                _ => None,
            };
            if let Some(mut ev) = parsed {
                if let Some(geo) = hub.geoip() {
                    ev.target_geo = geo.resolve_target(&ev.target_host, ev.target_port).await;
                }
                hub.record(ev);
            }
        }
    })
}

fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim().trim_matches('"');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    let (host, port_part) = trimmed.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok()?;
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn valid_auth_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    Uuid::parse_str(trimmed).ok().map(|u| u.to_string())
}

fn parse_proc_net_addr(hex_addr: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let octets = raw.to_ne_bytes();
        let le = u32::from_le_bytes(octets);
        return Some((IpAddr::V4(Ipv4Addr::from(le.to_be_bytes())), port));
    }
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let slice = &ip_hex[word * 8..(word + 1) * 8];
        let w = u32::from_str_radix(slice, 16).ok()?;
        bytes[word * 4..(word + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some((IpAddr::V4(v4), port));
    }
    Some((IpAddr::V6(v6), port))
}

/// Extracts ONLY the connecting client peer `(IpAddr, Option<auth_uuid>)` from a Hysteria2 or Xray
/// stdout line without inspecting or retaining visited target hosts.
pub fn extract_client_peer_only(line: &str, protocol: &str) -> Option<(IpAddr, Option<String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match protocol {
        "hysteria2" => {
            let addr_idx = trimmed.find("\"addr\"")?;
            let after = trimmed[addr_idx + 6..].split_once(':')?.1.trim_start();
            let token = after.strip_prefix('"')?.split('"').next()?;
            let (host, _) = split_host_port(token)?;
            let ip = host.parse::<IpAddr>().ok()?;
            let auth_id = trimmed.find("\"id\"").and_then(|idx| {
                let rhs = trimmed[idx + 4..].split_once(':')?.1.trim_start();
                let id_tok = rhs.strip_prefix('"')?.split('"').next()?;
                valid_auth_id(id_tok)
            });
            Some((ip, auth_id))
        }
        "vless_reality" => {
            let (_, after_from) = trimmed.split_once(" from ")?;
            let first = after_from.split_whitespace().next()?;
            let raw_addr = first
                .strip_prefix("tcp:")
                .or_else(|| first.strip_prefix("udp:"))
                .unwrap_or(first);
            let (host, _) = split_host_port(raw_addr)?;
            let ip = host.parse::<IpAddr>().ok()?;
            let auth_id = trimmed
                .split_once("email:")
                .and_then(|(_, rhs)| rhs.split_whitespace().next())
                .and_then(valid_auth_id);
            Some((ip, auth_id))
        }
        _ => None,
    }
}

/// Parse Hysteria2 structured JSON (or plain fallback) connection event lines.
pub fn parse_hysteria_line(line: &str, endpoint_id: &str) -> Option<LiveFlowEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let msg = val.get("msg").and_then(|v| v.as_str()).unwrap_or("");
        let msg_low = msg.to_ascii_lowercase();
        let network = if msg_low.contains("tcp") {
            "tcp"
        } else if msg_low.contains("udp") {
            "udp"
        } else {
            return None;
        };
        if !(msg_low.contains("request") || msg_low.contains("error") || msg_low.contains("closed"))
        {
            return None;
        }
        let req_addr = val
            .get("reqAddr")
            .or_else(|| val.get("req_addr"))
            .and_then(|v| v.as_str())?;
        let (host, port) = split_host_port(req_addr)?;
        let auth_id = val
            .get("id")
            .and_then(|v| v.as_str())
            .and_then(valid_auth_id);
        let err_text = val
            .get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        let status = if err_text.is_some() || msg_low.contains("error") {
            "error"
        } else if msg_low.contains("closed") {
            "closed"
        } else {
            "accepted"
        };
        return Some(LiveFlowEvent {
            seq: 0,
            observed_at: utc_now_string(),
            endpoint_id: endpoint_id.to_owned(),
            protocol: "hysteria2".into(),
            network: network.into(),
            target_host: host,
            target_port: port,
            authorization_id: auth_id,
            status: status.into(),
            detail: err_text.map(sanitize_message),
            target_geo: None,
        });
    }

    // Fallback for non-JSON Hysteria console format containing `reqAddr`
    if let Some(pos) = trimmed.find("\"reqAddr\"") {
        let rest = &trimmed[pos..];
        let after_colon = rest.split_once(':')?.1.trim_start();
        let addr_token = after_colon
            .trim_start_matches('"')
            .split(['"', ',', '}', ' '])
            .next()?;
        let (host, port) = split_host_port(addr_token)?;
        let low = trimmed.to_ascii_lowercase();
        let network = if low.contains("udp") { "udp" } else { "tcp" };
        return Some(LiveFlowEvent {
            seq: 0,
            observed_at: utc_now_string(),
            endpoint_id: endpoint_id.to_owned(),
            protocol: "hysteria2".into(),
            network: network.into(),
            target_host: host,
            target_port: port,
            authorization_id: None,
            status: if low.contains("error") {
                "error".into()
            } else {
                "accepted".into()
            },
            detail: None,
            target_geo: None,
        });
    }
    None
}

/// Parse Xray-core access log lines emitted to stdout, e.g.:
/// `2026/12/21 09:30:01.123 from 127.0.0.1:42100 accepted tcp:api.github.com:443 [ftlnav-vless -> direct] email: <uuid>`
pub fn parse_xray_line(line: &str, endpoint_id: &str) -> Option<LiveFlowEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (status, rest) = if let Some(r) = trimmed.split_once(" accepted ") {
        ("accepted", r.1)
    } else {
        let r = trimmed.split_once(" rejected ")?;
        ("rejected", r.1)
    };

    let target_token = rest.split_whitespace().next()?;
    let (network, addr_part) = if let Some(a) = target_token.strip_prefix("tcp:") {
        ("tcp", a)
    } else if let Some(a) = target_token.strip_prefix("udp:") {
        ("udp", a)
    } else {
        let a = target_token.strip_prefix("//")?;
        ("tcp", a)
    };
    let (host, port) = split_host_port(addr_part)?;
    let auth_id = trimmed
        .split_once("email:")
        .and_then(|(_, rhs)| rhs.split_whitespace().next())
        .and_then(valid_auth_id);

    Some(LiveFlowEvent {
        seq: 0,
        observed_at: utc_now_string(),
        endpoint_id: endpoint_id.to_owned(),
        protocol: "vless_reality".into(),
        network: network.into(),
        target_host: host,
        target_port: port,
        authorization_id: auth_id,
        status: status.into(),
        detail: None,
        target_geo: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hysteria_json_and_xray_access_lines() {
        let ep = Uuid::new_v4().to_string();
        let auth = Uuid::new_v4().to_string();
        let hy_line = format!(
            r#"{{"time":"2026-12-21T09:00:00Z","level":"INFO","msg":"TCP request","addr":"127.0.0.1:50000","id":"{auth}","reqAddr":"api.github.com:443"}}"#
        );
        let ev = parse_hysteria_line(&hy_line, &ep).expect("hysteria tcp parsed");
        assert_eq!(ev.protocol, "hysteria2");
        assert_eq!(ev.network, "tcp");
        assert_eq!(ev.target_host, "api.github.com");
        assert_eq!(ev.target_port, 443);
        assert_eq!(ev.authorization_id.as_deref(), Some(auth.as_str()));
        assert_eq!(ev.status, "accepted");

        let xr_line = format!(
            "2026/12/21 09:00:01.123456 from 127.0.0.1:51234 accepted tcp:example.org:80 [ftlnav-vless -> direct] email: {auth}"
        );
        let xev = parse_xray_line(&xr_line, &ep).expect("xray tcp parsed");
        assert_eq!(xev.protocol, "vless_reality");
        assert_eq!(xev.network, "tcp");
        assert_eq!(xev.target_host, "example.org");
        assert_eq!(xev.target_port, 80);
        assert_eq!(xev.authorization_id.as_deref(), Some(auth.as_str()));
        assert_eq!(xev.status, "accepted");
    }

    #[test]
    fn on_demand_lease_expiry_and_bounded_ring_overflow() {
        let hub = LiveFlowHub::new(LiveFlowMode::OnDemand, 60, true);
        assert!(!hub.is_capturing());
        hub.record(LiveFlowEvent {
            seq: 0,
            observed_at: utc_now_string(),
            endpoint_id: "ep1".into(),
            protocol: "hysteria2".into(),
            network: "tcp".into(),
            target_host: "ignored.example.test".into(),
            target_port: 443,
            authorization_id: None,
            status: "accepted".into(),
            detail: None,
            target_geo: None,
        });
        assert_eq!(
            hub.snapshot(&LiveFlowQueryParams::default())
                .buffered_events,
            0
        );

        let snap = hub.touch_lease(Some(60));
        assert!(snap.capturing);
        assert!(snap.lease_remaining_secs.unwrap_or(0) > 0);
        for i in 0..520u16 {
            hub.record(LiveFlowEvent {
                seq: 0,
                observed_at: utc_now_string(),
                endpoint_id: "ep1".into(),
                protocol: "hysteria2".into(),
                network: "tcp".into(),
                target_host: format!("host-{i}.example.test"),
                target_port: 443,
                authorization_id: None,
                status: "accepted".into(),
                detail: None,
                target_geo: None,
            });
        }
        let s2 = hub.snapshot(&LiveFlowQueryParams::default());
        assert_eq!(s2.buffered_events, DEFAULT_LIVE_FLOW_BUFFER_EVENTS);
        assert_eq!(s2.dropped_events, 20);

        let stopped = hub.stop_lease(true);
        assert!(!stopped.capturing);
        assert_eq!(stopped.buffered_events, 0);
    }
}
