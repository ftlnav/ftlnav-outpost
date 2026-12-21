//! Local loopback / private-socket telemetry collectors for Hysteria2 and Xray cores.
//!
//! Security & semantic invariants:
//! - Hysteria2 `trafficStats` binds strictly to `127.0.0.1:<ephemeral>` with a random 32-byte
//!   secret kept strictly in memory (never logged, never serialized to API responses).
//! - Xray `StatsService` is queried over the existing private `0700` `api.sock` Unix socket
//!   via pure-Rust HTTP/2 gRPC (zero subprocess spawning per 5s tick).
//! - Both collectors are strictly non-destructive (`GET /traffic` without `clear=1`;
//!   `QueryStatsRequest { pattern: "", reset: false }`).
//! - Client-perspective direction convention (empirically verified in B00):
//!   - Hysteria2: `tx` = client upload, `rx` = client download.
//!   - Xray: `user>>><authz_id>>>>traffic>>>uplink` = client upload, `downlink` = client download.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use ftlnav_spec::MAX_BODY_BYTES;
use serde::Deserialize;
use tokio::net::UnixStream;
use tokio::time::timeout;
use uuid::Uuid;

use crate::engine::{TelemetrySource, TelemetryTarget};

const COLLECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize)]
struct HysteriaTrafficEntry {
    #[serde(default)]
    tx: u64,
    #[serde(default)]
    rx: u64,
}

/// Result of one endpoint poll: `authorization_id -> (upload_bytes, download_bytes)`.
pub type CounterSnapshot = BTreeMap<String, (u64, u64)>;

pub fn build_local_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(1))
        .timeout(COLLECT_TIMEOUT)
        .build()
        .context("build local telemetry HTTP client")
}

pub async fn poll_target(
    http: &reqwest::Client,
    target: &TelemetryTarget,
) -> Result<CounterSnapshot> {
    if !target.alive {
        bail!("proxy core is not running");
    }
    match &target.source {
        TelemetrySource::Hysteria2 { url, secret } => {
            query_hysteria2_stats(http, url, secret).await
        }
        TelemetrySource::Xray { dir } => query_xray_stats(dir).await,
    }
}

pub async fn query_hysteria2_stats(
    http: &reqwest::Client,
    url: &str,
    secret: &str,
) -> Result<CounterSnapshot> {
    let mut response = timeout(
        COLLECT_TIMEOUT,
        http.get(url).header("Authorization", secret).send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Hysteria2 traffic stats timeout"))?
    .map_err(|_| anyhow::anyhow!("Hysteria2 traffic stats unreachable"))?;

    let status = response.status();
    ensure!(
        status.is_success(),
        "Hysteria2 traffic stats returned HTTP {}",
        status.as_u16()
    );

    let mut body = Vec::new();
    while let Some(chunk) = timeout(COLLECT_TIMEOUT, response.chunk())
        .await
        .map_err(|_| anyhow::anyhow!("Hysteria2 traffic stats read timeout"))?
        .map_err(|_| anyhow::anyhow!("Hysteria2 traffic stats read failed"))?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_BODY_BYTES,
            "Hysteria2 traffic stats exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }

    let raw: BTreeMap<String, HysteriaTrafficEntry> =
        serde_json::from_slice(&body).context("invalid Hysteria2 traffic stats JSON")?;
    let mut out = BTreeMap::new();
    for (id, entry) in raw {
        if Uuid::parse_str(&id).is_ok() {
            // Hysteria2 tx = client upload, rx = client download (B00 verified).
            out.insert(id, (entry.tx, entry.rx));
        }
    }
    Ok(out)
}

/// Poll Hysteria2 `GET /online` on the same loopback stats listener (`authorization_id -> active connections`).
pub async fn query_hysteria2_online(
    http: &reqwest::Client,
    traffic_url: &str,
    secret: &str,
) -> Result<Vec<(String, u64)>> {
    let online_url = traffic_url.replace("/traffic", "/online");
    let mut response = timeout(
        COLLECT_TIMEOUT,
        http.get(&online_url).header("Authorization", secret).send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Hysteria2 online stats timeout"))?
    .map_err(|_| anyhow::anyhow!("Hysteria2 online stats unreachable"))?;

    let status = response.status();
    ensure!(
        status.is_success(),
        "Hysteria2 online stats returned HTTP {}",
        status.as_u16()
    );

    let mut body = Vec::new();
    while let Some(chunk) = timeout(COLLECT_TIMEOUT, response.chunk())
        .await
        .map_err(|_| anyhow::anyhow!("Hysteria2 online stats read timeout"))?
        .map_err(|_| anyhow::anyhow!("Hysteria2 online stats read failed"))?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_BODY_BYTES,
            "Hysteria2 online stats exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }

    let raw: BTreeMap<String, u64> =
        serde_json::from_slice(&body).context("invalid Hysteria2 online stats JSON")?;
    let mut out = Vec::new();
    for (id, count) in raw {
        if Uuid::parse_str(&id).is_ok() && count > 0 {
            out.push((id, count));
        }
    }
    Ok(out)
}

pub async fn query_xray_stats(dir: &Path) -> Result<CounterSnapshot> {
    let socket_path: PathBuf = dir.join("api.sock");
    timeout(COLLECT_TIMEOUT, query_xray_stats_inner(&socket_path))
        .await
        .map_err(|_| anyhow::anyhow!("Xray StatsService gRPC timeout"))?
}

async fn query_xray_stats_inner(socket_path: &Path) -> Result<CounterSnapshot> {
    let stream = UnixStream::connect(socket_path)
        .await
        .context("connect Xray private api.sock")?;
    let (mut client, conn) = h2::client::handshake(stream)
        .await
        .context("Xray StatsService HTTP/2 handshake failed")?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/xray.app.stats.command.StatsService/QueryStats")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .context("build Xray QueryStats request")?;

    let (response_fut, mut send_stream) = client
        .send_request(req, false)
        .context("send Xray QueryStats request")?;
    // Empty QueryStatsRequest { pattern: "", reset: false } => 5-byte gRPC frame with 0-len body.
    send_stream
        .send_data(Bytes::from_static(&[0u8, 0, 0, 0, 0]), true)
        .context("send Xray QueryStats body")?;

    let response = response_fut
        .await
        .context("await Xray QueryStats response")?;
    let status = response.status();
    let header_grpc_status = response
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    ensure!(
        status == http::StatusCode::OK,
        "Xray StatsService returned HTTP {}",
        status.as_u16()
    );

    let mut body_stream = response.into_body();
    let mut raw_bytes = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.context("read Xray StatsService frame")?;
        ensure!(
            raw_bytes.len() + chunk.len() <= MAX_BODY_BYTES,
            "Xray StatsService response exceeds size limit"
        );
        let len = chunk.len();
        raw_bytes.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(len);
    }

    if let Ok(Some(trailers)) = body_stream.trailers().await
        && let Some(code) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
    {
        ensure!(code == "0", "Xray StatsService gRPC error status {code}");
    } else if let Some(code) = header_grpc_status {
        ensure!(code == "0", "Xray StatsService gRPC header status {code}");
    }

    conn_task.abort();
    decode_grpc_query_stats(&raw_bytes)
}

pub fn decode_grpc_query_stats(grpc_bytes: &[u8]) -> Result<CounterSnapshot> {
    let mut out = BTreeMap::new();
    let mut cursor = grpc_bytes;
    while !cursor.is_empty() {
        ensure!(cursor.len() >= 5, "truncated gRPC frame header");
        let compressed = cursor[0];
        ensure!(compressed == 0, "unsupported compressed gRPC frame");
        let msg_len = u32::from_be_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]) as usize;
        cursor.advance(5);
        ensure!(cursor.len() >= msg_len, "truncated gRPC message payload");
        let payload = &cursor[..msg_len];
        cursor.advance(msg_len);
        decode_query_stats_response(payload, &mut out)?;
    }
    Ok(out)
}

fn decode_query_stats_response(mut buf: &[u8], out: &mut CounterSnapshot) -> Result<()> {
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint(&mut buf)? as usize;
                ensure!(buf.len() >= len, "truncated Stat message");
                let stat_bytes = &buf[..len];
                buf.advance(len);
                if let Some((name, value)) = decode_stat(stat_bytes)? {
                    apply_xray_stat(&name, value, out);
                }
            }
            _ => skip_field(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn decode_stat(mut buf: &[u8]) -> Result<Option<(String, u64)>> {
    let mut name = None;
    let mut value: i64 = 0;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint(&mut buf)? as usize;
                ensure!(buf.len() >= len, "truncated Stat.name");
                let s = std::str::from_utf8(&buf[..len]).context("non-UTF8 Stat.name")?;
                name = Some(s.to_owned());
                buf.advance(len);
            }
            (2, 0) => {
                value = read_varint(&mut buf)? as i64;
            }
            _ => skip_field(&mut buf, wire_type)?,
        }
    }
    Ok(name.map(|n| (n, value.max(0) as u64)))
}

fn apply_xray_stat(name: &str, value: u64, out: &mut CounterSnapshot) {
    // Format: "user>>><authz_id>>>>traffic>>>uplink" | "downlink"
    let Some(rest) = name.strip_prefix("user>>>") else {
        return;
    };
    let Some((authz_id, tail)) = rest.split_once(">>>traffic>>>") else {
        return;
    };
    if Uuid::parse_str(authz_id).is_err() {
        return;
    }
    let entry = out.entry(authz_id.to_owned()).or_insert((0, 0));
    match tail {
        "uplink" => entry.0 = value,
        "downlink" => entry.1 = value,
        _ => {}
    }
}

fn read_varint(buf: &mut &[u8]) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        ensure!(!buf.is_empty(), "truncated protobuf varint");
        let b = buf[0];
        buf.advance(1);
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    bail!("protobuf varint overflow")
}

fn skip_field(buf: &mut &[u8], wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            let _ = read_varint(buf)?;
            Ok(())
        }
        1 => {
            ensure!(buf.len() >= 8, "truncated 64-bit protobuf field");
            buf.advance(8);
            Ok(())
        }
        2 => {
            let len = read_varint(buf)? as usize;
            ensure!(
                buf.len() >= len,
                "truncated length-delimited protobuf field"
            );
            buf.advance(len);
            Ok(())
        }
        5 => {
            ensure!(buf.len() >= 4, "truncated 32-bit protobuf field");
            buf.advance(4);
            Ok(())
        }
        other => bail!("unsupported protobuf wire type {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_stat(name: &str, value: u64) -> Vec<u8> {
        let mut s = Vec::new();
        s.push(0x0a);
        encode_varint(name.len() as u64, &mut s);
        s.extend_from_slice(name.as_bytes());
        s.push(0x10);
        encode_varint(value, &mut s);
        s
    }

    fn encode_grpc_stats(stats: &[(&str, u64)]) -> Vec<u8> {
        let mut msg = Vec::new();
        for (name, val) in stats {
            let st = encode_stat(name, *val);
            msg.push(0x0a);
            encode_varint(st.len() as u64, &mut msg);
            msg.extend_from_slice(&st);
        }
        let mut frame = Vec::with_capacity(5 + msg.len());
        frame.push(0u8);
        frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        frame.extend_from_slice(&msg);
        frame
    }

    #[test]
    fn decodes_xray_grpc_stats_and_ignores_inbound_or_non_uuid() {
        let id1 = Uuid::new_v4().to_string();
        let id2 = Uuid::new_v4().to_string();
        let frame = encode_grpc_stats(&[
            (&format!("user>>>{id1}>>>traffic>>>uplink"), 524_487),
            (&format!("user>>>{id1}>>>traffic>>>downlink"), 32_904),
            (&format!("user>>>{id2}>>>traffic>>>uplink"), 100),
            ("inbound>>>ftlnav-vless>>>traffic>>>uplink", 999_999),
            ("user>>>not-a-uuid>>>traffic>>>uplink", 888),
        ]);
        let parsed = decode_grpc_query_stats(&frame).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get(&id1), Some(&(524_487, 32_904)));
        assert_eq!(parsed.get(&id2), Some(&(100, 0)));
    }

    #[test]
    fn rejects_truncated_grpc_frame() {
        assert!(decode_grpc_query_stats(&[0, 0, 0, 0, 10, 1, 2]).is_err());
    }

    #[tokio::test]
    async fn hysteria2_stats_client_enforces_auth_and_maps_tx_rx() {
        use axum::{Router, http::HeaderMap, http::StatusCode, routing::get};
        use tokio::net::TcpListener;

        let id = Uuid::new_v4().to_string();
        let id_clone = id.clone();
        let expected_secret = "0123456789abcdef0123456789abcdef";
        let router = Router::new().route(
            "/traffic",
            get(move |headers: HeaderMap| {
                let id = id_clone.clone();
                async move {
                    if headers.get("Authorization").and_then(|v| v.to_str().ok())
                        != Some(expected_secret)
                    {
                        return (StatusCode::UNAUTHORIZED, "unauthorized".to_string());
                    }
                    let body = serde_json::json!({
                        id: { "tx": 524487, "rx": 32904 }
                    })
                    .to_string();
                    (StatusCode::OK, body)
                }
            }),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = build_local_http_client().unwrap();
        let url = format!("http://{addr}/traffic");
        // Wrong secret rejected with 401.
        assert!(query_hysteria2_stats(&client, &url, "wrong").await.is_err());
        // Valid secret returns exact client upload (tx) and download (rx).
        let snap = query_hysteria2_stats(&client, &url, expected_secret)
            .await
            .unwrap();
        assert_eq!(snap.get(&id), Some(&(524_487, 32_904)));
        task.abort();
    }
}
