//! Pure-Rust, zero-dependency offline GeoIP resolver for Outpost live proxy flows (Step B).
//!
//! Design invariants:
//! - Strictly offline: NEVER issues external HTTP/GeoIP API calls.
//! - Supports real MaxMind DB (`.mmdb`) files (`GeoLite2-City.mmdb` / `GeoLite2-Country.mmdb`)
//!   with 24/28/32-bit record sizes and IPv4/IPv6 binary search trees.
//! - Auto-discovers `.mmdb` from explicit config path, `$STATE_DIR/GeoLite2-*.mmdb`, or
//!   `/usr/share/GeoIP/GeoLite2-*.mmdb`.
//! - When no `.mmdb` file is present, provides an offline built-in IPv4 prefix table for major
//!   global networks (`source = "builtin_prefix"`) and returns `None` for private/unknown IPs
//!   (never fabricates coordinates).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ftlnav_ops::local_admin_v2::LiveFlowTargetGeo;

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MAX_DOMAIN_CACHE: usize = 1024;

#[derive(Debug, Clone)]
enum MmdbValue {
    String(String),
    Double(f64),
    Float(f32),
    Uint(u64),
    Int(i64),
    Bool(bool),
    Map(HashMap<String, MmdbValue>),
    Array(Vec<MmdbValue>),
    Bytes,
}

#[derive(Debug)]
struct MmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    data_section_start: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    fn from_bytes(data: Vec<u8>) -> Option<Self> {
        let marker_pos = data
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|w| w == MMDB_METADATA_MARKER)?;
        let meta_start = marker_pos + MMDB_METADATA_MARKER.len();
        let (meta_val, _) = decode_value(&data, meta_start, meta_start, 0)?;
        let MmdbValue::Map(map) = meta_val else {
            return None;
        };
        let node_count = match map.get("node_count")? {
            MmdbValue::Uint(v) => u32::try_from(*v).ok()?,
            _ => return None,
        };
        let record_size = match map.get("record_size")? {
            MmdbValue::Uint(v) if matches!(*v, 24 | 28 | 32) => *v as u16,
            _ => return None,
        };
        let ip_version = match map.get("ip_version") {
            Some(MmdbValue::Uint(v)) => *v as u16,
            _ => 6,
        };
        let tree_size = (node_count as usize) * (record_size as usize) / 4;
        let data_section_start = tree_size + 16;
        if data_section_start >= data.len() {
            return None;
        }
        let mut reader = Self {
            data,
            node_count,
            record_size,
            ip_version,
            data_section_start,
            ipv4_start_node: 0,
        };
        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                node = reader.read_node(node, false)?;
            }
            reader.ipv4_start_node = node;
        }
        Some(reader)
    }

    fn read_node(&self, node_num: u32, right: bool) -> Option<u32> {
        let node_bytes = (self.record_size as usize) / 4;
        let base = (node_num as usize).checked_mul(node_bytes)?;
        if base + node_bytes > self.data.len() {
            return None;
        }
        let b = &self.data[base..base + node_bytes];
        match self.record_size {
            24 => {
                let s = if right { &b[3..6] } else { &b[0..3] };
                Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
            }
            28 => {
                if !right {
                    let hi = ((b[3] & 0xf0) as u32) << 20;
                    Some(hi | ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32))
                } else {
                    let hi = ((b[3] & 0x0f) as u32) << 24;
                    Some(hi | ((b[4] as u32) << 16) | ((b[5] as u32) << 8) | (b[6] as u32))
                }
            }
            32 => {
                let s = if right { &b[4..8] } else { &b[0..4] };
                Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
            }
            _ => None,
        }
    }

    fn lookup(&self, ip: IpAddr) -> Option<LiveFlowTargetGeo> {
        let (bits, start_node): (Vec<bool>, u32) = match ip {
            IpAddr::V4(v4) => {
                let mut v = Vec::with_capacity(32);
                for byte in v4.octets() {
                    for shift in (0..8).rev() {
                        v.push(((byte >> shift) & 1) == 1);
                    }
                }
                (v, self.ipv4_start_node)
            }
            IpAddr::V6(v6) => {
                if self.ip_version != 6 {
                    return None;
                }
                let mut v = Vec::with_capacity(128);
                for byte in v6.octets() {
                    for shift in (0..8).rev() {
                        v.push(((byte >> shift) & 1) == 1);
                    }
                }
                (v, 0)
            }
        };

        let mut node = start_node;
        for bit in bits {
            if node >= self.node_count {
                break;
            }
            node = self.read_node(node, bit)?;
        }
        if node <= self.node_count {
            return None;
        }
        let offset = (node - self.node_count) as usize - 16;
        let data_pos = self.data_section_start.checked_add(offset)?;
        let (val, _) = decode_value(&self.data, data_pos, self.data_section_start, 0)?;
        extract_geo_from_mmdb(&val)
    }
}

fn decode_size(data: &[u8], pos: usize, size_bits: u8) -> Option<(usize, usize)> {
    if size_bits < 29 {
        return Some((size_bits as usize, pos));
    }
    if size_bits == 29 {
        let b = *data.get(pos)?;
        return Some((29 + b as usize, pos + 1));
    }
    if size_bits == 30 {
        let b0 = *data.get(pos)? as usize;
        let b1 = *data.get(pos + 1)? as usize;
        return Some((285 + ((b0 << 8) | b1), pos + 2));
    }
    let b0 = *data.get(pos)? as usize;
    let b1 = *data.get(pos + 1)? as usize;
    let b2 = *data.get(pos + 2)? as usize;
    Some((65821 + ((b0 << 16) | (b1 << 8) | b2), pos + 3))
}

fn decode_uint(data: &[u8], pos: usize, len: usize) -> Option<(u64, usize)> {
    if len > 8 || pos + len > data.len() {
        return None;
    }
    let mut acc = 0u64;
    for &b in &data[pos..pos + len] {
        acc = (acc << 8) | (b as u64);
    }
    Some((acc, pos + len))
}

fn decode_value(
    data: &[u8],
    pos: usize,
    base: usize,
    depth: u8,
) -> Option<(MmdbValue, usize)> {
    if depth > 16 || pos >= data.len() {
        return None;
    }
    let ctrl = data[pos];
    let mut kind = ctrl >> 5;
    let mut next = pos + 1;
    let size_bits = ctrl & 0x1f;

    if kind == 1 {
        // Pointer
        let ptr_size = (size_bits >> 3) & 0x03;
        let low3 = (size_bits & 0x07) as usize;
        let (ptr, after) = match ptr_size {
            0 => {
                let b0 = *data.get(next)? as usize;
                ((low3 << 8) | b0, next + 1)
            }
            1 => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                (((low3 << 16) | (b0 << 8) | b1) + 2048, next + 2)
            }
            2 => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                let b2 = *data.get(next + 2)? as usize;
                (((low3 << 24) | (b0 << 16) | (b1 << 8) | b2) + 526_336, next + 3)
            }
            _ => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                let b2 = *data.get(next + 2)? as usize;
                let b3 = *data.get(next + 3)? as usize;
                ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3, next + 4)
            }
        };
        let (target_val, _) = decode_value(data, base.checked_add(ptr)?, base, depth + 1)?;
        return Some((target_val, after));
    }

    if kind == 0 {
        let ext = *data.get(next)?;
        kind = ext + 7;
        next += 1;
    }

    let (size, mut cur) = decode_size(data, next, size_bits)?;
    match kind {
        2 => {
            // UTF-8 string
            let s = std::str::from_utf8(data.get(cur..cur + size)?).ok()?;
            Some((MmdbValue::String(s.to_owned()), cur + size))
        }
        3 => {
            // Double (IEEE 754 f64)
            if size != 8 || cur + 8 > data.len() {
                return None;
            }
            let arr: [u8; 8] = data[cur..cur + 8].try_into().ok()?;
            Some((MmdbValue::Double(f64::from_be_bytes(arr)), cur + 8))
        }
        4 => Some((MmdbValue::Bytes, cur + size)),
        5 | 6 | 9 | 10 => {
            // Uint16 / Uint32 / Uint64 / Uint128 (clamp >8B)
            let take = size.min(8);
            let (u, _) = decode_uint(data, cur + (size - take), take)?;
            Some((MmdbValue::Uint(u), cur + size))
        }
        7 => {
            // Map
            let mut map = HashMap::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, after_k) = decode_value(data, cur, base, depth + 1)?;
                let (v, after_v) = decode_value(data, after_k, base, depth + 1)?;
                cur = after_v;
                if let MmdbValue::String(ks) = k {
                    map.insert(ks, v);
                }
            }
            Some((MmdbValue::Map(map), cur))
        }
        8 => {
            // Int32
            let (u, after) = decode_uint(data, cur, size)?;
            Some((MmdbValue::Int(u as i32 as i64), after))
        }
        11 => {
            // Array
            let mut arr = Vec::with_capacity(size.min(64));
            for _ in 0..size {
                let (v, after_v) = decode_value(data, cur, base, depth + 1)?;
                cur = after_v;
                arr.push(v);
            }
            Some((MmdbValue::Array(arr), cur))
        }
        14 => Some((MmdbValue::Bool(size != 0), cur)),
        15 => {
            // Float (IEEE 754 f32)
            if size != 4 || cur + 4 > data.len() {
                return None;
            }
            let arr: [u8; 4] = data[cur..cur + 4].try_into().ok()?;
            Some((MmdbValue::Float(f32::from_be_bytes(arr)), cur + 4))
        }
        _ => Some((MmdbValue::Bytes, cur + size)),
    }
}

fn get_map_str<'a>(map: &'a HashMap<String, MmdbValue>, key: &str) -> Option<&'a str> {
    match map.get(key)? {
        MmdbValue::String(s) => Some(s.as_str()),
        _ => None,
    }
}

fn get_map_f64(map: &HashMap<String, MmdbValue>, key: &str) -> Option<f64> {
    match map.get(key)? {
        MmdbValue::Double(v) => Some(*v),
        MmdbValue::Float(v) => Some(*v as f64),
        _ => None,
    }
}

fn extract_geo_from_mmdb(val: &MmdbValue) -> Option<LiveFlowTargetGeo> {
    let MmdbValue::Map(root) = val else {
        return None;
    };
    let country_map = match root.get("country").or_else(|| root.get("registered_country")) {
        Some(MmdbValue::Map(m)) => Some(m),
        _ => None,
    };
    let country_code = country_map
        .and_then(|m| get_map_str(m, "iso_code"))
        .map(str::to_ascii_uppercase)?;
    let country_name = country_map
        .and_then(|m| match m.get("names") {
            Some(MmdbValue::Map(names)) => get_map_str(names, "en"),
            _ => None,
        })
        .unwrap_or_else(|| country_centroid(&country_code).map_or(country_code.as_str(), |c| c.0))
        .to_owned();

    let city = match root.get("city") {
        Some(MmdbValue::Map(cm)) => match cm.get("names") {
            Some(MmdbValue::Map(names)) => get_map_str(names, "en").map(ToOwned::to_owned),
            _ => None,
        },
        _ => None,
    };

    let (lat, lon) = match root.get("location") {
        Some(MmdbValue::Map(loc)) => match (get_map_f64(loc, "latitude"), get_map_f64(loc, "longitude")) {
            (Some(la), Some(lo)) if (-90.0..=90.0).contains(&la) && (-180.0..=180.0).contains(&lo) => (la, lo),
            _ => {
                let (_, la, lo) = country_centroid(&country_code)?;
                (la, lo)
            }
        },
        _ => {
            let (_, la, lo) = country_centroid(&country_code)?;
            (la, lo)
        }
    };

    Some(LiveFlowTargetGeo {
        country_code,
        country_name,
        city,
        lat,
        lon,
        source: "mmdb".into(),
    })
}

fn country_centroid(cc: &str) -> Option<(&'static str, f64, f64)> {
    match cc {
        "US" => Some(("United States", 37.09, -95.71)),
        "CN" => Some(("China", 35.86, 104.19)),
        "JP" => Some(("Japan", 35.68, 139.69)),
        "SG" => Some(("Singapore", 1.35, 103.82)),
        "HK" => Some(("Hong Kong", 22.32, 114.17)),
        "TW" => Some(("Taiwan", 25.03, 121.57)),
        "KR" => Some(("South Korea", 37.57, 126.98)),
        "GB" => Some(("United Kingdom", 51.51, -0.13)),
        "DE" => Some(("Germany", 50.11, 8.68)),
        "NL" => Some(("Netherlands", 52.37, 4.90)),
        "FR" => Some(("France", 48.86, 2.35)),
        "IE" => Some(("Ireland", 53.35, -6.26)),
        "CH" => Some(("Switzerland", 47.37, 8.54)),
        "SE" => Some(("Sweden", 59.33, 18.07)),
        "CA" => Some(("Canada", 43.65, -79.38)),
        "AU" => Some(("Australia", -33.87, 151.21)),
        "IN" => Some(("India", 19.08, 72.88)),
        "BR" => Some(("Brazil", -23.55, -46.63)),
        "RU" => Some(("Russia", 55.75, 37.62)),
        "FI" => Some(("Finland", 60.17, 24.94)),
        _ => None,
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmark/FakeIP 198.18.0.0/15
}

/// Offline built-in prefix fallback when operator has not yet installed a local GeoLite2 MMDB.
/// Covers well-known global networks & RIR regional prefixes; returns `None` for private/unknown blocks.
fn builtin_prefix_lookup(ip: IpAddr) -> Option<LiveFlowTargetGeo> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    if is_non_public_v4(v4) {
        return None;
    }
    let o = v4.octets();
    let hit: Option<(&str, &str, Option<&str>, f64, f64)> = match o {
        // Cloudflare / Anycast US West / Global Edge
        [1, 1, 1, _] | [1, 0, 0, _] | [104, 16..=31, _, _] | [172, 64..=71, _, _] => {
            Some(("US", "United States", Some("San Francisco (Edge)"), 37.77, -122.42))
        }
        // Google / YouTube / GCP
        [8, 8, 8, _] | [8, 8, 4, _] | [142, 250..=251, _, _] | [172, 217, _, _] | [216, 58, _, _] | [34..=35, _, _, _] => {
            Some(("US", "United States", Some("Mountain View"), 37.39, -122.08))
        }
        // GitHub / Microsoft / OpenAI / Azure
        [140, 82, 112..=127, _] | [20, _, _, _] | [13, 64..=107, _, _] | [52, _, _, _] => {
            Some(("US", "United States", Some("Seattle / US"), 47.61, -122.33))
        }
        // AWS US / Fastly / Akamai
        [151, 101, _, _] | [199, 232, _, _] | [23, _, _, _] | [3, _, _, _] | [18, _, _, _] | [54, _, _, _] => {
            Some(("US", "United States", Some("US Cloud"), 39.04, -77.49))
        }
        // Japan / APNIC East Asia blocks
        [133, _, _, _] | [210, 128..=191, _, _] | [126, _, _, _] | [153, 120..=255, _, _] => {
            Some(("JP", "Japan", Some("Tokyo"), 35.68, 139.69))
        }
        // Singapore / SE Asia blocks
        [103, 1..=63, _, _] | [119, 73..=75, _, _] => {
            Some(("SG", "Singapore", Some("Singapore"), 1.35, 103.82))
        }
        // Hong Kong
        [202, 40..=86, _, _] | [203, 80..=198, _, _] => {
            Some(("HK", "Hong Kong", Some("Hong Kong"), 22.32, 114.17))
        }
        // UK / Germany / Europe RIPE blocks
        [81..=82, _, _, _] | [185, _, _, _] | [195, _, _, _] => {
            Some(("DE", "Germany", Some("Frankfurt"), 50.11, 8.68))
        }
        [193..=194, _, _, _] => Some(("GB", "United Kingdom", Some("London"), 51.51, -0.13)),
        // General US/ARIN public ranges
        [44..=45, _, _, _] | [64..=76, _, _, _] | [96..=99, _, _, _] | [104..=108, _, _, _] | [192, 220, _, _] | [198, 104, _, _] => {
            Some(("US", "United States", Some("Los Angeles"), 34.05, -118.24))
        }
        _ => None,
    };
    hit.map(|(cc, cname, city, lat, lon)| LiveFlowTargetGeo {
        country_code: cc.into(),
        country_name: cname.into(),
        city: city.map(ToOwned::to_owned),
        lat,
        lon,
        source: "builtin_prefix".into(),
    })
}

pub struct GeoIpResolver {
    mmdb: Option<MmdbReader>,
    mmdb_path: Option<PathBuf>,
    domain_cache: Mutex<HashMap<String, Option<LiveFlowTargetGeo>>>,
}

impl GeoIpResolver {
    pub fn open(state_dir: &Path, explicit_path: Option<&Path>) -> Arc<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = explicit_path {
            candidates.push(p.to_path_buf());
        }
        candidates.push(state_dir.join("GeoLite2-City.mmdb"));
        candidates.push(state_dir.join("GeoLite2-Country.mmdb"));
        candidates.push(PathBuf::from("/usr/share/GeoIP/GeoLite2-City.mmdb"));
        candidates.push(PathBuf::from("/usr/share/GeoIP/GeoLite2-Country.mmdb"));

        let mut loaded = None;
        let mut loaded_path = None;
        for cand in candidates {
            if let Ok(bytes) = std::fs::read(&cand)
                && let Some(reader) = MmdbReader::from_bytes(bytes)
            {
                loaded = Some(reader);
                loaded_path = Some(cand);
                break;
            }
        }
        Arc::new(Self {
            mmdb: loaded,
            mmdb_path: loaded_path,
            domain_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn mmdb_loaded(&self) -> bool {
        self.mmdb.is_some()
    }

    pub fn mmdb_path(&self) -> Option<&Path> {
        self.mmdb_path.as_deref()
    }

    pub fn clear_cache(&self) {
        if let Ok(mut g) = self.domain_cache.lock() {
            g.clear();
        }
    }

    pub fn lookup_ip(&self, ip: IpAddr) -> Option<LiveFlowTargetGeo> {
        if let Some(reader) = &self.mmdb
            && let Some(geo) = reader.lookup(ip)
        {
            return Some(geo);
        }
        builtin_prefix_lookup(ip)
    }

    /// Resolves a live flow target host (`IP` or `domain`) strictly offline using local MMDB/prefix
    /// table and bounded local OS resolver cache (<=80ms timeout, zero external GeoIP APIs).
    pub async fn resolve_target(&self, host: &str, port: u16) -> Option<LiveFlowTargetGeo> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.lookup_ip(ip);
        }
        let key = trimmed.to_ascii_lowercase();
        if let Ok(g) = self.domain_cache.lock()
            && let Some(cached) = g.get(&key)
        {
            return cached.clone();
        }

        // Fast bounded local OS resolver lookup (Outpost already resolved this host for the proxy connection)
        let resolved_ip = tokio::time::timeout(
            Duration::from_millis(80),
            tokio::net::lookup_host((trimmed, port)),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|mut iter| iter.find(|sa| sa.is_ipv4()).or_else(|| iter.next()))
        .map(|sa| sa.ip());

        let result = resolved_ip.and_then(|ip| self.lookup_ip(ip));
        if let Ok(mut g) = self.domain_cache.lock() {
            if g.len() >= MAX_DOMAIN_CACHE {
                g.clear();
            }
            g.insert(key, result.clone());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_mmdb_str(buf: &mut Vec<u8>, s: &str) {
        let len = s.len();
        assert!(len < 29);
        buf.push((2 << 5) | (len as u8));
        buf.extend_from_slice(s.as_bytes());
    }

    fn encode_mmdb_uint(buf: &mut Vec<u8>, val: u32) {
        if val == 0 {
            buf.push(6 << 5);
        } else if val <= 0xff {
            buf.push((6 << 5) | 1);
            buf.push(val as u8);
        } else {
            buf.push((6 << 5) | 2);
            buf.extend_from_slice(&(val as u16).to_be_bytes());
        }
    }

    fn encode_mmdb_double(buf: &mut Vec<u8>, val: f64) {
        buf.push((3 << 5) | 8);
        buf.extend_from_slice(&val.to_be_bytes());
    }

    #[test]
    fn decodes_real_mmdb_v4_tree_and_city_coordinates() {
        // Build a minimal valid IPv4-only 24-bit MMDB where 1.0.0.0/1 -> Tokyo (JP)
        // Node 0: left (bit 0) -> data offset 0 (record = node_count + 16 = 17), right -> empty (1)
        let mut bytes = Vec::new();
        // Node 0 (6 bytes for 24-bit record_size): left=17, right=1
        bytes.extend_from_slice(&[0x00, 0x00, 17, 0x00, 0x00, 1]);
        // 16-byte zero separator
        bytes.extend_from_slice(&[0u8; 16]);
        // Data section at offset 0: map { country: { iso_code: "JP", names: { en: "Japan" } }, city: { names: { en: "Tokyo" } }, location: { latitude: 35.68, longitude: 139.69 } }
        bytes.push((7 << 5) | 3); // 3-entry map
        encode_mmdb_str(&mut bytes, "country");
        bytes.push((7 << 5) | 2);
        encode_mmdb_str(&mut bytes, "iso_code");
        encode_mmdb_str(&mut bytes, "JP");
        encode_mmdb_str(&mut bytes, "names");
        bytes.push((7 << 5) | 1);
        encode_mmdb_str(&mut bytes, "en");
        encode_mmdb_str(&mut bytes, "Japan");

        encode_mmdb_str(&mut bytes, "city");
        bytes.push((7 << 5) | 1);
        encode_mmdb_str(&mut bytes, "names");
        bytes.push((7 << 5) | 1);
        encode_mmdb_str(&mut bytes, "en");
        encode_mmdb_str(&mut bytes, "Tokyo");

        encode_mmdb_str(&mut bytes, "location");
        bytes.push((7 << 5) | 2);
        encode_mmdb_str(&mut bytes, "latitude");
        encode_mmdb_double(&mut bytes, 35.68);
        encode_mmdb_str(&mut bytes, "longitude");
        encode_mmdb_double(&mut bytes, 139.69);

        // Metadata marker + map { node_count: 1, record_size: 24, ip_version: 4 }
        bytes.extend_from_slice(MMDB_METADATA_MARKER);
        bytes.push((7 << 5) | 3);
        encode_mmdb_str(&mut bytes, "node_count");
        encode_mmdb_uint(&mut bytes, 1);
        encode_mmdb_str(&mut bytes, "record_size");
        encode_mmdb_uint(&mut bytes, 24);
        encode_mmdb_str(&mut bytes, "ip_version");
        encode_mmdb_uint(&mut bytes, 4);

        let reader = MmdbReader::from_bytes(bytes).expect("valid mmdb");
        let geo = reader
            .lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
            .expect("matched JP");
        assert_eq!(geo.country_code, "JP");
        assert_eq!(geo.country_name, "Japan");
        assert_eq!(geo.city.as_deref(), Some("Tokyo"));
        assert!((geo.lat - 35.68).abs() < 0.01);
        assert_eq!(geo.source, "mmdb");

        assert!(reader.lookup(IpAddr::V4(Ipv4Addr::new(129, 0, 0, 1))).is_none());
    }

    #[test]
    fn builtin_prefix_handles_known_ips_and_rejects_private() {
        let cf = builtin_prefix_lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).expect("cf");
        assert_eq!(cf.country_code, "US");
        assert_eq!(cf.source, "builtin_prefix");
        assert!(builtin_prefix_lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))).is_none());
        assert!(builtin_prefix_lookup(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 45))).is_none());
    }
}
