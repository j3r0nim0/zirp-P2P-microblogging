use futures_util::StreamExt;
use k256::schnorr::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, protocol::WebSocketConfig, Message as TungsteniteMessage,
};
use tracing::{info, warn};

use crate::{
    cache_and_broadcast_peer, has_forbidden_control_chars, is_hex64, sanitize_text, GaugeGuard,
    NostrEvent, SeedState,
};

const MAX_SEEN_EVENT_IDS: usize = 10_000;
const MAX_FUTURE_SKEW_SECS: u64 = 300;
const MAX_EVENT_AGE_SECS: u64 = 30 * 24 * 60 * 60;
const RECONNECT_DELAY_SECS: u64 = 10;
const MAX_PEER_FRAME_BYTES: usize = 16_384;
const MAX_EVENT_BYTES_DEFAULT: usize = 2_048;
const MAX_EVENT_BYTES_FOLLOW_LIST: usize = 8_192;
const MAX_EVENT_TAGS: usize = 50;
const MAX_FOLLOW_LIST_TAGS: usize = 500;
const MAX_TAG_ITEMS: usize = 6;
const MAX_TAG_ITEM_CHARS: usize = 128;
const MAX_PEER_EVENTS_PER_MIN: usize = 120;
const MAX_PEER_EVENTS_PER_PUBKEY_PER_HOUR: usize = 15;
const MAX_TRACKED_PUBKEYS: usize = 2_048;
const ALLOWED_KINDS: &[u16] = &[0, 1, 3, 6, 1984, 1985, 10002];

/// Bounded FIFO + HashSet deduplication cache for gossiped event IDs.
pub(crate) struct SeenIds {
    capacity: usize,
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl SeenIds {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(MAX_SEEN_EVENT_IDS)),
            set: HashSet::with_capacity(capacity.min(MAX_SEEN_EVENT_IDS)),
        }
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    /// Inserts `id` if unseen. Returns `true` if newly inserted, `false` if already present.
    pub(crate) fn insert(&mut self, id: String) -> bool {
        if self.capacity == 0 || self.set.contains(&id) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(id.clone());
        self.set.insert(id);
        true
    }
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty() && port_str.parse::<u16>().is_ok()
}

pub(crate) fn is_valid_peer_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }

    let (is_wss, rest) = if let Some(rest) = trimmed.strip_prefix("wss://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        (false, rest)
    } else {
        return false;
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(close_idx) = stripped.find(']') else {
            return false;
        };
        let ipv6_host = &stripped[..close_idx];
        let after_bracket = &stripped[close_idx + 1..];
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return false;
    }
    if let Some(p) = port {
        if !is_valid_port(p) {
            return false;
        }
    }

    if is_wss {
        true
    } else {
        host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
    }
}

fn is_private_or_reserved_relay_host(raw_host: &str) -> bool {
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty()
        || host.contains('%')
        || host == "localhost"
        || host == "0.0.0.0"
        || host == "::1"
        || host == "::"
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }

    if host.starts_with("0.")
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
    {
        return true;
    }

    if let Some(rest) = host.strip_prefix("100.") {
        if let Some((second_str, _)) = rest.split_once('.') {
            if let Ok(second) = second_str.parse::<u16>() {
                if (64..=127).contains(&second) {
                    return true;
                }
            }
        }
    }

    if let Some(rest) = host.strip_prefix("172.") {
        if let Some((second_str, _)) = rest.split_once('.') {
            if let Ok(second) = second_str.parse::<u16>() {
                if (16..=31).contains(&second) {
                    return true;
                }
            }
        }
    }

    // Reject IPv6 ULA (fc/fd), link-local (fe80), IPv4-mapped (::ffff / 0:0:0:0:0:ffff),
    // IPv4-compatible / unspecified (::*), NAT64 (64:ff9b:), 6to4 (2002:), doc/Teredo (2001:db8/2001:0/2001::)
    if host.starts_with("::")
        || host.starts_with("fc")
        || host.starts_with("fd")
        || host.starts_with("fe80:")
        || host.starts_with("64:ff9b:")
        || host.starts_with("2002:")
        || host.starts_with("2001:db8:")
        || host.starts_with("2001:0:")
        || host.starts_with("2001::")
        || host.starts_with("0:0:0:0:0:ffff:")
        || host.starts_with("0000:0000:0000:0000:0000:ffff:")
    {
        return true;
    }

    false
}

/// Validates untrusted Nostr relay URLs (e.g. NIP-65 `kind: 10002`), requiring `wss://`
/// and blocking localhost, RFC1918, CGNAT, link-local, and IPv6 translation prefixes.
pub(crate) fn is_public_wss_relay_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with("wss://") || !is_valid_peer_url(trimmed) {
        return false;
    }
    let rest = &trimmed[6..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    !is_private_or_reserved_relay_host(host)
}

/// Bounded per-pubkey hourly ingress rate limiter for peer-received events.
pub(crate) struct PubkeyRateLimiter {
    capacity: usize,
    max_per_hour: usize,
    order: VecDeque<String>,
    windows: HashMap<String, VecDeque<Instant>>,
}

impl PubkeyRateLimiter {
    pub(crate) fn new(capacity: usize, max_per_hour: usize) -> Self {
        Self {
            capacity,
            max_per_hour,
            order: VecDeque::with_capacity(capacity.min(MAX_TRACKED_PUBKEYS)),
            windows: HashMap::with_capacity(capacity.min(MAX_TRACKED_PUBKEYS)),
        }
    }

    pub(crate) fn check_and_record(&mut self, pubkey: &str, now: Instant) -> bool {
        if self.capacity == 0 || self.max_per_hour == 0 {
            return false;
        }
        if !self.windows.contains_key(pubkey) {
            if self.order.len() >= self.capacity {
                if let Some(evicted) = self.order.pop_front() {
                    self.windows.remove(&evicted);
                }
            }
            self.order.push_back(pubkey.to_string());
            self.windows.insert(pubkey.to_string(), VecDeque::new());
        }

        let times = self.windows.get_mut(pubkey).expect("inserted above");
        while let Some(&front) = times.front() {
            if now.duration_since(front) >= Duration::from_secs(3600) {
                times.pop_front();
            } else {
                break;
            }
        }
        if times.len() >= self.max_per_hour {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerTarget {
    pub(crate) url: String,
    pub(crate) token: Option<String>,
}

fn extract_host(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..authority_end].to_ascii_lowercase()
}

/// Parses comma-separated peer WebSocket URLs (`wss://...` or localhost `ws://127.0.0.1...` / `ws://localhost...`),
/// ignoring invalid or insecure URLs and preserving order without duplicates.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_seed_peers(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut peers = Vec::new();
    for entry in raw.split(',').map(str::trim) {
        let url_part = entry.split_once('|').map(|(u, _)| u.trim()).unwrap_or(entry);
        if is_valid_peer_url(url_part) && seen.insert(url_part.to_string()) {
            peers.push(url_part.to_string());
        }
    }
    peers
}

/// Parses `SEED_PEERS` entries supporting optional per-peer tokens (`wss://host/ws|token`).
/// Refuses to broadcast a single global `fallback_token` across multiple distinct remote `wss://` hosts
/// or to cleartext `ws://` peers when remote `wss://` peers are also configured.
pub(crate) fn parse_seed_peer_targets(
    raw: &str,
    fallback_token: Option<&str>,
) -> Vec<PeerTarget> {
    let mut seen = HashSet::new();
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    let mut remote_hosts_without_inline = HashSet::new();
    let mut has_remote_wss = false;

    for raw_entry in raw.split(',').map(str::trim) {
        if raw_entry.is_empty() {
            continue;
        }
        let (url_part, inline_tok) = match raw_entry.split_once('|') {
            Some((u, t)) => {
                let tok = t.trim();
                (u.trim(), if tok.is_empty() { None } else { Some(tok.to_string()) })
            }
            None => (raw_entry, None),
        };
        if !is_valid_peer_url(url_part) || !seen.insert(url_part.to_string()) {
            continue;
        }
        if url_part.starts_with("wss://") {
            has_remote_wss = true;
            if inline_tok.is_none() {
                remote_hosts_without_inline.insert(extract_host(url_part));
            }
        }
        entries.push((url_part.to_string(), inline_tok));
    }

    let allow_fallback_for_remote = remote_hosts_without_inline.len() <= 1;
    if !allow_fallback_for_remote && fallback_token.is_some() {
        warn!(
            "Refusing to share global SEED_PEER_TOKEN across {} distinct remote hosts; use per-peer `url|token` entries",
            remote_hosts_without_inline.len()
        );
    }

    let mut targets = Vec::new();
    for (url, inline_tok) in entries {
        let token = if let Some(tok) = inline_tok {
            Some(tok)
        } else if url.starts_with("wss://") {
            if allow_fallback_for_remote {
                fallback_token.map(str::to_string)
            } else {
                None
            }
        } else if !has_remote_wss {
            fallback_token.map(str::to_string)
        } else {
            None
        };
        targets.push(PeerTarget { url, token });
    }
    targets
}

fn ensure_ws_endpoint(url: &str) -> String {
    let (base, suffix) = match url.find(['?', '#']) {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, ""),
    };
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let after_scheme = &base[scheme_end..];
    match after_scheme.find('/') {
        None => format!("{base}/ws{suffix}"),
        Some(slash_idx) if after_scheme[slash_idx..].len() == 1 => {
            format!("{base}ws{suffix}")
        }
        Some(_) => url.to_string(),
    }
}

fn validate_kind0_metadata(content: &str) -> Result<(), &'static str> {
    if content.len() > MAX_EVENT_BYTES_DEFAULT {
        return Err("Profile metadata exceeds 2048 byte limit");
    }
    let parsed: serde_json::Value =
        serde_json::from_str(content).map_err(|_| "Kind 0 content must be valid JSON")?;
    let obj = parsed
        .as_object()
        .ok_or("Kind 0 content must be a JSON object")?;

    for (key, value) in obj {
        match key.as_str() {
            "name" | "display_name" | "about" => {
                let text = value
                    .as_str()
                    .ok_or("Profile text fields must be strings")?;
                if !text.trim().is_empty() {
                    sanitize_text(text)?;
                }
            }
            "bot" => {
                if !value.is_boolean() {
                    return Err("Profile bot field must be boolean");
                }
            }
            "operator" => {
                let op = value
                    .as_str()
                    .ok_or("Profile operator field must be a string")?;
                if !is_hex64(op) {
                    return Err("Profile operator must be 64 lowercase hex chars");
                }
            }
            _ => return Err("Kind 0 contains unsupported profile metadata field"),
        }
    }
    Ok(())
}

pub(crate) fn count_leading_zero_bits(hex_id: &str) -> u8 {
    let mut bits: u8 = 0;
    for b in hex_id.bytes() {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => return 0,
        };
        if nibble == 0 {
            bits = bits.saturating_add(4);
        } else {
            bits = bits.saturating_add(nibble.leading_zeros() as u8 - 4);
            break;
        }
    }
    bits
}

/// Verifies a NIP-01 Nostr event's structural bounds, kind allowlist, timestamp window,
/// content sanitization, ID hash, and BIP-340 Schnorr signature.
pub(crate) fn verify_nostr_event(ev: &NostrEvent) -> Result<(), &'static str> {
    if !ALLOWED_KINDS.contains(&ev.kind) {
        return Err("Event kind is not allowed");
    }
    if !is_hex64(&ev.id) {
        return Err("Event id must be 64 lowercase hex characters");
    }
    if !is_hex64(&ev.pubkey) {
        return Err("Event pubkey must be 64 lowercase hex characters");
    }
    if ev.sig.len() != 128 || !ev.sig.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return Err("Event sig must be 128 lowercase hex characters");
    }

    let max_tags = if ev.kind == 3 {
        MAX_FOLLOW_LIST_TAGS
    } else {
        MAX_EVENT_TAGS
    };
    if ev.tags.len() > max_tags {
        return Err("Event exceeds max tag count");
    }
    for tag in &ev.tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_ITEMS
            || tag
                .iter()
                .any(|item| item.chars().count() > MAX_TAG_ITEM_CHARS || has_forbidden_control_chars(item))
        {
            return Err("Event tag exceeds item count, length, or control-char bound");
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if ev.created_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err("Event created_at is too far in the future");
    }
    if ev.created_at < now.saturating_sub(MAX_EVENT_AGE_SECS) {
        return Err("Event created_at is older than 30 days");
    }

    let max_bytes = if ev.kind == 3 {
        MAX_EVENT_BYTES_FOLLOW_LIST
    } else {
        MAX_EVENT_BYTES_DEFAULT
    };
    let wire_json = serde_json::to_string(ev).map_err(|_| "Failed to serialize event")?;
    if wire_json.len() > max_bytes {
        return Err("Event exceeds max serialized byte size");
    }

    match ev.kind {
        0 => validate_kind0_metadata(&ev.content)?,
        1 => {
            sanitize_text(&ev.content)?;
        }
        6 => {
            let e_tag_id = ev
                .tags
                .iter()
                .find(|t| t.first().map(String::as_str) == Some("e"))
                .and_then(|t| t.get(1))
                .filter(|id| is_hex64(id))
                .ok_or("Kind 6 repost missing valid e tag")?;
            if !ev.content.trim().is_empty() {
                if let Ok(embedded) = serde_json::from_str::<NostrEvent>(&ev.content) {
                    if embedded.kind != 1 {
                        return Err("Kind 6 embedded event must be kind 1");
                    }
                    if embedded.id != *e_tag_id {
                        return Err("Kind 6 e tag does not match embedded event id");
                    }
                    if let Some(p_pk) = ev
                        .tags
                        .iter()
                        .find(|t| t.first().map(String::as_str) == Some("p"))
                        .and_then(|t| t.get(1))
                    {
                        if p_pk != &embedded.pubkey {
                            return Err("Kind 6 p tag does not match embedded event pubkey");
                        }
                    }
                    verify_nostr_event(&embedded)?;
                } else {
                    return Err("Kind 6 content must be empty or valid kind 1 JSON");
                }
            }
        }
        10002 => {
            if !ev.content.is_empty() {
                return Err("Kind 10002 must have empty content");
            }
            if ev.tags.len() > 12 {
                return Err("Kind 10002 exceeds max 12 relay tags");
            }
            for tag in &ev.tags {
                let valid = tag.first().map(String::as_str) == Some("r")
                    && tag.get(1).is_some_and(|u| is_public_wss_relay_url(u))
                    && tag.len() <= 3
                    && (tag.len() < 3 || matches!(tag[2].as_str(), "read" | "write"));
                if !valid {
                    return Err("Kind 10002 contains invalid relay r tag");
                }
            }
        }
        1984 => {
            let p_tag = ev.tags.iter().find(|t| t.first().map(String::as_str) == Some("p"));
            if !p_tag.and_then(|t| t.get(1)).is_some_and(|pk| is_hex64(pk)) {
                return Err("Kind 1984 report missing valid p tag");
            }
            if ev.content.len() > 200 {
                return Err("Kind 1984 report note too long");
            }
            if !ev.content.trim().is_empty() {
                sanitize_text(&ev.content)?;
            }
        }
        1985 => {
            let has_ns = ev
                .tags
                .iter()
                .any(|t| t.first().map(String::as_str) == Some("L") && t.get(1).is_some_and(|s| !s.is_empty() && s.len() <= 40));
            let has_lbl = ev
                .tags
                .iter()
                .any(|t| t.first().map(String::as_str) == Some("l") && t.get(1).is_some_and(|s| !s.is_empty() && s.len() <= 40));
            let has_p = ev
                .tags
                .iter()
                .any(|t| t.first().map(String::as_str) == Some("p") && t.get(1).is_some_and(|pk| is_hex64(pk)));
            if !has_ns || !has_lbl || !has_p {
                return Err("Kind 1985 label missing valid L/l/p tags");
            }
            if ev.content.len() > 200 {
                return Err("Kind 1985 label note too long");
            }
            if !ev.content.trim().is_empty() {
                sanitize_text(&ev.content)?;
            }
        }
        _ => {
            if ev.content.len() > MAX_EVENT_BYTES_DEFAULT {
                return Err("Event content exceeds byte limit");
            }
            if has_forbidden_control_chars(&ev.content) {
                return Err("Event content contains forbidden control characters");
            }
        }
    }

    let serialized =
        serde_json::to_string(&(0u8, &ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content))
            .map_err(|_| "Failed to serialize NIP-01 event")?;
    if serialized.len() > max_bytes {
        return Err("Serialized event exceeds max byte limit");
    }

    let expected_id_bytes: [u8; 32] = Sha256::digest(serialized.as_bytes()).into();
    if hex::encode(expected_id_bytes) != ev.id {
        return Err("Event ID does not match NIP-01 SHA-256 hash");
    }

    let pubkey_bytes = hex::decode(&ev.pubkey).map_err(|_| "Invalid hex pubkey")?;
    let vk = VerifyingKey::from_bytes(&pubkey_bytes).map_err(|_| "Invalid secp256k1 pubkey")?;
    let sig_bytes = hex::decode(&ev.sig).map_err(|_| "Invalid hex signature")?;
    let sig =
        Signature::try_from(sig_bytes.as_slice()).map_err(|_| "Invalid BIP-340 signature bytes")?;
    vk.verify_raw(&expected_id_bytes, &sig)
        .map_err(|_| "Invalid BIP-340 Schnorr signature")?;

    Ok(())
}

fn sanitize_log_id(raw_id: &str) -> String {
    raw_id
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(64)
        .collect()
}

pub(crate) fn parse_peer_event(raw: &str) -> Option<NostrEvent> {
    if let Ok(ev) = serde_json::from_str::<NostrEvent>(raw) {
        return Some(ev);
    }
    if let Ok((tag, ev)) = serde_json::from_str::<(String, NostrEvent)>(raw) {
        if tag == "EVENT" {
            return Some(ev);
        }
    }
    if let Ok((tag, _sub_id, ev)) = serde_json::from_str::<(String, String, NostrEvent)>(raw) {
        if tag == "EVENT" {
            return Some(ev);
        }
    }
    None
}

/// Processes a single JSON event payload from a peer seed node:
/// deduplicates, cryptographically verifies, enforces per-pubkey rate limits & optional PoW,
/// avoids local echo loops, caches, and rebroadcasts to WS peers (never SEED_RELAYS).
pub(crate) async fn handle_peer_text_with_limiter(
    raw: &str,
    seen_ids: &Mutex<SeenIds>,
    pubkey_limiter: &Mutex<PubkeyRateLimiter>,
    state: &SeedState,
) -> bool {
    if raw.len() > MAX_PEER_FRAME_BYTES {
        state
            .metrics
            .peer_events_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let Some(ev) = parse_peer_event(raw) else {
        return false;
    };

    if !is_hex64(&ev.id) || !is_hex64(&ev.pubkey) {
        state
            .metrics
            .peer_events_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return false;
    }

    {
        let guard = seen_ids.lock().await;
        if guard.contains(&ev.id) {
            return false;
        }
    }

    {
        let cache_ids = state.cache_ids.read().await;
        if cache_ids.contains(&ev.id) {
            return false;
        }
    }

    if let Err(err) = verify_nostr_event(&ev) {
        warn!("Rejected peer event {}: {err}", sanitize_log_id(&ev.id));
        state
            .metrics
            .peer_events_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return false;
    }

    if state.min_peer_pow_bits > 0 {
        let is_trusted = ev.pubkey == state.pubkey_hex
            || state
                .follows
                .read()
                .await
                .iter()
                .any(|(pk, _)| pk == &ev.pubkey);
        if !is_trusted && count_leading_zero_bits(&ev.id) < state.min_peer_pow_bits {
            state
                .metrics
                .peer_events_dropped_rate_or_pow
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }

    {
        let mut limiter = pubkey_limiter.lock().await;
        if !limiter.check_and_record(&ev.pubkey, Instant::now()) {
            state
                .metrics
                .peer_events_dropped_rate_or_pow
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }

    {
        let mut guard = seen_ids.lock().await;
        if !guard.insert(ev.id.clone()) {
            return false;
        }
    }

    let accepted = cache_and_broadcast_peer(state, ev).await;
    if accepted {
        state
            .metrics
            .peer_events_accepted
            .fetch_add(1, Ordering::Relaxed);
    }
    accepted
}

#[cfg(test)]
pub(crate) async fn handle_peer_text(
    raw: &str,
    seen_ids: &Mutex<SeenIds>,
    state: &SeedState,
) -> bool {
    let limiter = Mutex::new(PubkeyRateLimiter::new(
        MAX_TRACKED_PUBKEYS,
        MAX_PEER_EVENTS_PER_PUBKEY_PER_HOUR,
    ));
    handle_peer_text_with_limiter(raw, seen_ids, &limiter, state).await
}

async fn peer_gossip_loop(
    peer_url: String,
    peer_token: Option<String>,
    seen_ids: Arc<Mutex<SeenIds>>,
    pubkey_limiter: Arc<Mutex<PubkeyRateLimiter>>,
    state: Arc<SeedState>,
) {
    let ws_url = ensure_ws_endpoint(&peer_url);
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_PEER_FRAME_BYTES))
        .max_frame_size(Some(MAX_PEER_FRAME_BYTES));
    let mut ingress_times: VecDeque<Instant> = VecDeque::with_capacity(MAX_PEER_EVENTS_PER_MIN);

    loop {
        let mut request = match ws_url.as_str().into_client_request() {
            Ok(req) => req,
            Err(err) => {
                warn!("Invalid peer WebSocket URL {ws_url}: {err}");
                return;
            }
        };
        if let Some(ref token) = peer_token {
            match format!("Bearer {token}").parse() {
                Ok(header_val) => {
                    request.headers_mut().insert("Authorization", header_val);
                }
                Err(err) => {
                    warn!("Invalid SEED_PEER_TOKEN header value for {ws_url}: {err}");
                    return;
                }
            }
        }

        match tokio_tungstenite::connect_async_with_config(request, Some(ws_config), false).await {
            Ok((ws, _)) => {
                info!("Connected to peer seed {ws_url}");
                let _guard = GaugeGuard::new(&state.metrics.connected_peer_seeds);
                let (mut write, mut read) = ws.split();
                while let Some(frame) = read.next().await {
                    match frame {
                        Ok(TungsteniteMessage::Text(txt)) => {
                            let now = Instant::now();
                            while let Some(&front) = ingress_times.front() {
                                if now.duration_since(front) >= Duration::from_secs(60) {
                                    ingress_times.pop_front();
                                } else {
                                    break;
                                }
                            }
                            if ingress_times.len() >= MAX_PEER_EVENTS_PER_MIN {
                                state
                                    .metrics
                                    .peer_events_dropped_rate_or_pow
                                    .fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            ingress_times.push_back(now);
                            let _ = handle_peer_text_with_limiter(
                                &txt,
                                &seen_ids,
                                &pubkey_limiter,
                                &state,
                            )
                            .await;
                        }
                        Ok(TungsteniteMessage::Ping(payload)) => {
                            use futures_util::SinkExt;
                            if write
                                .send(TungsteniteMessage::Pong(payload))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(TungsteniteMessage::Close(_)) | Err(_) => {
                            warn!("Peer seed {ws_url} disconnected");
                            break;
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => {
                warn!("Peer seed {ws_url} connection failed: {err}");
            }
        }
        tokio::time::sleep(Duration::from_secs(RECONNECT_DELAY_SECS)).await;
    }
}

/// Spawns one WebSocket gossip listener task per valid peer seed URL in `peers_raw`.
/// Remote `wss://` peers require an explicit token (via `SEED_PEER_TOKEN` for single remote
/// host or `url|token` per entry) and are skipped otherwise.
pub(crate) fn spawn_peer_gossip_loops(
    peers_raw: &str,
    peer_token: Option<String>,
    state: Arc<SeedState>,
) {
    let targets = parse_seed_peer_targets(peers_raw, peer_token.as_deref());
    if targets.is_empty() {
        return;
    }

    let seen_ids = Arc::new(Mutex::new(SeenIds::new(MAX_SEEN_EVENT_IDS)));
    let pubkey_limiter = Arc::new(Mutex::new(PubkeyRateLimiter::new(
        MAX_TRACKED_PUBKEYS,
        MAX_PEER_EVENTS_PER_PUBKEY_PER_HOUR,
    )));
    for target in targets {
        if target.url.starts_with("wss://") && target.token.is_none() {
            warn!(
                "Skipping remote peer {}: explicit peer token required for wss:// peers",
                target.url
            );
            continue;
        }
        let seen = Arc::clone(&seen_ids);
        let limiter = Arc::clone(&pubkey_limiter);
        let st = Arc::clone(&state);
        tokio::spawn(peer_gossip_loop(target.url, target.token, seen, limiter, st));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::test_state;
    use k256::schnorr::SigningKey;
    use rand::RngCore;

    fn sign_custom_event(
        signing_key: &SigningKey,
        kind: u16,
        created_at: u64,
        tags: Vec<Vec<String>>,
        content: &str,
    ) -> NostrEvent {
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        let serialized =
            serde_json::to_string(&(0u8, &pubkey, created_at, kind, &tags, content)).unwrap();
        let id_bytes: [u8; 32] = Sha256::digest(serialized.as_bytes()).into();
        let mut aux_rand = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut aux_rand);
        let sig = signing_key.sign_raw(&id_bytes, &aux_rand).unwrap();
        NostrEvent {
            id: hex::encode(id_bytes),
            pubkey,
            created_at,
            kind,
            tags,
            content: content.to_string(),
            sig: hex::encode(sig.to_bytes()),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn parse_seed_peers_filters_invalid_and_insecure_urls() {
        let raw = " wss://seed1.example.com/ws , ws://127.0.0.1:8788/ws , ws://localhost:8789 , \
                   ws://insecure.example.com/ws , http://127.0.0.1:8787/ws , \
                   ws://localhost.evil.com/ws , ws://127.0.0.1.evil.com/ws , \
                   wss://user:pass@seed.example.com/ws , wss:// , , wss://seed1.example.com/ws ";
        let parsed = parse_seed_peers(raw);
        assert_eq!(
            parsed,
            vec![
                "wss://seed1.example.com/ws".to_string(),
                "ws://127.0.0.1:8788/ws".to_string(),
                "ws://localhost:8789".to_string(),
            ]
        );
        assert_eq!(
            ensure_ws_endpoint("ws://localhost:8789"),
            "ws://localhost:8789/ws"
        );
        assert_eq!(
            ensure_ws_endpoint("wss://seed1.example.com/ws"),
            "wss://seed1.example.com/ws"
        );
    }

    #[test]
    fn verify_nostr_event_accepts_valid_and_rejects_tampered_or_stale() {
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let now = now_secs();

        let valid_note = sign_custom_event(
            &key,
            1,
            now,
            vec![vec!["t".to_string(), "zirp".to_string()]],
            "Pure text peer gossip test.",
        );
        assert!(verify_nostr_event(&valid_note).is_ok());

        let valid_profile = sign_custom_event(
            &key,
            0,
            now,
            vec![],
            r#"{"name":"PeerSeed","about":"Pure text seed node","bot":true}"#,
        );
        assert!(verify_nostr_event(&valid_profile).is_ok());

        let mut tampered_content = valid_note.clone();
        tampered_content.content = "Tampered content".to_string();
        assert!(verify_nostr_event(&tampered_content).is_err());

        let mut tampered_sig = valid_note.clone();
        let mut sig_chars: Vec<char> = tampered_sig.sig.chars().collect();
        sig_chars[0] = if sig_chars[0] == '0' { '1' } else { '0' };
        tampered_sig.sig = sig_chars.into_iter().collect();
        assert!(verify_nostr_event(&tampered_sig).is_err());

        let future_ev = sign_custom_event(&key, 1, now + 600, vec![], "Future event");
        assert!(verify_nostr_event(&future_ev).is_err());

        let old_ev = sign_custom_event(
            &key,
            1,
            now.saturating_sub(31 * 24 * 60 * 60),
            vec![],
            "Expired event",
        );
        assert!(verify_nostr_event(&old_ev).is_err());

        let link_ev = sign_custom_event(&key, 1, now, vec![], "Visit https://evil.example now");
        assert!(verify_nostr_event(&link_ev).is_err());

        let bad_profile = sign_custom_event(
            &key,
            0,
            now,
            vec![],
            r#"{"name":"PeerSeed","about":"visit evil.com"}"#,
        );
        assert!(verify_nostr_event(&bad_profile).is_err());
    }

    #[test]
    fn seen_ids_deduplicates_and_evicts_bounded_capacity() {
        let mut seen = SeenIds::new(3);
        assert!(seen.insert("id-1".to_string()));
        assert!(!seen.insert("id-1".to_string()));
        assert!(seen.insert("id-2".to_string()));
        assert!(seen.insert("id-3".to_string()));
        assert!(seen.contains("id-1"));

        // Inserting 4th element evicts oldest ("id-1")
        assert!(seen.insert("id-4".to_string()));
        assert!(!seen.contains("id-1"));
        assert!(seen.contains("id-2"));
        assert!(seen.contains("id-4"));
        assert!(seen.insert("id-1".to_string()));
    }

    #[tokio::test]
    async fn handle_peer_text_caches_once_and_prevents_echo_loops() {
        let state = test_state();
        let seen = Mutex::new(SeenIds::new(100));
        let mut rx = state.tx.subscribe();

        let peer_key = SigningKey::random(&mut rand::rngs::OsRng);
        let ev = sign_custom_event(&peer_key, 1, now_secs(), vec![], "Hello from peer seed.");
        let raw = serde_json::to_string(&ev).unwrap();

        // First delivery: accepted, cached, broadcast
        assert!(handle_peer_text(&raw, &seen, &state).await);
        assert_eq!(state.cache.read().await.len(), 1);
        let broadcast_ev = rx.try_recv().unwrap();
        assert_eq!(broadcast_ev.id, ev.id);

        // Second delivery: deduplicated
        assert!(!handle_peer_text(&raw, &seen, &state).await);
        assert_eq!(state.cache.read().await.len(), 1);
        assert!(rx.try_recv().is_err());

        // Locally originated event echoed back from peer: ignored because already in state.cache
        let local_ev = sign_custom_event(
            &state.signing_key,
            1,
            now_secs(),
            vec![],
            "Local event echoed back.",
        );
        let mut cache = state.cache.write().await;
        let mut cache_ids = state.cache_ids.write().await;
        cache.push_back(local_ev.clone());
        cache_ids.insert(local_ev.id.clone());
        drop(cache_ids);
        drop(cache);
        let local_raw = serde_json::to_string(&local_ev).unwrap();
        assert!(!handle_peer_text(&local_raw, &seen, &state).await);
        assert_eq!(state.cache.read().await.len(), 2);
    }

    #[test]
    fn verify_nostr_event_rejects_disallowed_kinds_and_oversized_tags() {
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let now = now_secs();

        // Private mute list kind: 10000 and unknown kind: 9999 must be rejected
        let mute_ev = sign_custom_event(&key, 10000, now, vec![], "secret");
        assert!(verify_nostr_event(&mute_ev).is_err());

        let unknown_ev = sign_custom_event(&key, 9999, now, vec![], "unknown");
        assert!(verify_nostr_event(&unknown_ev).is_err());

        // > 50 tags must be rejected for kind 1, but kind 3 allows up to 500 tags
        let many_tags: Vec<Vec<String>> = (0..51)
            .map(|i| vec!["t".to_string(), format!("tag-{i}")])
            .collect();
        let oversized_tags_ev = sign_custom_event(&key, 1, now, many_tags, "Valid note");
        assert!(verify_nostr_event(&oversized_tags_ev).is_err());

        let follow_tags: Vec<Vec<String>> = (0..60)
            .map(|i| vec!["p".to_string(), format!("{i:064x}")])
            .collect();
        let valid_follow_ev = sign_custom_event(&key, 3, now, follow_tags, "");
        assert!(verify_nostr_event(&valid_follow_ev).is_ok());

        // Unknown key in kind: 0 must be rejected
        let unknown_k0 = sign_custom_event(
            &key,
            0,
            now,
            vec![],
            r#"{"name":"PeerSeed","url":"https://evil.example"}"#,
        );
        assert!(verify_nostr_event(&unknown_k0).is_err());

        // Allowed NIP-65 kind: 10002 succeeds
        let nip65 = sign_custom_event(
            &key,
            10002,
            now,
            vec![vec!["r".to_string(), "wss://relay.primal.net".to_string()]],
            "",
        );
        assert!(verify_nostr_event(&nip65).is_ok());
    }

    #[test]
    fn parse_seed_peer_targets_scopes_tokens_and_prevents_multi_host_leakage() {
        let targets = parse_seed_peer_targets(
            "wss://seed1.example.com/ws,wss://seed2.example.com/ws|tok2,ws://127.0.0.1:8788/ws",
            Some("global-tok"),
        );
        assert_eq!(targets[0].token.as_deref(), Some("global-tok"));
        assert_eq!(targets[1].token.as_deref(), Some("tok2"));
        // Cleartext ws:// must not receive global token when wss:// peers are present
        assert_eq!(targets[2].token, None);

        // Two distinct remote hosts without inline tokens must NOT receive global fallback
        let multi = parse_seed_peer_targets(
            "wss://seed1.example.com/ws,wss://seed2.example.com/ws",
            Some("global-tok"),
        );
        assert_eq!(multi[0].token, None);
        assert_eq!(multi[1].token, None);
    }

    #[tokio::test]
    async fn handle_peer_text_does_not_mirror_to_relay_tx_and_rate_limits_pubkey() {
        let state = test_state();
        let mut relay_rx = state.relay_tx.subscribe();
        let seen = Mutex::new(SeenIds::new(100));
        let limiter = Mutex::new(PubkeyRateLimiter::new(100, 2));
        let peer_key = SigningKey::random(&mut rand::rngs::OsRng);

        for i in 0..3 {
            let ev = sign_custom_event(&peer_key, 1, now_secs(), vec![], &format!("Peer post {i}"));
            let raw = serde_json::to_string(&ev).unwrap();
            let ok = handle_peer_text_with_limiter(&raw, &seen, &limiter, &state).await;
            assert_eq!(ok, i < 2);
        }
        // Peer events must never be mirrored to public SEED_RELAYS
        assert!(relay_rx.try_recv().is_err());
        assert_eq!(state.metrics.peer_events_accepted.load(Ordering::Relaxed), 2);
        assert_eq!(
            state.metrics.peer_events_dropped_rate_or_pow.load(Ordering::Relaxed),
            1
        );

        // 3-tuple NIP-01 ["EVENT", sub_id, event] relay frame parsing
        let relay_key = SigningKey::random(&mut rand::rngs::OsRng);
        let relay_ev = sign_custom_event(&relay_key, 1, now_secs(), vec![], "Relay follow sync");
        let relay_frame = serde_json::to_string(&("EVENT", "seed-follows", &relay_ev)).unwrap();
        assert_eq!(parse_peer_event(&relay_frame).unwrap().id, relay_ev.id);
        assert!(handle_peer_text_with_limiter(&relay_frame, &seen, &limiter, &state).await);
        assert_eq!(state.metrics.peer_events_accepted.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn verify_nostr_event_verifies_kind_6_embedded_signature_and_public_kind_10002_relays() {
        let signer = SigningKey::random(&mut rand::rngs::OsRng);
        let victim = SigningKey::random(&mut rand::rngs::OsRng);
        let now = now_secs();

        let real_inner = sign_custom_event(&victim, 1, now, vec![], "Real signed post.");
        let valid_repost = sign_custom_event(
            &signer,
            6,
            now,
            vec![
                vec!["e".to_string(), real_inner.id.clone()],
                vec!["p".to_string(), real_inner.pubkey.clone()],
            ],
            &serde_json::to_string(&real_inner).unwrap(),
        );
        assert!(verify_nostr_event(&valid_repost).is_ok());

        // Forged embedded signature must be rejected (RT-01)
        let mut forged_inner = real_inner.clone();
        forged_inner.content = "Forged inner post content".to_string();
        let forged_repost = sign_custom_event(
            &signer,
            6,
            now,
            vec![
                vec!["e".to_string(), forged_inner.id.clone()],
                vec!["p".to_string(), forged_inner.pubkey.clone()],
            ],
            &serde_json::to_string(&forged_inner).unwrap(),
        );
        assert!(verify_nostr_event(&forged_repost).is_err());

        // Mismatched e-tag must be rejected
        let mismatched_tag_repost = sign_custom_event(
            &signer,
            6,
            now,
            vec![vec!["e".to_string(), "11".repeat(32)]],
            &serde_json::to_string(&real_inner).unwrap(),
        );
        assert!(verify_nostr_event(&mismatched_tag_repost).is_err());

        // kind: 10002 must reject private/loopback/IPv6-translation wss URLs (RT-04)
        for bad_relay in [
            "wss://127.0.0.1:8787",
            "wss://[::1]/ws",
            "wss://[::127.0.0.1]/ws",
            "wss://[64:ff9b::127.0.0.1]/ws",
            "wss://192.168.1.10/ws",
        ] {
            let bad_k10002 = sign_custom_event(
                &signer,
                10002,
                now,
                vec![vec!["r".to_string(), bad_relay.to_string()]],
                "",
            );
            assert!(
                verify_nostr_event(&bad_k10002).is_err(),
                "Expected kind: 10002 to reject {bad_relay}"
            );
        }
    }

    #[tokio::test]
    async fn forged_invalid_signatures_do_not_exhaust_victim_pubkey_rate_limit() {
        let state = test_state();
        let seen = Mutex::new(SeenIds::new(100));
        let limiter = Mutex::new(PubkeyRateLimiter::new(100, 1));
        let victim_key = SigningKey::random(&mut rand::rngs::OsRng);

        // 5 invalid-signature frames claiming victim's pubkey must be rejected without consuming quota
        for i in 0..5 {
            let mut forged = sign_custom_event(&victim_key, 1, now_secs(), vec![], &format!("Bogus {i}"));
            forged.sig = "0".repeat(128);
            let raw = serde_json::to_string(&forged).unwrap();
            assert!(!handle_peer_text_with_limiter(&raw, &seen, &limiter, &state).await);
        }

        // Honest victim's first real signed event still succeeds
        let real_ev = sign_custom_event(&victim_key, 1, now_secs(), vec![], "Real victim post");
        let real_raw = serde_json::to_string(&real_ev).unwrap();
        assert!(handle_peer_text_with_limiter(&real_raw, &seen, &limiter, &state).await);
    }
}
