use futures_util::StreamExt;
use k256::schnorr::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, protocol::WebSocketConfig, Message as TungsteniteMessage,
};
use tracing::{info, warn};

use crate::{
    cache_and_broadcast, has_forbidden_control_chars, is_hex64, link_patterns, sanitize_text,
    NostrEvent, SeedState, MAX_RAW_INPUT_BYTES,
};

const MAX_SEEN_EVENT_IDS: usize = 10_000;
const MAX_FUTURE_SKEW_SECS: u64 = 300;
const MAX_EVENT_AGE_SECS: u64 = 30 * 24 * 60 * 60;
const RECONNECT_DELAY_SECS: u64 = 10;
const MAX_PEER_FRAME_BYTES: usize = 16_384;
const MAX_EVENT_SERIALIZED_BYTES: usize = 8_192;
const MAX_EVENT_TAGS: usize = 50;
const MAX_TAG_ITEMS: usize = 8;
const MAX_TAG_ITEM_CHARS: usize = 256;
const MAX_PEER_EVENTS_PER_MIN: usize = 120;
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

/// Parses comma-separated peer WebSocket URLs (`wss://...` or localhost `ws://127.0.0.1...` / `ws://localhost...`),
/// ignoring invalid or insecure URLs and preserving order without duplicates.
pub(crate) fn parse_seed_peers(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut peers = Vec::new();
    for entry in raw.split(',').map(str::trim) {
        if is_valid_peer_url(entry) && seen.insert(entry.to_string()) {
            peers.push(entry.to_string());
        }
    }
    peers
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
    if content.len() > MAX_RAW_INPUT_BYTES {
        return Err("Profile metadata exceeds 4096 byte limit");
    }
    let parsed: serde_json::Value =
        serde_json::from_str(content).map_err(|_| "Kind 0 content must be valid JSON")?;
    let obj = parsed
        .as_object()
        .ok_or("Kind 0 content must be a JSON object")?;

    for (key, value) in obj {
        if let Some(text) = value.as_str() {
            if matches!(key.as_str(), "name" | "display_name" | "about") {
                sanitize_text(text)?;
            } else {
                if text.len() > MAX_RAW_INPUT_BYTES {
                    return Err("Profile field exceeds byte limit");
                }
                if has_forbidden_control_chars(text) {
                    return Err("Profile field contains forbidden control characters");
                }
                for re in link_patterns() {
                    if re.is_match(text) {
                        return Err("Profile metadata cannot contain links or domains");
                    }
                }
            }
        }
    }
    Ok(())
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

    if ev.tags.len() > MAX_EVENT_TAGS {
        return Err("Event exceeds max 50 tags");
    }
    for tag in &ev.tags {
        if tag.len() > MAX_TAG_ITEMS || tag.iter().any(|item| item.chars().count() > MAX_TAG_ITEM_CHARS) {
            return Err("Event tag exceeds item count or length bound");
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

    match ev.kind {
        0 => validate_kind0_metadata(&ev.content)?,
        1 => {
            sanitize_text(&ev.content)?;
        }
        1985 => {
            if !ev.content.trim().is_empty() {
                sanitize_text(&ev.content)?;
            }
        }
        _ => {
            if ev.content.len() > MAX_RAW_INPUT_BYTES {
                return Err("Event content exceeds 4096 byte limit");
            }
            if has_forbidden_control_chars(&ev.content) {
                return Err("Event content contains forbidden control characters");
            }
        }
    }

    let serialized =
        serde_json::to_string(&(0u8, &ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content))
            .map_err(|_| "Failed to serialize NIP-01 event")?;
    if serialized.len() > MAX_EVENT_SERIALIZED_BYTES {
        return Err("Serialized event exceeds 8192 byte limit");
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

fn parse_peer_event(raw: &str) -> Option<NostrEvent> {
    if let Ok(ev) = serde_json::from_str::<NostrEvent>(raw) {
        return Some(ev);
    }
    if let Ok((tag, ev)) = serde_json::from_str::<(String, NostrEvent)>(raw) {
        if tag == "EVENT" {
            return Some(ev);
        }
    }
    None
}

/// Processes a single JSON event payload from a peer seed node:
/// deduplicates, cryptographically verifies, avoids local echo loops, caches, and rebroadcasts.
pub(crate) async fn handle_peer_text(
    raw: &str,
    seen_ids: &Mutex<SeenIds>,
    state: &SeedState,
) -> bool {
    if raw.len() > MAX_PEER_FRAME_BYTES {
        return false;
    }
    let Some(ev) = parse_peer_event(raw) else {
        return false;
    };

    {
        let guard = seen_ids.lock().await;
        if guard.contains(&ev.id) {
            return false;
        }
    }

    if let Err(err) = verify_nostr_event(&ev) {
        warn!("Rejected peer event {}: {err}", sanitize_log_id(&ev.id));
        return false;
    }

    {
        let mut guard = seen_ids.lock().await;
        if !guard.insert(ev.id.clone()) {
            return false;
        }
    }

    let already_cached = {
        let cache_ids = state.cache_ids.read().await;
        cache_ids.contains(&ev.id)
    };
    if already_cached {
        return false;
    }

    let _ = cache_and_broadcast(state, ev).await;
    true
}

async fn peer_gossip_loop(
    peer_url: String,
    peer_token: Option<String>,
    seen_ids: Arc<Mutex<SeenIds>>,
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
                                continue;
                            }
                            ingress_times.push_back(now);
                            let _ = handle_peer_text(&txt, &seen_ids, &state).await;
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
/// Remote `wss://` peers require an explicit `SEED_PEER_TOKEN` and are skipped otherwise.
pub(crate) fn spawn_peer_gossip_loops(
    peers_raw: &str,
    peer_token: Option<String>,
    state: Arc<SeedState>,
) {
    let peers = parse_seed_peers(peers_raw);
    if peers.is_empty() {
        return;
    }

    let seen_ids = Arc::new(Mutex::new(SeenIds::new(MAX_SEEN_EVENT_IDS)));
    for peer_url in peers {
        if peer_url.starts_with("wss://") && peer_token.is_none() {
            warn!("Skipping remote peer {peer_url}: SEED_PEER_TOKEN must be explicitly set for wss:// peers");
            continue;
        }
        let token = peer_token.clone();
        let seen = Arc::clone(&seen_ids);
        let st = Arc::clone(&state);
        tokio::spawn(peer_gossip_loop(peer_url, token, seen, st));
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
            vec![vec!["t".to_string(), "tweeter".to_string()]],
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

        // > 50 tags must be rejected
        let many_tags: Vec<Vec<String>> = (0..51)
            .map(|i| vec!["t".to_string(), format!("tag-{i}")])
            .collect();
        let oversized_tags_ev = sign_custom_event(&key, 1, now, many_tags, "Valid note");
        assert!(verify_nostr_event(&oversized_tags_ev).is_err());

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
}
