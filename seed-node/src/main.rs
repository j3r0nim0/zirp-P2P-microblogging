use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, State,
    },
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use bech32::{FromBase32, ToBase32, Variant};
use futures_util::{SinkExt, StreamExt};
use k256::schnorr::SigningKey;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, Mutex, RwLock, Semaphore};
use tokio_tungstenite::tungstenite::{
    protocol::WebSocketConfig, Message as TungsteniteMessage,
};
use tracing::{debug, info, warn};
use unicode_normalization::UnicodeNormalization;

mod p2p;
mod storage;
use storage::{SeedStorage, DEFAULT_MAX_DB_BYTES};

pub(crate) const MAX_RAW_INPUT_BYTES: usize = 4096;
const MAX_POST_CHARS: usize = 500;
const MAX_POST_UTF8_BYTES: usize = 2000;
const MAX_CACHED_EVENTS: usize = 10_000;
const MAX_CONCURRENT_WS: usize = 32;
const MAX_POST_BODY_BYTES: usize = 8 * 1024;
const MAX_POSTS_PER_MIN: usize = 30;
const MAX_FOLLOWS: usize = 500;
const MIN_API_TOKEN_LEN: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

#[derive(Debug, Deserialize)]
struct BotPostRequest {
    content: String,
    reply_to_id: Option<String>,
    reply_to_pubkey: Option<String>,
    mention_pubkey: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FollowRequest {
    target_pubkey: String,
    action: Option<String>,
    marker: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProfileRequest {
    name: Option<String>,
    about: Option<String>,
    operator: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LabelRequest {
    target_pubkey: String,
    label: String,
    namespace: Option<String>,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct InfoResponse {
    pubkey_hex: String,
    npub: String,
    cached_events: usize,
    follows_count: usize,
    invite_url: String,
    db_used_bytes: u64,
    max_db_bytes: u64,
    connected_peer_seeds: usize,
    connected_relays: usize,
    active_ws_subscribers: usize,
    peer_events_accepted: u64,
    peer_events_rejected_invalid: u64,
    peer_events_dropped_rate_or_pow: u64,
    api_rate_limit_drops: u64,
}

#[derive(Debug, Serialize)]
struct FollowEdgeDto {
    pubkey: String,
    marker: Option<String>,
}

#[derive(Debug, Serialize)]
struct FollowsResponse {
    follows: Vec<FollowEdgeDto>,
}

#[derive(Debug, Serialize)]
struct BotPostResponse {
    accepted: bool,
    event: NostrEvent,
    cached_events: usize,
}

#[derive(Default)]
pub(crate) struct SeedMetrics {
    pub(crate) connected_peer_seeds: AtomicUsize,
    pub(crate) connected_relays: AtomicUsize,
    pub(crate) peer_events_accepted: AtomicU64,
    pub(crate) peer_events_rejected_invalid: AtomicU64,
    pub(crate) peer_events_dropped_rate_or_pow: AtomicU64,
    pub(crate) api_rate_limit_drops: AtomicU64,
}

pub(crate) struct GaugeGuard<'a>(&'a AtomicUsize);

impl<'a> GaugeGuard<'a> {
    pub(crate) fn new(gauge: &'a AtomicUsize) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        Self(gauge)
    }
}

impl Drop for GaugeGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct SeedState {
    pub(crate) signing_key: SigningKey,
    pub(crate) pubkey_hex: String,
    pub(crate) npub: String,
    pub(crate) api_token: String,
    pub(crate) ws_read_token: Option<String>,
    pub(crate) public_ws_host: Option<String>,
    pub(crate) min_peer_pow_bits: u8,
    pub(crate) max_db_bytes: u64,
    pub(crate) metrics: SeedMetrics,
    pub(crate) cache: RwLock<VecDeque<NostrEvent>>,
    pub(crate) cache_ids: RwLock<HashSet<String>>,
    pub(crate) follows: RwLock<Vec<(String, Option<String>)>>,
    pub(crate) storage: Arc<SeedStorage>,
    pub(crate) tx: broadcast::Sender<NostrEvent>,
    pub(crate) relay_tx: broadcast::Sender<NostrEvent>,
    pub(crate) ws_semaphore: Arc<Semaphore>,
    pub(crate) post_timestamps: Mutex<VecDeque<Instant>>,
    pub(crate) listen_port: u16,
}

fn parse_signing_key(raw: &str) -> Result<SigningKey, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Signing key cannot be empty");
    }

    let bytes = if trimmed.to_ascii_lowercase().starts_with("nsec1") {
        let (hrp, data, _variant) =
            bech32::decode(trimmed).map_err(|_| "Invalid bech32 nsec key")?;
        if hrp != "nsec" {
            return Err("Invalid bech32 HRP (expected nsec)");
        }
        Vec::<u8>::from_base32(&data).map_err(|_| "Invalid base32 payload in nsec")?
    } else {
        hex::decode(trimmed).map_err(|_| "Invalid hex signing key")?
    };

    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Signing key must be exactly 32 bytes")?;
    SigningKey::from_bytes(&arr).map_err(|_| "Invalid secp256k1 scalar")
}

fn encode_npub(pubkey_bytes: &[u8]) -> Result<String, &'static str> {
    bech32::encode("npub", pubkey_bytes.to_base32(), Variant::Bech32)
        .map_err(|_| "Failed to encode npub")
}

fn encode_nsec(signing_key: &SigningKey) -> Result<String, &'static str> {
    let raw: [u8; 32] = signing_key.to_bytes().into();
    bech32::encode("nsec", raw.as_slice().to_base32(), Variant::Bech32)
        .map_err(|_| "Failed to encode nsec")
}

fn resolve_api_token(env_val: Option<&str>) -> Result<String, &'static str> {
    match env_val {
        None => {
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            Ok(hex::encode(bytes))
        }
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.len() < MIN_API_TOKEN_LEN {
                return Err("SEED_API_TOKEN must be at least 16 non-whitespace characters");
            }
            Ok(trimmed.to_string())
        }
    }
}

fn resolve_optional_ws_read_token(env_val: Option<&str>) -> Result<Option<String>, &'static str> {
    match env_val {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.len() < MIN_API_TOKEN_LEN {
                return Err("SEED_WS_READ_TOKEN must be at least 16 non-whitespace characters");
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

fn load_or_create_signing_key_from(
    env_nsec: Option<&str>,
    key_file: &Path,
) -> Result<(SigningKey, String), String> {
    if let Some(raw) = env_nsec.map(str::trim).filter(|s| !s.is_empty()) {
        let key = parse_signing_key(raw).map_err(|e| format!("Invalid SEED_NSEC: {e}"))?;
        return Ok((key, "env:SEED_NSEC".to_string()));
    }

    if key_file.exists() {
        let contents = fs::read_to_string(key_file)
            .map_err(|e| format!("Failed to read keyfile {}: {e}", key_file.display()))?;
        let key = parse_signing_key(&contents)
            .map_err(|e| format!("Invalid keyfile {}: {e}", key_file.display()))?;
        return Ok((key, format!("file:{}", key_file.display())));
    }

    if let Some(parent) = key_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create parent dir {}: {e}", parent.display()))?;
    }

    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let nsec = encode_nsec(&key).map_err(|e| e.to_string())?;

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(key_file)
        .map_err(|e| format!("Failed to create keyfile {}: {e}", key_file.display()))?;
    writeln!(file, "{nsec}")
        .map_err(|e| format!("Failed to write keyfile {}: {e}", key_file.display()))?;

    Ok((key, format!("created:{}", key_file.display())))
}

fn load_or_create_signing_key() -> Result<(SigningKey, String), String> {
    let env_nsec = std::env::var("SEED_NSEC").ok();
    let key_file_str =
        std::env::var("SEED_KEY_FILE").unwrap_or_else(|_| "seed-node.key".to_string());
    load_or_create_signing_key_from(env_nsec.as_deref(), Path::new(&key_file_str))
}

/// Constant-time byte comparison for Bearer token verification.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Rejects missing, duplicate, or non-localhost Host headers (blocks DNS rebinding).
fn validate_local_host(headers: &HeaderMap, port: u16) -> Result<(), (StatusCode, &'static str)> {
    let hosts: Vec<&str> = headers
        .get_all("host")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if hosts.len() != 1 {
        return Err((StatusCode::BAD_REQUEST, "Exactly one Host header is required"));
    }
    let allowed_ip = format!("127.0.0.1:{port}");
    let allowed_name = format!("localhost:{port}");
    if hosts[0] == allowed_ip || hosts[0] == allowed_name {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "Invalid Host header (localhost only)"))
    }
}

/// Requires non-empty `Authorization: Bearer <token>` plus strict localhost Host check.
fn require_auth(
    headers: &HeaderMap,
    expected_token: &str,
    port: u16,
) -> Result<(), (StatusCode, &'static str)> {
    validate_local_host(headers, port)?;
    if expected_token.trim().is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token"));
    }
    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !provided.is_empty() && constant_time_eq(provided.as_bytes(), expected_token.as_bytes()) {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token"))
    }
}

/// Authorizes `GET /ws`: localhost accepts `ws_read_token` or `api_token`;
/// configured `SEED_PUBLIC_WS_HOST` accepts ONLY `SEED_WS_READ_TOKEN` (never the admin token).
fn require_ws_auth(headers: &HeaderMap, state: &SeedState) -> Result<bool, (StatusCode, &'static str)> {
    let hosts: Vec<&str> = headers
        .get_all("host")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if hosts.len() != 1 {
        return Err((StatusCode::BAD_REQUEST, "Exactly one Host header is required"));
    }
    let host = hosts[0];
    let allowed_ip = format!("127.0.0.1:{}", state.listen_port);
    let allowed_name = format!("localhost:{}", state.listen_port);
    let is_local = host == allowed_ip || host == allowed_name;
    let is_public_ws = !is_local && state.public_ws_host.as_deref() == Some(host);

    if !is_local && !is_public_ws {
        return Err((StatusCode::FORBIDDEN, "Invalid Host header"));
    }

    let provided = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if provided.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token"));
    }

    if is_local {
        let matches_admin = !state.api_token.trim().is_empty()
            && constant_time_eq(provided.as_bytes(), state.api_token.as_bytes());
        let matches_ws_read = state
            .ws_read_token
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .is_some_and(|t| constant_time_eq(provided.as_bytes(), t.as_bytes()));
        if matches_admin || matches_ws_read {
            return Ok(true);
        }
    } else if let Some(ref ws_tok) = state.ws_read_token {
        if !ws_tok.trim().is_empty() && constant_time_eq(provided.as_bytes(), ws_tok.as_bytes()) {
            return Ok(false);
        }
    }

    Err((StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token"))
}

pub(crate) fn link_patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"[A-Za-z][A-Za-z0-9+.-]{1,15}://").unwrap(),
            Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(?:magnet|ipfs|ipns|ftp|ftps|ws|wss|file|data|javascript|vbscript|mailto|tel):").unwrap(),
            Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(?:sms|bitcoin|lightning|ethereum|solana|nostr|web\+nostr|geo):[A-Za-z0-9+?/]+").unwrap(),
            Regex::new(r"(?i)(?:^|[^A-Za-z0-9])www\.").unwrap(),
            Regex::new(r"(?i)\.onion(?:$|[^A-Za-z0-9])").unwrap(),
            Regex::new(r"(?i)(?:\[\s*(?:dot|\.)\s*\]|\(\s*(?:dot|\.)\s*\)|\{\s*(?:dot|\.)\s*\}|[ \t]+dot[ \t]+)").unwrap(),
            Regex::new(r"(?i)(?:^|[^A-Za-z0-9])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?[\u{3002}\u{FE52}](?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,32})(?:$|[^A-Za-z0-9])").unwrap(),
            Regex::new(r"(?:^|[^0-9])(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:$|[^0-9])").unwrap(),
            Regex::new(r"\[[0-9A-Fa-f:]*:[0-9A-Fa-f:]*\]").unwrap(),
            Regex::new(r"(?:^|[^0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:)(?:$|[^0-9A-Fa-f:])").unwrap(),
            Regex::new(r"(?i)(?:^|[^A-Za-z0-9])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,32})(?:$|[^A-Za-z0-9])").unwrap(),
        ]
    })
}

fn forbidden_unicode_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}\u{E0000}-\u{E007F}]").unwrap())
}

pub(crate) fn has_forbidden_control_chars(s: &str) -> bool {
    forbidden_unicode_re()
        .find_iter(s)
        .any(|m| m.as_str() != "\n")
}

/// Hardened NFKC text sanitizer aligned 1:1 with `web/src/lib/sanitizer.ts` to eliminate parser differentials.
pub(crate) fn sanitize_text(raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_RAW_INPUT_BYTES {
        return Err("Raw input exceeds 4096 byte limit");
    }
    let unix_lines = raw.replace("\r\n", "\n").replace('\r', "\n");
    let normalized: String = unix_lines.nfkc().collect::<String>().trim().to_string();
    if normalized.is_empty() {
        return Err("Post cannot be empty");
    }
    if normalized.chars().count() > MAX_POST_CHARS {
        return Err("Exceeds 500 character limit");
    }
    if normalized.len() > MAX_POST_UTF8_BYTES {
        return Err("UTF-8 byte length exceeds limit");
    }
    if has_forbidden_control_chars(&normalized) {
        return Err("Contains forbidden control, zero-width, or bidi characters");
    }
    for re in link_patterns() {
        if re.is_match(&normalized) {
            return Err("Links, domains, IP addresses, and obfuscated URLs are not allowed");
        }
    }
    Ok(normalized)
}

/// Signs a spec-compliant Nostr NIP-01 event using BIP-340 `sign_raw`
/// (signs the raw 32-byte SHA-256 event ID directly without double-hashing).
fn sign_nostr_event(
    state: &SeedState,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<NostrEvent, &'static str> {
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let serialized = serde_json::to_string(&(0u8, &state.pubkey_hex, created_at, kind, &tags, &content))
        .map_err(|_| "Failed to serialize NIP-01 event")?;
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    let id_bytes: [u8; 32] = hasher.finalize().into();
    let id = hex::encode(id_bytes);

    let mut aux_rand = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut aux_rand);
    let sig = state
        .signing_key
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|_| "BIP-340 Schnorr signing failed")?;

    Ok(NostrEvent {
        id,
        pubkey: state.pubkey_hex.clone(),
        created_at,
        kind,
        tags,
        content,
        sig: hex::encode(sig.to_bytes()),
    })
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn sign_bot_event_with_tags(
    state: &SeedState,
    content: String,
    reply_to_id: Option<&str>,
    reply_to_pubkey: Option<&str>,
    mention_pubkey: Option<&str>,
) -> Result<NostrEvent, &'static str> {
    let mut tags = vec![
        vec!["bot".to_string(), "true".to_string()],
        vec!["t".to_string(), "zirp-bot".to_string()],
    ];

    if let Some(eid) = reply_to_id.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = eid.to_ascii_lowercase();
        if !is_hex64(&lower) {
            return Err("reply_to_id must be a 64-char hex event id");
        }
        tags.push(vec!["e".to_string(), lower, String::new(), "reply".to_string()]);
    }

    let mut seen_p: Vec<String> = Vec::new();
    for raw_pk in [reply_to_pubkey, mention_pubkey].into_iter().flatten() {
        let trimmed = raw_pk.trim();
        if trimmed.is_empty() {
            continue;
        }
        let hex_pk = parse_pubkey_hex(trimmed)?;
        if !seen_p.contains(&hex_pk) {
            seen_p.push(hex_pk.clone());
            tags.push(vec!["p".to_string(), hex_pk]);
        }
    }

    sign_nostr_event(state, 1, tags, content)
}

#[cfg(test)]
fn sign_bot_event(state: &SeedState, content: String) -> Result<NostrEvent, &'static str> {
    sign_bot_event_with_tags(state, content, None, None, None)
}

fn sign_follow_list_event(
    state: &SeedState,
    follows: &[(String, Option<String>)],
) -> Result<NostrEvent, &'static str> {
    let tags = follows
        .iter()
        .map(|(pk, marker)| match marker {
            Some(m) => vec!["p".to_string(), pk.clone(), String::new(), m.clone()],
            None => vec!["p".to_string(), pk.clone()],
        })
        .collect();
    sign_nostr_event(state, 3, tags, String::new())
}

fn is_valid_label_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn sign_mod_label_event(
    state: &SeedState,
    target_pubkey: String,
    label: String,
    namespace: String,
    reason: String,
) -> Result<NostrEvent, &'static str> {
    let target = target_pubkey.trim().to_ascii_lowercase();
    if target.len() != 64 || !target.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return Err("target_pubkey must be a 64-char hex pubkey");
    }
    let clean_label = label.trim().to_string();
    let clean_ns = namespace.trim().to_string();
    if !is_valid_label_token(&clean_label) || !is_valid_label_token(&clean_ns) {
        return Err("label and namespace must be 1..=40 alphanumeric, - or _ characters");
    }
    let clean_reason = if reason.trim().is_empty() {
        String::new()
    } else {
        sanitize_text(&reason)?
    };

    sign_nostr_event(
        state,
        1985,
        vec![
            vec!["L".to_string(), clean_ns.clone()],
            vec!["l".to_string(), clean_label, clean_ns],
            vec!["p".to_string(), target],
        ],
        clean_reason,
    )
}

fn parse_pubkey_hex(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Public key cannot be empty");
    }

    let bytes = if trimmed.to_ascii_lowercase().starts_with("npub1") {
        let (hrp, data, _variant) =
            bech32::decode(trimmed).map_err(|_| "Invalid bech32 npub key")?;
        if hrp != "npub" {
            return Err("Invalid bech32 HRP (expected npub)");
        }
        Vec::<u8>::from_base32(&data).map_err(|_| "Invalid base32 payload in npub")?
    } else {
        hex::decode(trimmed).map_err(|_| "Invalid hex public key")?
    };

    if bytes.len() != 32 {
        return Err("Public key must be exactly 32 bytes");
    }

    Ok(hex::encode(bytes))
}

fn build_bot_profile_event_with_overrides(
    state: &SeedState,
    name_override: Option<&str>,
    about_override: Option<&str>,
    operator_raw: Option<&str>,
) -> Result<NostrEvent, &'static str> {
    let raw_name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            std::env::var("SEED_BOT_NAME").unwrap_or_else(|_| "ZirpSeedBot".to_string())
        });
    let raw_about = about_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            std::env::var("SEED_BOT_ABOUT")
                .unwrap_or_else(|_| "Automated plain-text feed from a ZIRP P2P seed node.".to_string())
        });
    let name = sanitize_text(&raw_name).unwrap_or_else(|_| "ZirpSeedBot".to_string());
    let about = sanitize_text(&raw_about)
        .unwrap_or_else(|_| "Automated plain-text feed.".to_string());

    let mut meta = serde_json::Map::new();
    meta.insert("name".to_string(), serde_json::Value::String(name));
    meta.insert("about".to_string(), serde_json::Value::String(about));
    meta.insert("bot".to_string(), serde_json::Value::Bool(true));

    if let Some(op_raw) = operator_raw.map(str::trim).filter(|s| !s.is_empty()) {
        match parse_pubkey_hex(op_raw) {
            Ok(op_hex) => {
                meta.insert("operator".to_string(), serde_json::Value::String(op_hex));
            }
            Err(err) => {
                warn!("Ignoring invalid SEED_BOT_OPERATOR: {err}");
            }
        }
    }

    let content = serde_json::Value::Object(meta).to_string();

    sign_nostr_event(
        state,
        0,
        vec![
            vec!["bot".to_string(), "true".to_string()],
            vec!["t".to_string(), "zirp-bot".to_string()],
        ],
        content,
    )
}

fn build_bot_profile_event_with_operator(
    state: &SeedState,
    operator_raw: Option<&str>,
) -> Result<NostrEvent, &'static str> {
    build_bot_profile_event_with_overrides(state, None, None, operator_raw)
}

fn build_bot_profile_event(state: &SeedState) -> Result<NostrEvent, &'static str> {
    let operator_raw = std::env::var("SEED_BOT_OPERATOR").ok();
    build_bot_profile_event_with_operator(state, operator_raw.as_deref())
}

async fn relay_publisher_loop(
    relay_url: String,
    profile_state: Arc<RwLock<NostrEvent>>,
    state: Arc<SeedState>,
    seen_ids: Arc<Mutex<p2p::SeenIds>>,
    pubkey_limiter: Arc<Mutex<p2p::PubkeyRateLimiter>>,
    sync_follows: bool,
) {
    let mut rx = state.relay_tx.subscribe();
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(16_384))
        .max_frame_size(Some(16_384));
    loop {
        match tokio_tungstenite::connect_async_with_config(&relay_url, Some(ws_config), false)
            .await
        {
            Ok((ws, _)) => {
                info!("Connected to Nostr relay {relay_url}");
                let _guard = GaugeGuard::new(&state.metrics.connected_relays);
                let (mut write, mut read) = ws.split();
                let profile_event = profile_state.read().await.clone();
                if let Ok(msg) = serde_json::to_string(&serde_json::json!(["EVENT", profile_event])) {
                    if write.send(TungsteniteMessage::Text(msg.into())).await.is_err() {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                }
                if sync_follows {
                    let follow_authors: Vec<String> = {
                        let guard = state.follows.read().await;
                        guard.iter().take(50).map(|(pk, _)| pk.clone()).collect()
                    };
                    if !follow_authors.is_empty() {
                        let since = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                            .saturating_sub(7 * 86_400);
                        if let Ok(req_msg) = serde_json::to_string(&serde_json::json!([
                            "REQ",
                            "seed-follows",
                            {
                                "kinds": [0, 1, 3, 6, 1984, 1985, 10002],
                                "authors": follow_authors,
                                "since": since,
                                "limit": 100
                            }
                        ])) {
                            let _ = write.send(TungsteniteMessage::Text(req_msg.into())).await;
                        }
                    }
                }
                let mut relay_ingress_times: VecDeque<Instant> = VecDeque::with_capacity(240);
                loop {
                    tokio::select! {
                        recv_res = rx.recv() => {
                            match recv_res {
                                Ok(ev) => {
                                    if let Ok(msg) = serde_json::to_string(&serde_json::json!(["EVENT", ev])) {
                                        if write.send(TungsteniteMessage::Text(msg.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => return,
                            }
                        }
                        frame = read.next() => {
                            match frame {
                                Some(Ok(TungsteniteMessage::Text(txt))) => {
                                    let now = Instant::now();
                                    while let Some(&front) = relay_ingress_times.front() {
                                        if now.duration_since(front) >= Duration::from_secs(60) {
                                            relay_ingress_times.pop_front();
                                        } else {
                                            break;
                                        }
                                    }
                                    if relay_ingress_times.len() >= 240 {
                                        state
                                            .metrics
                                            .peer_events_dropped_rate_or_pow
                                            .fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    relay_ingress_times.push_back(now);

                                    if sync_follows && txt.trim_start().starts_with("[\"EVENT\"") {
                                        if let Some(ev) = p2p::parse_peer_event(&txt) {
                                            let is_followed = {
                                                let guard = state.follows.read().await;
                                                guard.iter().any(|(pk, _)| pk == &ev.pubkey)
                                            };
                                            if is_followed {
                                                let _ = p2p::handle_peer_text_with_limiter(
                                                    &txt,
                                                    &seen_ids,
                                                    &pubkey_limiter,
                                                    &state,
                                                )
                                                .await;
                                                continue;
                                            }
                                        }
                                    }
                                    let safe: String = txt
                                        .chars()
                                        .filter(|c| !c.is_control())
                                        .take(240)
                                        .collect();
                                    let trimmed = txt.trim_start();
                                    if trimmed.starts_with("[\"NOTICE\"")
                                        || (trimmed.starts_with("[\"OK\"") && trimmed.contains(",false,"))
                                    {
                                        warn!("Relay {relay_url} <- {safe}");
                                    } else {
                                        debug!("Relay {relay_url} <- {safe}");
                                    }
                                }
                                Some(Ok(TungsteniteMessage::Ping(payload))) => {
                                    if write.send(TungsteniteMessage::Pong(payload)).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(TungsteniteMessage::Close(_))) | Some(Err(_)) | None => {
                                    warn!("Relay {relay_url} disconnected");
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(err) => {
                warn!("Relay {relay_url} connection failed: {err}");
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn dashboard(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
) -> Result<Html<String>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    let count = state.cache.read().await.len();
    let follows_count = state.follows.read().await.len();
    let storage_for_size = Arc::clone(&state.storage);
    let db_used_bytes = tokio::task::spawn_blocking(move || storage_for_size.used_size_bytes())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let active_ws = MAX_CONCURRENT_WS.saturating_sub(state.ws_semaphore.available_permits());
    let connected_peers = state.metrics.connected_peer_seeds.load(Ordering::Relaxed);
    let connected_relays = state.metrics.connected_relays.load(Ordering::Relaxed);
    let accepted = state.metrics.peer_events_accepted.load(Ordering::Relaxed);
    let rejected = state.metrics.peer_events_rejected_invalid.load(Ordering::Relaxed);
    let dropped_rate = state.metrics.peer_events_dropped_rate_or_pow.load(Ordering::Relaxed);
    let api_drops = state.metrics.api_rate_limit_drops.load(Ordering::Relaxed);
    let used_mb = db_used_bytes as f64 / (1024.0 * 1024.0);
    let cap_mb = state.max_db_bytes as f64 / (1024.0 * 1024.0);
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>ZIRP Hybrid Seed Node</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #09090b; color: #f4f4f5; padding: 2rem; max-width: 720px; margin: 0 auto; }}
    code {{ background: #18181b; padding: 0.2rem 0.4rem; border-radius: 4px; font-size: 0.85rem; word-break: break-all; }}
    .card {{ border: 1px solid #27272a; border-radius: 12px; padding: 1.25rem; background: #111113; margin-bottom: 1rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem; margin-top: 0.75rem; }}
    .metric {{ border: 1px solid #27272a; border-radius: 8px; padding: 0.65rem 0.8rem; background: #09090b; }}
    .label {{ display: block; font-size: 0.75rem; color: #a1a1aa; }}
    .value {{ font-size: 1rem; font-weight: 600; color: #f4f4f5; }}
  </style>
</head>
<body>
  <h1>ZIRP Hybrid Seed Node</h1>
  <div class="card">
    <p><strong>Status:</strong> Running (localhost-only API)</p>
    <p><strong>Bot npub:</strong> <code>{}</code></p>
    <p><strong>Bot Pubkey:</strong> <code>{}</code></p>
    <div class="grid">
      <div class="metric"><span class="label">Cached Events</span><span class="value">{} / {}</span></div>
      <div class="metric"><span class="label">SQLite Disk Usage</span><span class="value">{:.2} MB / {:.0} MB</span></div>
      <div class="metric"><span class="label">Connected Relays / Peers</span><span class="value">{} relays · {} peers</span></div>
      <div class="metric"><span class="label">Active /ws Subscribers</span><span class="value">{} / {}</span></div>
      <div class="metric"><span class="label">Followed Pubkeys</span><span class="value">{}</span></div>
      <div class="metric"><span class="label">Peer Events (Accepted / Invalid / Rate)</span><span class="value">{} / {} / {} (API 429: {})</span></div>
    </div>
    <p><strong>Endpoints:</strong> <code>GET /health</code>, <code>GET /info</code>, <code>GET /events</code>, <code>POST /post</code> (Bearer auth), <code>GET /ws</code> (Bearer auth)</p>
  </div>
</body>
</html>"#,
        state.npub,
        state.pubkey_hex,
        count,
        MAX_CACHED_EVENTS,
        used_mb,
        cap_mb,
        connected_relays,
        connected_peers,
        active_ws,
        MAX_CONCURRENT_WS,
        follows_count,
        accepted,
        rejected,
        dropped_rate,
        api_drops
    );
    Ok(Html(html))
}

async fn health(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
) -> Result<Json<HealthResponse>, (StatusCode, &'static str)> {
    validate_local_host(&headers, state.listen_port)?;
    Ok(Json(HealthResponse { status: "ok" }))
}

fn build_public_invite_url(raw_base: Option<&str>, npub: &str) -> String {
    let fallback = format!("nostr:{npub}");
    let Some(base) = raw_base
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
    else {
        return fallback;
    };

    if base
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '?' | '#'))
    {
        warn!("Ignoring invalid SEED_PUBLIC_APP_URL; falling back to nostr: URI");
        return fallback;
    }

    let valid = if let Some(rest) = base.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        !authority.is_empty()
    } else if let Some(rest) = base.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
    } else {
        false
    };

    if !valid {
        warn!("Ignoring invalid SEED_PUBLIC_APP_URL; falling back to nostr: URI");
        return fallback;
    }

    format!("{base}/?follow={npub}")
}

async fn info_endpoint(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
) -> Result<Json<InfoResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    let cached_events = state.cache.read().await.len();
    let follows_count = state.follows.read().await.len();
    let storage_for_size = Arc::clone(&state.storage);
    let db_used_bytes = tokio::task::spawn_blocking(move || storage_for_size.used_size_bytes())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let invite_url = build_public_invite_url(
        std::env::var("SEED_PUBLIC_APP_URL").ok().as_deref(),
        &state.npub,
    );
    Ok(Json(InfoResponse {
        pubkey_hex: state.pubkey_hex.clone(),
        npub: state.npub.clone(),
        cached_events,
        follows_count,
        invite_url,
        db_used_bytes,
        max_db_bytes: state.max_db_bytes,
        connected_peer_seeds: state.metrics.connected_peer_seeds.load(Ordering::Relaxed),
        connected_relays: state.metrics.connected_relays.load(Ordering::Relaxed),
        active_ws_subscribers: MAX_CONCURRENT_WS
            .saturating_sub(state.ws_semaphore.available_permits()),
        peer_events_accepted: state.metrics.peer_events_accepted.load(Ordering::Relaxed),
        peer_events_rejected_invalid: state
            .metrics
            .peer_events_rejected_invalid
            .load(Ordering::Relaxed),
        peer_events_dropped_rate_or_pow: state
            .metrics
            .peer_events_dropped_rate_or_pow
            .load(Ordering::Relaxed),
        api_rate_limit_drops: state.metrics.api_rate_limit_drops.load(Ordering::Relaxed),
    }))
}

async fn list_follows(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
) -> Result<Json<FollowsResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    let follows = state.follows.read().await;
    let dto = follows
        .iter()
        .map(|(pubkey, marker)| FollowEdgeDto {
            pubkey: pubkey.clone(),
            marker: marker.clone(),
        })
        .collect();
    Ok(Json(FollowsResponse { follows: dto }))
}

async fn list_events(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
) -> Result<Json<Vec<NostrEvent>>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    let cache = state.cache.read().await;
    let items: Vec<NostrEvent> = cache.iter().rev().take(100).cloned().collect();
    Ok(Json(items))
}

async fn check_post_rate_limit(state: &SeedState) -> Result<(), (StatusCode, &'static str)> {
    let mut times = state.post_timestamps.lock().await;
    let now = Instant::now();
    while let Some(&front) = times.front() {
        if now.duration_since(front) >= Duration::from_secs(60) {
            times.pop_front();
        } else {
            break;
        }
    }
    if times.len() >= MAX_POSTS_PER_MIN {
        state
            .metrics
            .api_rate_limit_drops
            .fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded (max 30 posts/min)"));
    }
    times.push_back(now);
    Ok(())
}

pub(crate) async fn cache_and_broadcast_inner(
    state: &SeedState,
    event: NostrEvent,
    mirror_to_relays: bool,
) -> (bool, usize) {
    let storage = Arc::clone(&state.storage);
    let ev_for_db = event.clone();
    let self_pk = state.pubkey_hex.clone();
    let max_db_bytes = state.max_db_bytes;
    let inserted = match tokio::task::spawn_blocking(move || {
        storage.save_event_with_caps(&ev_for_db, MAX_CACHED_EVENTS, max_db_bytes, &self_pk)
    })
    .await
    {
        Ok(Ok(ins)) => ins,
        Ok(Err(err)) => {
            warn!("Failed to persist event {}: {err}", event.id);
            true
        }
        Err(err) => {
            warn!("SQLite save_event task panicked: {err}");
            true
        }
    };

    if !inserted {
        let count = state.cache.read().await.len();
        return (false, count);
    }

    let cached_events = {
        let mut cache = state.cache.write().await;
        let mut cache_ids = state.cache_ids.write().await;
        if matches!(event.kind, 0 | 3 | 10002) {
            cache.retain(|old| {
                let replace = old.pubkey == event.pubkey && old.kind == event.kind;
                if replace {
                    cache_ids.remove(&old.id);
                }
                !replace
            });
        }
        if !cache_ids.contains(&event.id) {
            if cache.len() >= MAX_CACHED_EVENTS {
                if let Some(idx) = cache.iter().position(|e| e.pubkey != state.pubkey_hex) {
                    if let Some(evicted) = cache.remove(idx) {
                        cache_ids.remove(&evicted.id);
                    }
                } else if let Some(evicted) = cache.pop_front() {
                    cache_ids.remove(&evicted.id);
                }
            }
            cache_ids.insert(event.id.clone());
            cache.push_back(event.clone());
        }
        cache.len()
    };

    let _ = state.tx.send(event.clone());
    if mirror_to_relays {
        let _ = state.relay_tx.send(event);
    }

    (true, cached_events)
}

pub(crate) async fn cache_and_broadcast_local(
    state: &SeedState,
    event: NostrEvent,
) -> Json<BotPostResponse> {
    let (_, cached_events) = cache_and_broadcast_inner(state, event.clone(), true).await;
    Json(BotPostResponse {
        accepted: true,
        event,
        cached_events,
    })
}

pub(crate) async fn cache_and_broadcast_peer(state: &SeedState, event: NostrEvent) -> bool {
    let (inserted, _) = cache_and_broadcast_inner(state, event, false).await;
    inserted
}

async fn publish_bot_post(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
    Json(payload): Json<BotPostRequest>,
) -> Result<Json<BotPostResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    check_post_rate_limit(&state).await?;
    let clean = sanitize_text(&payload.content).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let event = sign_bot_event_with_tags(
        &state,
        clean,
        payload.reply_to_id.as_deref(),
        payload.reply_to_pubkey.as_deref(),
        payload.mention_pubkey.as_deref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    Ok(cache_and_broadcast_local(&state, event).await)
}

async fn update_follows(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
    Json(payload): Json<FollowRequest>,
) -> Result<Json<BotPostResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    check_post_rate_limit(&state).await?;

    let target_hex =
        parse_pubkey_hex(&payload.target_pubkey).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let action = payload.action.as_deref().unwrap_or("follow").trim();
    if action != "follow" && action != "unfollow" {
        return Err((StatusCode::BAD_REQUEST, "action must be 'follow' or 'unfollow'"));
    }

    let marker = match payload.marker.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some("operator-of") => Some("operator-of".to_string()),
        Some(_) => return Err((StatusCode::BAD_REQUEST, "Unsupported marker (only operator-of is allowed)")),
        None => None,
    };

    let snapshot = {
        let mut guard = state.follows.write().await;
        if action == "unfollow" {
            guard.retain(|(pk, _)| pk != &target_hex);
        } else if let Some(existing) = guard.iter_mut().find(|(pk, _)| pk == &target_hex) {
            existing.1 = marker;
        } else {
            if guard.len() >= MAX_FOLLOWS {
                return Err((StatusCode::BAD_REQUEST, "Follow list exceeds maximum 500 entries"));
            }
            guard.push((target_hex, marker));
        }
        guard.clone()
    };

    let storage_follows = Arc::clone(&state.storage);
    let snapshot_for_db = snapshot.clone();
    match tokio::task::spawn_blocking(move || storage_follows.save_follows(&snapshot_for_db)).await {
        Ok(Err(err)) => warn!("Failed to persist follow list: {err}"),
        Err(err) => warn!("SQLite save_follows task panicked: {err}"),
        Ok(Ok(())) => {}
    }

    let event = sign_follow_list_event(&state, &snapshot)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(cache_and_broadcast_local(&state, event).await)
}

async fn broadcast_profile(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
    Json(payload): Json<ProfileRequest>,
) -> Result<Json<BotPostResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    check_post_rate_limit(&state).await?;

    let env_operator = std::env::var("SEED_BOT_OPERATOR").ok();
    let op_raw = payload
        .operator
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(env_operator.as_deref());

    if let Some(op) = op_raw {
        parse_pubkey_hex(op).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    }

    let event = build_bot_profile_event_with_overrides(
        &state,
        payload.name.as_deref(),
        payload.about.as_deref(),
        op_raw,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    Ok(cache_and_broadcast_local(&state, event).await)
}

async fn publish_mod_label(
    headers: HeaderMap,
    State(state): State<Arc<SeedState>>,
    Json(payload): Json<LabelRequest>,
) -> Result<Json<BotPostResponse>, (StatusCode, &'static str)> {
    require_auth(&headers, &state.api_token, state.listen_port)?;
    check_post_rate_limit(&state).await?;
    let namespace = payload.namespace.unwrap_or_else(|| "moderation".to_string());
    let reason = payload.reason.unwrap_or_default();
    let event = sign_mod_label_event(&state, payload.target_pubkey, payload.label, namespace, reason)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    Ok(cache_and_broadcast_local(&state, event).await)
}

async fn ws_events(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    State(state): State<Arc<SeedState>>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let is_local = require_ws_auth(&headers, &state)?;
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if origin.contains('@') {
            return Err((StatusCode::FORBIDDEN, "Invalid WebSocket Origin"));
        }
        if is_local {
            let allowed_ip = format!("http://127.0.0.1:{}", state.listen_port);
            let allowed_name = format!("http://localhost:{}", state.listen_port);
            if origin != allowed_ip && origin != allowed_name {
                return Err((StatusCode::FORBIDDEN, "Invalid WebSocket Origin"));
            }
        } else if let Some(ref pub_host) = state.public_ws_host {
            let allowed_https = format!("https://{pub_host}");
            if origin != allowed_https {
                return Err((StatusCode::FORBIDDEN, "Invalid WebSocket Origin"));
            }
        }
    }
    let permit = state
        .ws_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| (StatusCode::TOO_MANY_REQUESTS, "Max WebSocket connections reached"))?;
    let rx = state.tx.subscribe();
    Ok(ws
        .max_message_size(4096)
        .on_upgrade(move |socket| handle_ws(socket, rx, permit)))
}

async fn handle_ws(
    mut socket: WebSocket,
    mut rx: broadcast::Receiver<NostrEvent>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(ev) => {
                        if let Ok(json) = serde_json::to_string(&ev) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    // `ring` is explicitly selected as the sole rustls crypto backend in Cargo.toml.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Load persistent secp256k1 signing key from SEED_NSEC or SEED_KEY_FILE
    let (signing_key, key_source) =
        load_or_create_signing_key().expect("Failed to load or create seed signing key");
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);
    let npub = encode_npub(&pubkey_bytes).unwrap_or_default();

    // Generate random 32-byte Bearer token unless SEED_API_TOKEN is explicitly provided (min 16 chars)
    let api_token = resolve_api_token(std::env::var("SEED_API_TOKEN").ok().as_deref())
        .expect("Invalid SEED_API_TOKEN configuration");
    let ws_read_token =
        resolve_optional_ws_read_token(std::env::var("SEED_WS_READ_TOKEN").ok().as_deref())
            .expect("Invalid SEED_WS_READ_TOKEN configuration");
    let public_ws_host = std::env::var("SEED_PUBLIC_WS_HOST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let min_peer_pow_bits = std::env::var("SEED_MIN_PEER_POW_BITS")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|b| b.min(64))
        .unwrap_or(0);
    let max_db_bytes = std::env::var("SEED_MAX_DB_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|b| *b >= 64 * 1024)
        .unwrap_or(DEFAULT_MAX_DB_BYTES);

    let listen_addr =
        std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let addr: SocketAddr = listen_addr.parse().expect("Invalid LISTEN_ADDR socket address");

    let db_file = std::env::var("SEED_DB_FILE").unwrap_or_else(|_| "seed-node.db".to_string());
    let storage = Arc::new(SeedStorage::open(&db_file).expect("Failed to open seed SQLite database"));
    let persisted_events = storage
        .load_events(MAX_CACHED_EVENTS)
        .unwrap_or_else(|err| {
            warn!("Failed to load persisted events from {db_file}: {err}");
            Vec::new()
        });
    let persisted_follows = storage.load_follows().unwrap_or_else(|err| {
        warn!("Failed to load persisted follows from {db_file}: {err}");
        Vec::new()
    });
    let loaded_events_count = persisted_events.len();
    let loaded_follows_count = persisted_follows.len();

    let mut initial_cache = VecDeque::with_capacity(1024.max(loaded_events_count));
    let mut initial_cache_ids = HashSet::with_capacity(1024.max(loaded_events_count));
    for ev in persisted_events {
        initial_cache_ids.insert(ev.id.clone());
        initial_cache.push_back(ev);
    }

    let (tx, _) = broadcast::channel(256);
    let (relay_tx, _) = broadcast::channel(256);
    let state = Arc::new(SeedState {
        signing_key,
        pubkey_hex: pubkey_hex.clone(),
        npub: npub.clone(),
        api_token: api_token.clone(),
        ws_read_token,
        public_ws_host,
        min_peer_pow_bits,
        max_db_bytes,
        metrics: SeedMetrics::default(),
        cache: RwLock::new(initial_cache),
        cache_ids: RwLock::new(initial_cache_ids),
        follows: RwLock::new(persisted_follows),
        storage,
        tx,
        relay_tx,
        ws_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_WS)),
        post_timestamps: Mutex::new(VecDeque::with_capacity(MAX_POSTS_PER_MIN)),
        listen_port: addr.port(),
    });

    if let Ok(profile_ev) = build_bot_profile_event(&state) {
        let storage_for_prof = Arc::clone(&state.storage);
        let prof_for_db = profile_ev.clone();
        let self_pk = state.pubkey_hex.clone();
        let max_bytes = state.max_db_bytes;
        if let Ok(Ok(true)) = tokio::task::spawn_blocking(move || {
            storage_for_prof.save_event_with_caps(&prof_for_db, MAX_CACHED_EVENTS, max_bytes, &self_pk)
        })
        .await
        {
            let mut cache = state.cache.write().await;
            let mut cache_ids = state.cache_ids.write().await;
            cache.retain(|old| {
                let replace = old.pubkey == profile_ev.pubkey && old.kind == 0;
                if replace {
                    cache_ids.remove(&old.id);
                }
                !replace
            });
            if cache.len() >= MAX_CACHED_EVENTS {
                if let Some(evicted) = cache.pop_front() {
                    cache_ids.remove(&evicted.id);
                }
            }
            cache_ids.insert(profile_ev.id.clone());
            cache.push_back(profile_ev.clone());
        }
        let sync_follows = std::env::var("SEED_RELAY_SYNC_FOLLOWS")
            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let profile_state = Arc::new(RwLock::new(profile_ev));
        let relay_seen = Arc::new(Mutex::new(p2p::SeenIds::new(10_000)));
        let relay_limiter = Arc::new(Mutex::new(p2p::PubkeyRateLimiter::new(2_048, 30)));
        let relays_raw = std::env::var("SEED_RELAYS").unwrap_or_default();
        for relay in relays_raw
            .split(',')
            .map(str::trim)
            .filter(|r| p2p::is_valid_peer_url(r))
        {
            tokio::spawn(relay_publisher_loop(
                relay.to_string(),
                Arc::clone(&profile_state),
                Arc::clone(&state),
                Arc::clone(&relay_seen),
                Arc::clone(&relay_limiter),
                sync_follows,
            ));
        }

        let state_for_profile_refresh = Arc::clone(&state);
        let profile_state_for_refresh = Arc::clone(&profile_state);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(12 * 3600));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Ok(fresh) = build_bot_profile_event(&state_for_profile_refresh) {
                    *profile_state_for_refresh.write().await = fresh.clone();
                    let _ = cache_and_broadcast_local(&state_for_profile_refresh, fresh).await;
                }
            }
        });
    }

    let peers_raw = std::env::var("SEED_PEERS").unwrap_or_default();
    if !peers_raw.trim().is_empty() {
        let peer_token = std::env::var("SEED_PEER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        p2p::spawn_peer_gossip_loops(&peers_raw, peer_token, Arc::clone(&state));
    }

    let app = Router::new()
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/info", get(info_endpoint))
        .route("/follows", get(list_follows))
        .route("/events", get(list_events))
        .route(
            "/post",
            post(publish_bot_post).layer(DefaultBodyLimit::max(MAX_POST_BODY_BYTES)),
        )
        .route(
            "/follow",
            post(update_follows).layer(DefaultBodyLimit::max(MAX_POST_BODY_BYTES)),
        )
        .route(
            "/profile",
            post(broadcast_profile).layer(DefaultBodyLimit::max(MAX_POST_BODY_BYTES)),
        )
        .route(
            "/label",
            post(publish_mod_label).layer(DefaultBodyLimit::max(MAX_POST_BODY_BYTES)),
        )
        .route("/ws", get(ws_events))
        .with_state(state);

    let token_fingerprint = hex::encode(Sha256::digest(api_token.as_bytes()));
    info!("Hybrid Seed Node listening on {addr}");
    info!("Bot Pubkey (secp256k1): {pubkey_hex}");
    info!("Bot npub: {npub}");
    info!("Key source: {key_source}");
    info!("SQLite DB: {db_file} (loaded {loaded_events_count} events, {loaded_follows_count} follows)");
    info!("Local API Bearer Token SHA-256 prefix: {}", &token_fingerprint[..8]);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::schnorr::{Signature, VerifyingKey};

    pub(crate) fn test_state() -> SeedState {
        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let pubkey_bytes = signing_key.verifying_key().to_bytes();
        let pubkey_hex = hex::encode(pubkey_bytes);
        let npub = encode_npub(&pubkey_bytes).unwrap();
        let (tx, _) = broadcast::channel(16);
        let (relay_tx, _) = broadcast::channel(16);
        SeedState {
            signing_key,
            pubkey_hex,
            npub,
            api_token: "test-token-1234567890".to_string(),
            ws_read_token: None,
            public_ws_host: None,
            min_peer_pow_bits: 0,
            max_db_bytes: DEFAULT_MAX_DB_BYTES,
            metrics: SeedMetrics::default(),
            cache: RwLock::new(VecDeque::new()),
            cache_ids: RwLock::new(HashSet::new()),
            follows: RwLock::new(Vec::new()),
            storage: Arc::new(SeedStorage::open_in_memory().expect("in-memory test storage")),
            tx,
            relay_tx,
            ws_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_WS)),
            post_timestamps: Mutex::new(VecDeque::new()),
            listen_port: 8787,
        }
    }

    #[test]
    fn sanitize_accepts_valid_text_and_nfkc_normalizes() {
        let out = sanitize_text("  Hello\u{FF01} Pure text only.  ").unwrap();
        assert_eq!(out, "Hello! Pure text only.");
    }

    #[test]
    fn sanitize_rejects_empty_and_overlong_text() {
        assert!(sanitize_text("   ").is_err());
        assert!(sanitize_text(&"a".repeat(501)).is_err());
        assert!(sanitize_text(&"a".repeat(MAX_RAW_INPUT_BYTES + 1)).is_err());
    }

    #[test]
    fn sanitize_rejects_links_ips_obfuscation_and_bidi() {
        assert!(sanitize_text("visit www.example.com now").is_err());
        assert!(sanitize_text("check example.org today").is_err());
        assert!(sanitize_text("ping 192.168.1.10 please").is_err());
        assert!(sanitize_text("go to mysite [dot] com").is_err());
        assert!(sanitize_text("hidden\u{200B}zero-width").is_err());
        assert!(sanitize_text("spoof\u{202E}bidi").is_err());
        assert!(sanitize_text("join\u{2060}hidden").is_err());
        assert!(sanitize_text("tag\u{E0001}hidden").is_err());
        assert!(sanitize_text("tab\thidden").is_err());
        assert!(sanitize_text("math\u{2061}hidden").is_err());
        assert!(sanitize_text("看www.evil.com吧").is_err());
        assert!(sanitize_text("看evil.com吧").is_err());
        assert!(sanitize_text("visit phishing.zip now").is_err());
        assert!(sanitize_text("visit evil.xn--p1ai now").is_err());
        assert!(sanitize_text("go to evil[.]com").is_err());
        assert!(sanitize_text("go to evil(.)com").is_err());
        assert!(sanitize_text("go to evil。com").is_err());
        assert!(sanitize_text("ping [2606:4700:4700::1111] now").is_err());
        assert!(sanitize_text("ping 2001:db8::1 now").is_err());
        assert!(sanitize_text("ping 2001:db8:: now").is_err());
        assert!(sanitize_text("join tg://resolve?domain=scam").is_err());
        assert!(sanitize_text("send bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh").is_err());
        assert!(sanitize_text("text sms:+15551234567 now").is_err());
        assert!(sanitize_text("nostr: pure text mesh").is_ok());
    }

    #[test]
    fn require_auth_and_ws_auth_fail_closed_on_empty_or_cross_scope_tokens() {
        assert!(resolve_api_token(Some("")).is_err());
        assert!(resolve_api_token(Some("   short   ")).is_err());
        assert!(resolve_api_token(Some("0123456789abcdef")).is_ok());
        assert_eq!(resolve_api_token(None).unwrap().len(), 64);

        let mut headers = HeaderMap::new();
        headers.insert("host", "127.0.0.1:8787".parse().unwrap());
        assert!(require_auth(&headers, "", 8787).is_err());
        assert!(require_auth(&headers, "valid-token-123456", 8787).is_err());
        headers.insert("authorization", "Bearer ".parse().unwrap());
        assert!(require_auth(&headers, "", 8787).is_err());
        headers.insert("authorization", "Bearer valid-token-123456".parse().unwrap());
        assert!(require_auth(&headers, "valid-token-123456", 8787).is_ok());

        let mut state = test_state();
        state.ws_read_token = Some("ws-read-token-123456".to_string());
        state.public_ws_host = Some("seed.example.com".to_string());

        let mut pub_headers = HeaderMap::new();
        pub_headers.insert("host", "seed.example.com".parse().unwrap());
        pub_headers.insert(
            "authorization",
            format!("Bearer {}", state.api_token).parse().unwrap(),
        );
        // Admin token must NOT work on non-localhost public_ws_host
        assert!(require_ws_auth(&pub_headers, &state).is_err());

        pub_headers.insert("authorization", "Bearer ws-read-token-123456".parse().unwrap());
        assert!(!require_ws_auth(&pub_headers, &state).unwrap());
    }

    #[test]
    fn sign_bot_event_produces_valid_bip340_schnorr_signature() {
        let state = test_state();
        let ev = sign_bot_event(&state, "Market update: calm waters.".to_string()).unwrap();
        assert_eq!(ev.kind, 1);
        assert_eq!(ev.pubkey, state.pubkey_hex);
        assert_eq!(
            ev.tags,
            vec![
                vec!["bot".to_string(), "true".to_string()],
                vec!["t".to_string(), "zirp-bot".to_string()],
            ]
        );

        let id_bytes = hex::decode(&ev.id).unwrap();
        let sig_bytes = hex::decode(&ev.sig).unwrap();
        let sig = Signature::try_from(sig_bytes.as_slice()).unwrap();
        let vk = VerifyingKey::from_bytes(&hex::decode(&ev.pubkey).unwrap()).unwrap();
        assert!(vk.verify_raw(&id_bytes, &sig).is_ok());

        let prof = build_bot_profile_event(&state).unwrap();
        assert_eq!(prof.kind, 0);
        let parsed: serde_json::Value = serde_json::from_str(&prof.content).unwrap();
        assert_eq!(parsed["bot"], true);
    }

    #[test]
    fn sign_mod_label_produces_valid_nip32_kind_1985() {
        let state = test_state();
        let target = "11".repeat(32);
        let ev = sign_mod_label_event(
            &state,
            target.clone(),
            "spam".to_string(),
            "moderation".to_string(),
            "Confirmed spam flood".to_string(),
        )
        .unwrap();

        assert_eq!(ev.kind, 1985);
        assert_eq!(
            ev.tags,
            vec![
                vec!["L".to_string(), "moderation".to_string()],
                vec!["l".to_string(), "spam".to_string(), "moderation".to_string()],
                vec!["p".to_string(), target],
            ]
        );

        let id_bytes = hex::decode(&ev.id).unwrap();
        let sig_bytes = hex::decode(&ev.sig).unwrap();
        let sig = Signature::try_from(sig_bytes.as_slice()).unwrap();
        let vk = VerifyingKey::from_bytes(&hex::decode(&ev.pubkey).unwrap()).unwrap();
        assert!(vk.verify_raw(&id_bytes, &sig).is_ok());

        assert!(sign_mod_label_event(
            &state,
            "not-hex".to_string(),
            "spam".to_string(),
            "moderation".to_string(),
            String::new()
        )
        .is_err());
    }

    #[test]
    fn validate_local_host_enforces_single_localhost_header() {
        let mut headers = HeaderMap::new();
        assert!(validate_local_host(&headers, 8787).is_err());

        headers.insert("host", "evil.example:8787".parse().unwrap());
        assert!(validate_local_host(&headers, 8787).is_err());

        headers.insert("host", "127.0.0.1:8787".parse().unwrap());
        assert!(validate_local_host(&headers, 8787).is_ok());

        headers.append("host", "localhost:8787".parse().unwrap());
        assert!(validate_local_host(&headers, 8787).is_err());
    }

    #[test]
    fn parse_signing_key_and_npub_round_trip() {
        let original = SigningKey::random(&mut rand::rngs::OsRng);
        let original_pubkey = hex::encode(original.verifying_key().to_bytes());
        let hex_secret = hex::encode(original.to_bytes());
        let nsec_secret = encode_nsec(&original).unwrap();
        assert!(nsec_secret.starts_with("nsec1"));

        let parsed_hex = parse_signing_key(&hex_secret).unwrap();
        let parsed_nsec = parse_signing_key(&format!("  {nsec_secret}\n")).unwrap();
        assert_eq!(hex::encode(parsed_hex.verifying_key().to_bytes()), original_pubkey);
        assert_eq!(hex::encode(parsed_nsec.verifying_key().to_bytes()), original_pubkey);

        let npub = encode_npub(&original.verifying_key().to_bytes()).unwrap();
        assert!(npub.starts_with("npub1"));
        let (hrp, data, _) = bech32::decode(&npub).unwrap();
        assert_eq!(hrp, "npub");
        assert_eq!(hex::encode(Vec::<u8>::from_base32(&data).unwrap()), original_pubkey);

        assert!(parse_signing_key("").is_err());
        assert!(parse_signing_key("not-a-valid-key").is_err());
        assert!(parse_signing_key(&npub).is_err());
    }

    #[test]
    fn keyfile_persistence_creates_0600_file_and_reloads_same_pubkey() {
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let temp_path = std::env::temp_dir().join(format!(
            "zirp-seed-keytest-{}.key",
            hex::encode(nonce)
        ));
        let _ = fs::remove_file(&temp_path);

        let (k1, src1) = load_or_create_signing_key_from(None, &temp_path).unwrap();
        assert!(src1.starts_with("created:"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&temp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (k2, src2) = load_or_create_signing_key_from(None, &temp_path).unwrap();
        assert!(src2.starts_with("file:"));
        assert_eq!(
            hex::encode(k1.verifying_key().to_bytes()),
            hex::encode(k2.verifying_key().to_bytes())
        );

        let env_key = SigningKey::random(&mut rand::rngs::OsRng);
        let env_nsec = encode_nsec(&env_key).unwrap();
        let (k3, src3) = load_or_create_signing_key_from(Some(&env_nsec), &temp_path).unwrap();
        assert_eq!(src3, "env:SEED_NSEC");
        assert_eq!(
            hex::encode(k3.verifying_key().to_bytes()),
            hex::encode(env_key.verifying_key().to_bytes())
        );

        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn parse_pubkey_hex_and_bot_operator_profile_metadata() {
        let op = SigningKey::random(&mut rand::rngs::OsRng);
        let op_bytes = op.verifying_key().to_bytes();
        let op_hex = hex::encode(op_bytes);
        let op_npub = encode_npub(&op_bytes).unwrap();
        let op_nsec = encode_nsec(&op).unwrap();

        assert_eq!(parse_pubkey_hex(&op_hex.to_uppercase()).unwrap(), op_hex);
        assert_eq!(parse_pubkey_hex(&format!("  {op_npub}\n")).unwrap(), op_hex);
        assert!(parse_pubkey_hex("").is_err());
        assert!(parse_pubkey_hex("not-hex").is_err());
        assert!(parse_pubkey_hex(&op_nsec).is_err());

        let state = test_state();
        let ev = build_bot_profile_event_with_operator(&state, Some(&op_npub)).unwrap();
        assert_eq!(ev.kind, 0);
        let parsed: serde_json::Value = serde_json::from_str(&ev.content).unwrap();
        assert_eq!(parsed["bot"], true);
        assert_eq!(parsed["operator"], op_hex);
    }

    #[test]
    fn sign_bot_event_with_reply_and_follow_list_produce_valid_nip_tags() {
        let state = test_state();
        let friend = SigningKey::random(&mut rand::rngs::OsRng);
        let friend_bytes = friend.verifying_key().to_bytes();
        let friend_hex = hex::encode(friend_bytes);
        let friend_npub = encode_npub(&friend_bytes).unwrap();
        let parent_id = "ab".repeat(32);

        let reply_ev = sign_bot_event_with_tags(
            &state,
            "Replying via MCP!".to_string(),
            Some(&parent_id),
            Some(&friend_npub),
            None,
        )
        .unwrap();
        assert_eq!(reply_ev.kind, 1);
        assert!(reply_ev.tags.contains(&vec![
            "e".to_string(),
            parent_id,
            String::new(),
            "reply".to_string()
        ]));
        assert!(reply_ev.tags.contains(&vec!["p".to_string(), friend_hex.clone()]));

        assert!(sign_bot_event_with_tags(
            &state,
            "Bad id".to_string(),
            Some("not-hex"),
            None,
            None
        )
        .is_err());

        let follow_ev =
            sign_follow_list_event(&state, &[(friend_hex.clone(), Some("operator-of".to_string()))])
                .unwrap();
        assert_eq!(follow_ev.kind, 3);
        assert_eq!(
            follow_ev.tags,
            vec![vec![
                "p".to_string(),
                friend_hex,
                String::new(),
                "operator-of".to_string()
            ]]
        );

        let id_bytes = hex::decode(&follow_ev.id).unwrap();
        let sig_bytes = hex::decode(&follow_ev.sig).unwrap();
        let sig = Signature::try_from(sig_bytes.as_slice()).unwrap();
        let vk = VerifyingKey::from_bytes(&hex::decode(&follow_ev.pubkey).unwrap()).unwrap();
        assert!(vk.verify_raw(&id_bytes, &sig).is_ok());
    }

    #[test]
    fn build_public_invite_url_validates_scheme_and_falls_back_to_nostr_uri() {
        let npub = "npub1yjf75lmywyy9luc20ylva7gg28gk00g4jcy3xyh45u79es4f9amspkuv5g";
        let fallback = format!("nostr:{npub}");

        assert_eq!(build_public_invite_url(None, npub), fallback);
        assert_eq!(build_public_invite_url(Some("   "), npub), fallback);
        assert_eq!(
            build_public_invite_url(Some("https://zirp.example/app/"), npub),
            format!("https://zirp.example/app/?follow={npub}")
        );
        assert_eq!(
            build_public_invite_url(Some("http://localhost:5173/"), npub),
            format!("http://localhost:5173/?follow={npub}")
        );

        assert_eq!(build_public_invite_url(Some("javascript:alert(1)"), npub), fallback);
        assert_eq!(build_public_invite_url(Some("http://remote.example"), npub), fallback);
        assert_eq!(build_public_invite_url(Some("https://zirp.example/?x=1"), npub), fallback);
        assert_eq!(build_public_invite_url(Some("https://user:pass@zirp.example"), npub), fallback);
    }
}
