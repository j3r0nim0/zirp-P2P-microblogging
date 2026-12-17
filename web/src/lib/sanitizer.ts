import { isValidWssUrl } from './relayStream';
import type { NostrEvent, ReportCategory, SanitizerResult } from '../types/nostr';

export const MAX_RAW_INPUT_BYTES = 4096; // Pre-NFKC ceiling to prevent expansion DoS
export const MAX_POST_CHARS = 500;
export const MAX_POST_UTF8_BYTES = 2000;
export const MAX_FUTURE_SKEW_SEC = 5 * 60; // +5 minutes
const MAX_PAST_AGE_SEC = 30 * 86400; // -30 days
const MAX_PAST_AGE_REPLACEABLE_SEC = 365 * 86400; // -365 days for replaceable profile/follows/mutes/relays/prefs
export const MAX_EVENT_BYTES_DEFAULT = 2048;
export const MAX_EVENT_BYTES_FOLLOW_LIST = 8192;
export const MAX_TAGS_DEFAULT = 50;
export const MAX_TAGS_FOLLOW_LIST = 500;

export const ALLOWED_KINDS = new Set<number>([0, 1, 3, 6, 1984, 1985, 10000, 10002, 30078]);

export const ALLOWED_REPORT_CATEGORIES = new Set<ReportCategory>([
  'spam',
  'unlabeled-bot',
  'impersonation',
  'illegal',
  'nudity',
  'profanity',
  'malware',
  'other',
]);

// Rejects all Unicode control (Cc), format/bidi/invisible (Cf), and Unicode Tag chars — permitting only \n (0x0A)
const FORBIDDEN_UNICODE_RE = /[\p{Cc}\p{Cf}\u{E0000}-\u{E007F}]/gu;

// Strict zero-link / zero-pointer patterns using explicit ASCII classes for 1:1 Rust parity
const FORBIDDEN_LINK_PATTERNS: RegExp[] = [
  /[A-Za-z][A-Za-z0-9+.-]{1,15}:\/\//,
  /(?:^|[^A-Za-z0-9])(?:magnet|ipfs|ipns|ftp|ftps|ws|wss|file|data|javascript|vbscript|mailto|tel):/i,
  /(?:^|[^A-Za-z0-9])(?:sms|bitcoin|lightning|ethereum|solana|nostr|web\+nostr|geo):[A-Za-z0-9+?/]+/i,
  /(?:^|[^A-Za-z0-9])www\./i,
  /\.onion(?:$|[^A-Za-z0-9])/i,
  /(?:\[\s*(?:dot|\.)\s*\]|\(\s*(?:dot|\.)\s*\)|\{\s*(?:dot|\.)\s*\}|[ \t]+dot[ \t]+)/i,
  /(?:^|[^A-Za-z0-9])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?[\u{3002}\u{FE52}](?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,32})(?:$|[^A-Za-z0-9])/iu,
  // Bare IPv4 address literals
  /(?:^|[^0-9])(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:$|[^0-9])/,
  // Bracketed and bare IPv6 literals
  /\[[0-9A-Fa-f:]*:[0-9A-Fa-f:]*\]/,
  /(?:^|[^0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:)(?:$|[^0-9A-Fa-f:])/,
  // General domain.tld & punycode (xn--) matching
  /(?:^|[^A-Za-z0-9])[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,32})(?:$|[^A-Za-z0-9])/i,
];

function hasForbiddenControlChars(normalized: string): boolean {
  const matches = normalized.match(FORBIDDEN_UNICODE_RE);
  if (!matches) return false;
  return matches.some((ch) => ch !== '\n');
}

/**
 * Deterministic text sanitizer enforced on both Send and Receive.
 * Enforces raw byte cap -> Unicode NFKC -> scalar count & UTF-8 byte cap -> control/link checks.
 */
export function sanitizePostText(raw: string): SanitizerResult {
  if (typeof raw !== 'string') {
    return { ok: false, reason: 'Content must be a string' };
  }

  const encoder = new TextEncoder();
  if (encoder.encode(raw).byteLength > MAX_RAW_INPUT_BYTES) {
    return { ok: false, reason: 'Raw input exceeds maximum allowed byte size' };
  }

  const normalized = raw.normalize('NFKC').replace(/\r\n?/g, '\n').trim();

  if (normalized.length === 0) {
    return { ok: false, reason: 'Post cannot be empty' };
  }

  const scalarCount = Array.from(normalized).length;
  if (scalarCount > MAX_POST_CHARS) {
    return { ok: false, reason: `Exceeds ${MAX_POST_CHARS} character limit (${scalarCount})` };
  }

  const utf8Bytes = encoder.encode(normalized).byteLength;
  if (utf8Bytes > MAX_POST_UTF8_BYTES) {
    return { ok: false, reason: `UTF-8 byte length exceeds limit (${MAX_POST_UTF8_BYTES})` };
  }

  if (hasForbiddenControlChars(normalized)) {
    return { ok: false, reason: 'Contains forbidden control, zero-width, or bidi characters' };
  }

  for (const pattern of FORBIDDEN_LINK_PATTERNS) {
    if (pattern.test(normalized)) {
      return { ok: false, reason: 'Links, domains, IP addresses, and obfuscated URLs are not allowed' };
    }
  }

  return { ok: true, normalized };
}

/**
 * Validates kind allowlist, lowercase hex formats, serialized byte cap, tag bounds,
 * clock skew, and per-kind content rules BEFORE signature verification or storage.
 */
export function validateEventEnvelope(
  event: NostrEvent,
  nowSec = Math.floor(Date.now() / 1000)
): SanitizerResult {
  if (!event || typeof event !== 'object') {
    return { ok: false, reason: 'Malformed event object' };
  }

  if (typeof event.kind !== 'number' || !ALLOWED_KINDS.has(event.kind)) {
    return { ok: false, reason: `Unsupported event kind: ${String(event.kind)}` };
  }

  if (typeof event.id !== 'string' || !/^[0-9a-f]{64}$/.test(event.id)) {
    return { ok: false, reason: 'Invalid lowercase hex event id' };
  }

  if (typeof event.pubkey !== 'string' || !/^[0-9a-f]{64}$/.test(event.pubkey)) {
    return { ok: false, reason: 'Invalid lowercase hex pubkey' };
  }

  if (typeof event.sig !== 'string' || !/^[0-9a-f]{128}$/.test(event.sig)) {
    return { ok: false, reason: 'Invalid lowercase hex signature format' };
  }

  if (
    typeof event.created_at !== 'number' ||
    !Number.isSafeInteger(event.created_at) ||
    event.created_at <= 0
  ) {
    return { ok: false, reason: 'Invalid created_at timestamp' };
  }

  if (event.created_at > nowSec + MAX_FUTURE_SKEW_SEC) {
    return { ok: false, reason: 'Event timestamp too far in the future' };
  }

  const maxPastAge =
    event.kind === 0 ||
    event.kind === 3 ||
    event.kind === 10000 ||
    event.kind === 10002 ||
    event.kind === 30078
      ? MAX_PAST_AGE_REPLACEABLE_SEC
      : MAX_PAST_AGE_SEC;
  if (event.created_at < nowSec - maxPastAge) {
    return {
      ok: false,
      reason: `Event timestamp too old (>${Math.round(maxPastAge / 86400)} days)`,
    };
  }

  if (!Array.isArray(event.tags)) {
    return { ok: false, reason: 'Tags must be an array' };
  }

  const maxTags = event.kind === 3 ? MAX_TAGS_FOLLOW_LIST : MAX_TAGS_DEFAULT;
  if (event.tags.length > maxTags) {
    return { ok: false, reason: `Tag count exceeds cap (${maxTags})` };
  }

  for (const tag of event.tags) {
    if (!Array.isArray(tag) || tag.length === 0 || tag.length > 6) {
      return { ok: false, reason: 'Malformed tag entry' };
    }
    for (const part of tag) {
      if (typeof part !== 'string' || Array.from(part).length > 128 || hasForbiddenControlChars(part)) {
        return { ok: false, reason: 'Tag element invalid, forbidden chars, or too long' };
      }
    }
  }

  if (typeof event.content !== 'string') {
    return { ok: false, reason: 'Content must be a string' };
  }

  const maxBytes =
    event.kind === 3 || event.kind === 10000 || event.kind === 30078
      ? MAX_EVENT_BYTES_FOLLOW_LIST
      : MAX_EVENT_BYTES_DEFAULT;
  const serializedBytes = new TextEncoder().encode(JSON.stringify(event)).byteLength;
  if (serializedBytes > maxBytes) {
    return { ok: false, reason: `Event exceeds max byte size (${maxBytes})` };
  }

  if (event.kind === 1) {
    return sanitizePostText(event.content);
  }

  if (event.kind === 0) {
    try {
      const parsed = JSON.parse(event.content) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { ok: false, reason: 'kind 0 content must be a JSON object' };
      }
      const allowedKeys = new Set(['name', 'display_name', 'about', 'bot', 'operator']);
      for (const [key, val] of Object.entries(parsed)) {
        if (!allowedKeys.has(key)) {
          return { ok: false, reason: `Unsupported kind 0 field: ${key}` };
        }
        if (key === 'name' || key === 'display_name' || key === 'about') {
          if (typeof val !== 'string') {
            return { ok: false, reason: `Invalid ${key} type in kind 0` };
          }
          if (val.trim().length > 0) {
            const res = sanitizePostText(val);
            if (!res.ok) return { ok: false, reason: `Invalid profile ${key}: ${res.reason}` };
          }
        } else if (key === 'bot') {
          if (typeof val !== 'boolean') {
            return { ok: false, reason: 'Invalid bot flag in kind 0' };
          }
        } else if (key === 'operator') {
          if (typeof val !== 'string' || !/^[0-9a-f]{64}$/.test(val)) {
            return { ok: false, reason: 'Invalid operator pubkey in kind 0' };
          }
        }
      }
    } catch {
      return { ok: false, reason: 'Malformed kind 0 JSON' };
    }
  }

  if (event.kind === 6) {
    const hasValidETag = event.tags.some(
      (t) => t[0] === 'e' && typeof t[1] === 'string' && /^[0-9a-f]{64}$/.test(t[1])
    );
    if (!hasValidETag) {
      return { ok: false, reason: 'kind 6 repost missing valid e tag' };
    }
  }

  if (event.kind === 10000 && event.tags.length > 0) {
    return { ok: false, reason: 'kind 10000 must not contain plaintext outer tags' };
  }

  if (event.kind === 30078) {
    if (
      event.tags.length !== 1 ||
      event.tags[0].length !== 2 ||
      event.tags[0][0] !== 'd' ||
      event.tags[0][1] !== 'zirp-prefs-v1'
    ) {
      return { ok: false, reason: 'kind 30078 must carry a single ["d", "zirp-prefs-v1"] tag' };
    }
    if (event.content.trim().length === 0) {
      return { ok: false, reason: 'kind 30078 must contain encrypted preferences payload' };
    }
  }

  if (event.kind === 10002) {
    if (event.content.length > 0) {
      return { ok: false, reason: 'kind 10002 must have empty content' };
    }
    if (event.tags.length > 12) {
      return { ok: false, reason: 'kind 10002 exceeds max 12 relay tags' };
    }
    for (const tag of event.tags) {
      if (
        !Array.isArray(tag) ||
        tag[0] !== 'r' ||
        typeof tag[1] !== 'string' ||
        !isValidWssUrl(tag[1]) ||
        tag.length > 3 ||
        (tag.length === 3 && tag[2] !== 'read' && tag[2] !== 'write')
      ) {
        return { ok: false, reason: 'kind 10002 contains invalid relay r tag' };
      }
    }
  }

  if (event.kind === 1984) {
    const pTag = event.tags.find((t) => t[0] === 'p' && t[1]);
    if (!pTag || !/^[0-9a-f]{64}$/.test(pTag[1])) {
      return { ok: false, reason: 'Report missing valid target pubkey' };
    }
    const category = (pTag[2] ?? 'other') as ReportCategory;
    if (!ALLOWED_REPORT_CATEGORIES.has(category)) {
      return { ok: false, reason: 'Unsupported report category' };
    }
    if (event.content.length > 200) {
      return { ok: false, reason: 'Report note too long' };
    }
    if (event.content.trim().length > 0) {
      const check = sanitizePostText(event.content);
      if (!check.ok) return { ok: false, reason: `Invalid report note: ${check.reason}` };
    }
  }

  if (event.kind === 1985) {
    const nsTag = event.tags.find((t) => t[0] === 'L' && t[1]);
    const labelTag = event.tags.find((t) => t[0] === 'l' && t[1]);
    const pTag = event.tags.find((t) => t[0] === 'p' && t[1]);
    if (!nsTag || nsTag[1].length > 40 || !labelTag || labelTag[1].length > 40) {
      return { ok: false, reason: 'Moderator label missing valid L/l tags' };
    }
    if (!pTag || !/^[0-9a-f]{64}$/.test(pTag[1])) {
      return { ok: false, reason: 'Moderator label missing valid target pubkey' };
    }
    if (event.content.length > 200) {
      return { ok: false, reason: 'Moderator label note too long' };
    }
    if (event.content.trim().length > 0) {
      const check = sanitizePostText(event.content);
      if (!check.ok) return { ok: false, reason: `Invalid label note: ${check.reason}` };
    }
  }

  return { ok: true, normalized: event.content };
}

export function isBotTaggedEvent(event: NostrEvent): boolean {
  return (
    Array.isArray(event.tags) &&
    event.tags.some((t) => Array.isArray(t) && t[0] === 'bot' && t[1] === 'true')
  );
}
