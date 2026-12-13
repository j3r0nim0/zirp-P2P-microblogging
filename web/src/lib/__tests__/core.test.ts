import { describe, it, expect } from 'vitest';
import { sanitizePostText, validateEventEnvelope } from '../sanitizer';
import { countLeadingZeroBits, mineNip13Nonce } from '../pow';
import { computeFingerprint, buildRanges, diffRanges } from '../negentropy';
import { DEFAULT_ICE_SERVERS, parseIceServersInput } from '../shards';
import { formatHandle, shortKey } from '../handles';
import type { NostrEvent } from '../../types/nostr';

function createValidEnvelope(overrides: Partial<NostrEvent> = {}): NostrEvent {
  return {
    id: 'a'.repeat(64),
    pubkey: 'b'.repeat(64),
    created_at: Math.floor(Date.now() / 1000),
    kind: 1,
    tags: [],
    content: 'Hello from Project Tweeter!',
    sig: 'c'.repeat(128),
    ...overrides,
  };
}

describe('sanitizer: sanitizePostText', () => {
  it('accepts normal plain text <= 500 Unicode scalars including emojis', () => {
    const plain = 'Hello world! Plain text with numbers 123 and emojis 🚀🔥✨.';
    const res = sanitizePostText(plain);
    expect(res.ok).toBe(true);
    expect(res.normalized).toBe(plain);

    // 500 emoji scalars = 1000 UTF-16 code units, 2000 UTF-8 bytes (within both limits)
    const exactly500Emojis = '🚀'.repeat(500);
    const emojiRes = sanitizePostText(exactly500Emojis);
    expect(emojiRes.ok).toBe(true);
    expect(emojiRes.normalized).toBe(exactly500Emojis);
  });

  it('rejects text exceeding 500 Unicode scalars or 4096 raw bytes', () => {
    expect(sanitizePostText('a'.repeat(501)).ok).toBe(false);
    expect(sanitizePostText('😀'.repeat(501)).ok).toBe(false);
    expect(sanitizePostText('a'.repeat(4097)).ok).toBe(false);
    expect(sanitizePostText('🚀'.repeat(1025)).ok).toBe(false);
  });

  it('rejects bidi override (\\u202E) and zero-width space (\\u200B)', () => {
    expect(sanitizePostText('normal text \u202Ereversed').ok).toBe(false);
    expect(sanitizePostText('hidden\u200Bspace').ok).toBe(false);
  });

  it('rejects links, obfuscated domains, IPv4 addresses, and bare domains', () => {
    expect(sanitizePostText('See https://example.org/path').ok).toBe(false);
    expect(sanitizePostText('Visit www.example.org today').ok).toBe(false);
    expect(sanitizePostText('Go to example[dot]com').ok).toBe(false);
    expect(sanitizePostText('Server at 192.168.1.1 is live').ok).toBe(false);
    expect(sanitizePostText('Check example.com for details').ok).toBe(false);
  });
});

describe('sanitizer: validateEventEnvelope', () => {
  it('accepts valid kind: 1 text notes and valid kind: 0 metadata JSON', () => {
    expect(validateEventEnvelope(createValidEnvelope()).ok).toBe(true);

    const metadataEvent = createValidEnvelope({
      kind: 0,
      content: JSON.stringify({ name: 'alice', about: 'P2P builder' }),
    });
    expect(validateEventEnvelope(metadataEvent).ok).toBe(true);

    const modLabelEvent = createValidEnvelope({
      kind: 1985,
      tags: [
        ['L', 'moderation'],
        ['l', 'spam', 'moderation'],
        ['p', 'c'.repeat(64)],
      ],
      content: 'Confirmed spam flood',
    });
    expect(validateEventEnvelope(modLabelEvent).ok).toBe(true);
  });

  it('rejects unknown event kinds, oversized tags, future timestamps, and invalid kind: 0 JSON', () => {
    expect(validateEventEnvelope(createValidEnvelope({ kind: 99999 })).ok).toBe(false);
    expect(validateEventEnvelope(createValidEnvelope({ kind: -1 })).ok).toBe(false);

    const oversizedTags = Array.from({ length: 60 }, (_, i) => ['t', `tag-${i}`]);
    expect(validateEventEnvelope(createValidEnvelope({ tags: oversizedTags })).ok).toBe(false);

    const futureTs = Math.floor(Date.now() / 1000) + 5 * 60 + 15;
    expect(validateEventEnvelope(createValidEnvelope({ created_at: futureTs })).ok).toBe(false);

    const staleTs = Math.floor(Date.now() / 1000) - 31 * 86400;
    expect(validateEventEnvelope(createValidEnvelope({ created_at: staleTs })).ok).toBe(false);

    expect(
      validateEventEnvelope(createValidEnvelope({ kind: 0, content: '{malformed json' })).ok
    ).toBe(false);
    expect(validateEventEnvelope(createValidEnvelope({ kind: 0, content: '[]' })).ok).toBe(false);
  });
});

describe('pow: countLeadingZeroBits & mineNip13Nonce', () => {
  it('counts leading zero bits accurately on known hex strings', () => {
    expect(countLeadingZeroBits('0000ff' + '00'.repeat(29))).toBe(16);
    expect(countLeadingZeroBits('00007f' + '00'.repeat(29))).toBe(17);
    expect(countLeadingZeroBits('00000f' + '00'.repeat(29))).toBe(20);
    expect(countLeadingZeroBits('80' + '00'.repeat(31))).toBe(0);
    expect(countLeadingZeroBits('00'.repeat(32))).toBe(256);
  });

  it('mines a valid 8-bit NIP-13 nonce quickly and appends ["nonce", ..., "8"]', () => {
    const targetBits = 8;
    const baseEvent = {
      pubkey: '1'.repeat(64),
      created_at: Math.floor(Date.now() / 1000),
      kind: 1,
      tags: [['t', 'tweeter']],
      content: 'Proof-of-work post',
    };

    const mined = mineNip13Nonce(baseEvent, targetBits);
    expect(mined.id).toMatch(/^[0-9a-f]{64}$/);
    expect(mined.bits).toBeGreaterThanOrEqual(targetBits);
    expect(countLeadingZeroBits(mined.id)).toBeGreaterThanOrEqual(targetBits);

    const nonceTag = mined.tags.find((tag) => tag[0] === 'nonce');
    expect(nonceTag).toBeDefined();
    expect(nonceTag).toHaveLength(3);
    expect(nonceTag?.[1]).toMatch(/^\d+$/);
    expect(nonceTag?.[2]).toBe(String(targetBits));
  });
});

describe('negentropy: computeFingerprint, buildRanges & diffRanges', () => {
  const idA = '11'.repeat(32);
  const idB = '22'.repeat(32);
  const idC = '33'.repeat(32);

  it('computes an order-independent, non-XOR fingerprint', () => {
    const fp1 = computeFingerprint([idA, idB, idC]);
    const fp2 = computeFingerprint([idC, idA, idB]);
    expect(fp1).toBe(fp2);

    // Identical pairs must NOT cancel out (proves modular 2^256 addition vs. XOR)
    expect(computeFingerprint([idA, idA])).not.toBe(computeFingerprint([]));
    expect(computeFingerprint([idA, idA, idB])).not.toBe(computeFingerprint([idB]));
  });

  it('detects a single missing event between two peers and emits localIdsToSend', () => {
    const now = Math.floor(Date.now() / 1000);
    const e1 = { id: idA, created_at: now - 300 };
    const e2 = { id: idB, created_at: now - 200 };
    const e3 = { id: idC, created_at: now - 100 };

    const localItems = [e1, e2, e3];
    const remoteItems = [e1, e3];
    const remoteRanges = buildRanges(remoteItems, now - 400, now);

    const diff = diffRanges(localItems, remoteRanges);
    expect(diff.localIdsToSend).toContain(e2.id);
  });
});

describe('shards: parseIceServersInput', () => {
  it('parses STUN and authenticated TURN entries and ignores comments/invalid lines', () => {
    const parsed = parseIceServersInput(`
      # Primary regional STUN
      stun:stun.cloudflare.com:3478
      turns:turn.example.com:443 | alice | s3cr3t
      http://not-an-ice-url.example
    `);

    expect(parsed).toEqual([
      { urls: 'stun:stun.cloudflare.com:3478' },
      { urls: 'turns:turn.example.com:443', username: 'alice', credential: 's3cr3t' },
    ]);
  });

  it('falls back to DEFAULT_ICE_SERVERS when input is empty or invalid', () => {
    expect(parseIceServersInput('')).toEqual(DEFAULT_ICE_SERVERS);
    expect(parseIceServersInput('https://bad.example')).toEqual(DEFAULT_ICE_SERVERS);
  });
});

describe('handles: formatHandle', () => {
  const pubkey = 'a'.repeat(58) + '073f74';

  it('appends the verified last 6 pubkey chars and strips spoofed suffixes', () => {
    expect(formatHandle('alice', pubkey)).toBe('alice_073f74');
    expect(formatHandle('alice_deadbe', pubkey)).toBe('alice_073f74');
  });

  it('falls back to shortKey when display name is blank', () => {
    expect(formatHandle(undefined, pubkey)).toBe(shortKey(pubkey));
    expect(formatHandle('   ', pubkey)).toBe(shortKey(pubkey));
  });
});
