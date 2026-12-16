import { describe, it, expect } from 'vitest';
import { sanitizePostText, validateEventEnvelope } from '../sanitizer';
import { countLeadingZeroBits, mineNip13Nonce } from '../pow';
import { computeFingerprint, buildRanges, diffRanges, areRangesDisjointAndSorted } from '../negentropy';
import { isEventMuted } from '../moderation';
import {
  APAC_BACKUP_ICE_SERVERS_TEXT,
  DEFAULT_ICE_SERVERS,
  DEFAULT_SHARD_COUNT,
  buildRelaySyncFilters,
  getAuthorShard,
  normalizeShardCount,
  parseIceServersInput,
} from '../shards';
import { DEFAULT_SETTINGS } from '../../types/nostr';
import {
  GOSSIP_FANOUT,
  MAX_ACTIVE_SHARDS,
  MAX_PEERS_PER_SHARD,
  MAX_TOTAL_PEERS,
  selectGossipTargets,
  selectPriorityShards,
  shouldAcceptPeer,
} from '../overlay';
import { nip19 } from 'nostr-tools';
import { decodePubkeyInput, formatHandle, getInviteTarget, shortKey } from '../handles';
import type { NostrEvent } from '../../types/nostr';

function createValidEnvelope(overrides: Partial<NostrEvent> = {}): NostrEvent {
  return {
    id: 'a'.repeat(64),
    pubkey: 'b'.repeat(64),
    created_at: Math.floor(Date.now() / 1000),
    kind: 1,
    tags: [],
    content: 'Hello from ZIRP P2P!',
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
    expect(sanitizePostText('Go to evil[.]com').ok).toBe(false);
    expect(sanitizePostText('Go to evil(.)com').ok).toBe(false);
    expect(sanitizePostText('Go to evil。com').ok).toBe(false);
    expect(sanitizePostText('Ping [2606:4700:4700::1111] now').ok).toBe(false);
    expect(sanitizePostText('Ping 2001:db8::1 now').ok).toBe(false);
    expect(sanitizePostText('Ping 2001:db8:: now').ok).toBe(false);
    expect(sanitizePostText('Join tg://resolve?domain=scam').ok).toBe(false);
    expect(sanitizePostText('Send bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh').ok).toBe(false);
    expect(sanitizePostText('Text sms:+15551234567 now').ok).toBe(false);
    expect(sanitizePostText('nostr: pure text mesh').ok).toBe(true);
    expect(sanitizePostText('tab\thidden').ok).toBe(false);
    expect(sanitizePostText('math\u{2061}hidden').ok).toBe(false);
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
    expect(
      validateEventEnvelope(
        createValidEnvelope({
          kind: 0,
          content: JSON.stringify({ name: 'alice', url: 'https://evil.example' }),
        })
      ).ok
    ).toBe(false);
    expect(
      validateEventEnvelope(
        createValidEnvelope({
          kind: 6,
          tags: [['p', 'b'.repeat(64)]],
          content: '',
        })
      ).ok
    ).toBe(false);
    expect(
      validateEventEnvelope(
        createValidEnvelope({
          kind: 1,
          tags: [['t', 'bad\u202Etag']],
        })
      ).ok
    ).toBe(false);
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
      tags: [['t', 'zirp']],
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

  it('clamps non-finite targetBits safely without hanging', () => {
    const baseEvent = {
      pubkey: '1'.repeat(64),
      created_at: Math.floor(Date.now() / 1000),
      kind: 1,
      tags: [],
      content: 'Clamped PoW test',
    };
    const nanRes = mineNip13Nonce(baseEvent, Number.NaN);
    expect(nanRes.id).toMatch(/^[0-9a-f]{64}$/);
    const negRes = mineNip13Nonce(baseEvent, -5);
    expect(negRes.id).toMatch(/^[0-9a-f]{64}$/);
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

  it('validates disjoint sorted ranges and deduplicates emitted localIdsToSend', () => {
    const now = Math.floor(Date.now() / 1000);
    expect(
      areRangesDisjointAndSorted([
        { minTime: now - 200, maxTime: now - 100, fingerprint: '00'.repeat(16), count: 1 },
        { minTime: now - 99, maxTime: now, fingerprint: '00'.repeat(16), count: 1 },
      ])
    ).toBe(true);
    expect(
      areRangesDisjointAndSorted([
        { minTime: now - 200, maxTime: now - 100, fingerprint: '00'.repeat(16), count: 1 },
        { minTime: now - 150, maxTime: now, fingerprint: '00'.repeat(16), count: 1 },
      ])
    ).toBe(false);

    const diff = diffRanges(
      [{ id: idA, created_at: now - 100 }],
      [
        { minTime: now - 200, maxTime: now, fingerprint: 'ff'.repeat(16), count: 1 },
        { minTime: now - 200, maxTime: now, fingerprint: 'ee'.repeat(16), count: 1 },
      ]
    );
    expect(diff.localIdsToSend).toEqual([idA]);
  });
});

describe('moderation: isEventMuted', () => {
  it('filters muted pubkeys, event IDs, reply parents, and case-insensitive keywords', () => {
    const entries = [
      { key: '11'.repeat(32), type: 'pubkey' as const, added_at: 1 },
      { key: '22'.repeat(32), type: 'event' as const, added_at: 1 },
      { key: 'spamword', type: 'word' as const, added_at: 1 },
    ];

    expect(
      isEventMuted({ id: 'aa'.repeat(32), pubkey: '11'.repeat(32), content: 'ok' }, entries)
    ).toBe(true);
    expect(
      isEventMuted({ id: '22'.repeat(32), pubkey: '33'.repeat(32), content: 'ok' }, entries)
    ).toBe(true);
    expect(
      isEventMuted(
        { id: 'aa'.repeat(32), pubkey: '33'.repeat(32), content: 'ok', reply_to: '22'.repeat(32) },
        entries
      )
    ).toBe(true);
    expect(
      isEventMuted(
        { id: 'aa'.repeat(32), pubkey: '33'.repeat(32), content: 'Buy SPAMWORD now' },
        entries
      )
    ).toBe(true);
    expect(
      isEventMuted({ id: 'aa'.repeat(32), pubkey: '33'.repeat(32), content: 'Hello friends' }, entries)
    ).toBe(false);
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

  it('parses APAC_BACKUP_ICE_SERVERS_TEXT into 4 backup STUN entries', () => {
    const parsed = parseIceServersInput(APAC_BACKUP_ICE_SERVERS_TEXT);
    expect(parsed).toEqual([
      { urls: 'stun:stun.cloudflare.com:3478' },
      { urls: 'stun:stun.nextcloud.com:443' },
      { urls: 'stun:stun.miwifi.com:3478' },
      { urls: 'stun:stun.qq.com:3478' },
    ]);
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

  it('builds HTTP(S)/IPFS invite URLs and falls back to nostr: URI on file://', () => {
    const pubkey = 'a1b2c3'.repeat(10) + 'a1b2';
    const npub = nip19.npubEncode(pubkey);

    expect(
      getInviteTarget(npub, { protocol: 'https:', origin: 'https://mirror.example', pathname: '/' })
    ).toBe(`https://mirror.example/?follow=${npub}`);

    expect(
      getInviteTarget(npub, {
        protocol: 'https:',
        origin: 'https://ipfs.io',
        pathname: '/ipfs/bafybeigdyrzt/',
      })
    ).toBe(`https://ipfs.io/ipfs/bafybeigdyrzt/?follow=${npub}`);

    expect(
      getInviteTarget(npub, {
        protocol: 'file:',
        origin: 'null',
        pathname: '/Users/alice/Downloads/zirp.html',
      })
    ).toBe(`nostr:${npub}`);
  });

  it('decodes hex, npub1…, nostr:npub1…, and ?follow= invite URLs', () => {
    const pubkey = 'f0e1d2'.repeat(10) + 'f0e1';
    const npub = nip19.npubEncode(pubkey);

    expect(decodePubkeyInput(pubkey.toUpperCase())).toBe(pubkey);
    expect(decodePubkeyInput(npub)).toBe(pubkey);
    expect(decodePubkeyInput(`nostr:${npub}`)).toBe(pubkey);
    expect(decodePubkeyInput(`NOSTR:${npub}`)).toBe(pubkey);
    expect(decodePubkeyInput(`https://mirror.example/?follow=${npub}`)).toBe(pubkey);
    expect(decodePubkeyInput('https://mirror.example/?foo=bar')).toBeNull();
  });
});

describe('overlay: bounded-degree scaling', () => {
  it('sets DEFAULT_SHARD_COUNT to 16 and normalizes configurable shard counts', () => {
    expect(DEFAULT_SHARD_COUNT).toBe(16);
    expect(normalizeShardCount(64)).toBe(64);
    expect(normalizeShardCount(256)).toBe(256);
    expect(normalizeShardCount(99)).toBe(16);
    expect(getAuthorShard('a'.repeat(64), 64)).toMatch(/^zirp-shard-\d+$/);
  });

  it('prioritizes my shard first, ranks by follow density, and caps at MAX_ACTIVE_SHARDS', () => {
    const myPubkey = '00'.repeat(32);
    const myShard = getAuthorShard(myPubkey);

    const pubkeys = Array.from({ length: 100 }, (_, i) => i.toString(16).padStart(64, '0'));
    const selected = selectPriorityShards(myPubkey, pubkeys);

    expect(selected.length).toBeLessThanOrEqual(MAX_ACTIVE_SHARDS);
    expect(selected[0]).toBe(myShard);
    expect(new Set(selected).size).toBe(selected.length);

    // Explicitly pack 5 followed pubkeys into a target shard distinct from myShard
    const heavyPubkeys: string[] = [];
    let heavyShard: string | null = null;
    for (let i = 1; i < 1000 && heavyPubkeys.length < 5; i++) {
      const candidate = i.toString(16).padStart(64, 'a');
      const s = getAuthorShard(candidate);
      if (s !== myShard && (!heavyShard || s === heavyShard)) {
        heavyShard = s;
        heavyPubkeys.push(candidate);
      }
    }
    const singleFollows: string[] = [];
    for (let i = 1000; i < 2000 && singleFollows.length < 10; i++) {
      const candidate = i.toString(16).padStart(64, 'b');
      const s = getAuthorShard(candidate);
      if (s !== myShard && s !== heavyShard && !singleFollows.some((p) => getAuthorShard(p) === s)) {
        singleFollows.push(candidate);
      }
    }
    const ranked = selectPriorityShards(myPubkey, [...singleFollows, ...heavyPubkeys]);
    expect(ranked[0]).toBe(myShard);
    expect(ranked[1]).toBe(heavyShard);
    expect(ranked).toHaveLength(MAX_ACTIVE_SHARDS);
  });

  it('enforces per-shard and total peer limits in shouldAcceptPeer', () => {
    expect(shouldAcceptPeer(0, 0)).toBe(true);
    expect(shouldAcceptPeer(MAX_PEERS_PER_SHARD - 1, MAX_TOTAL_PEERS - 1)).toBe(true);
    expect(shouldAcceptPeer(MAX_PEERS_PER_SHARD, 10)).toBe(false);
    expect(shouldAcceptPeer(2, MAX_TOTAL_PEERS)).toBe(false);
  });

  it('caps gossip targets at GOSSIP_FANOUT and excludes sender and banned peers', () => {
    const peers = Array.from({ length: 12 }, (_, i) => `peer-${i}`);
    const banned = new Set(['peer-2', 'peer-5']);

    const targets = selectGossipTargets(
      [...peers, 'peer-0', 'peer-1'],
      GOSSIP_FANOUT,
      'peer-0',
      (id) => banned.has(id),
      () => 0.42
    );

    expect(targets).toHaveLength(GOSSIP_FANOUT);
    expect(new Set(targets).size).toBe(GOSSIP_FANOUT);
    expect(targets).not.toContain('peer-0');
    expect(targets).not.toContain('peer-2');
    expect(targets).not.toContain('peer-5');
  });
});

describe('hybrid relay sync: settings & buildRelaySyncFilters', () => {
  it('defaults enableHybridRelaySync to false in DEFAULT_SETTINGS', () => {
    expect(DEFAULT_SETTINGS.enableHybridRelaySync).toBe(false);
  });

  it('omits human author filter when hybridEnabled is false', () => {
    const filters = buildRelaySyncFilters({
      since: 1_700_000_000,
      modPackPubkeys: ['c'.repeat(64)],
      hybridEnabled: false,
      myPubkey: 'a'.repeat(64),
      followedPubkeys: ['b'.repeat(64)],
    });

    // Bot directory kind:0 + bot posts kind:1 + mod-pack kind:1985
    expect(filters).toHaveLength(3);
    expect(filters.some((f) => Array.isArray(f.kinds) && f.kinds.includes(6))).toBe(false);
  });

  it('includes deduplicated human authors (self + follows, excluding excluded keys, capped at 50) when enabled', () => {
    const myPubkey = '00'.repeat(32);
    const excluded = 'ff'.repeat(32);
    const manyFollows = Array.from({ length: 65 }, (_, i) =>
      (i + 1).toString(16).padStart(64, '1')
    );

    const filters = buildRelaySyncFilters({
      since: 1_700_000_000,
      modPackPubkeys: [],
      hybridEnabled: true,
      myPubkey,
      followedPubkeys: [excluded, myPubkey, ...manyFollows],
      excludePubkeys: [excluded],
    });

    const humanFilter = filters.find(
      (f) => Array.isArray(f.kinds) && (f.kinds as number[]).includes(6)
    );
    expect(humanFilter).toBeDefined();
    const authors = humanFilter?.authors as string[];
    expect(authors[0]).toBe(myPubkey);
    expect(authors).not.toContain(excluded);
    expect(new Set(authors).size).toBe(authors.length);
    expect(authors.length).toBeLessThanOrEqual(50);
  });
});
