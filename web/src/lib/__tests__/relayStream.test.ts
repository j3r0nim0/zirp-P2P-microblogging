import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MAX_RELAY_FRAME_BYTES,
  RelayStreamManager,
  buildNip65EventTemplate,
  chunkAuthors,
  isValidWssUrl,
  normalizeWsFallbackUrl,
  parseNip65Relays,
} from '../relayStream';
import { validateEventEnvelope } from '../sanitizer';
import { buildRelaySyncFilters } from '../shards';
import type { NostrEvent } from '../../types/nostr';

function makeEvent(overrides: Partial<NostrEvent> = {}): NostrEvent {
  return {
    id: 'a'.repeat(64),
    pubkey: 'b'.repeat(64),
    created_at: Math.floor(Date.now() / 1000),
    kind: 1,
    tags: [],
    content: '',
    sig: 'c'.repeat(128),
    ...overrides,
  };
}

describe('relayStream: chunkAuthors', () => {
  it('returns empty array for empty input and splits >50 authors into chunks of <=50', () => {
    expect(chunkAuthors([])).toEqual([]);

    const exactly50 = Array.from({ length: 50 }, (_, i) => `pk-${i}`);
    expect(chunkAuthors(exactly50)).toEqual([exactly50]);

    const authors125 = Array.from({ length: 125 }, (_, i) => `pk-${i}`);
    const chunks = chunkAuthors(authors125);
    expect(chunks).toHaveLength(3);
    expect(chunks[0]).toHaveLength(50);
    expect(chunks[1]).toHaveLength(50);
    expect(chunks[2]).toHaveLength(25);
    expect(chunks.flat()).toEqual(authors125);
  });

  it('supports custom chunk sizes', () => {
    expect(chunkAuthors(['a', 'b', 'c', 'd', 'e'], 2)).toEqual([['a', 'b'], ['c', 'd'], ['e']]);
  });
});

describe('relayStream: parseNip65Relays & buildNip65EventTemplate', () => {
  it('parses read/write/unmarked r tags, enforces wss:// only, and deduplicates', () => {
    const ev = makeEvent({
      kind: 10002,
      tags: [
        ['r', 'wss://relay.damus.io'],
        ['r', 'wss://nos.lol', 'read'],
        ['r', 'wss://relay.primal.net', 'write'],
        ['r', 'wss://relay.damus.io', 'read'], // duplicate of unmarked
        ['r', 'wss://nos.lol', 'read'], // duplicate read
        ['r', 'ws://insecure.example.com'],
        ['r', 'https://not-ws.example.com'],
        ['r', 'javascript:alert(1)'],
        ['r', 'wss://user:pass@bad.example.com'],
        ['r', 'wss://localhost:8787'],
        ['r', 'wss://127.0.0.1:8787'],
        ['r', 'wss://192.168.1.10/ws'],
        ['p', 'd'.repeat(64)],
      ],
    });

    const parsed = parseNip65Relays(ev);
    expect(parsed.read).toEqual(['wss://relay.damus.io', 'wss://nos.lol']);
    expect(parsed.write).toEqual(['wss://relay.damus.io', 'wss://relay.primal.net']);

    // IPv4-mapped/compatible IPv6, NAT64, 6to4, CGNAT, 0.0.0.0/8, trailing-dot localhost & canonicalization
    expect(isValidWssUrl('wss://[::ffff:127.0.0.1]:8787')).toBeNull();
    expect(isValidWssUrl('wss://[::ffff:169.254.169.254]/ws')).toBeNull();
    expect(isValidWssUrl('wss://[::127.0.0.1]/')).toBeNull();
    expect(isValidWssUrl('wss://[64:ff9b::127.0.0.1]/')).toBeNull();
    expect(isValidWssUrl('wss://[2002:7f00:1::]/')).toBeNull();
    expect(isValidWssUrl('wss://100.64.0.1/ws')).toBeNull();
    expect(isValidWssUrl('wss://100.100.100.100/ws')).toBeNull();
    expect(isValidWssUrl('wss://0.1.2.3/ws')).toBeNull();
    expect(isValidWssUrl('wss://localhost.:8787')).toBeNull();
    expect(isValidWssUrl('wss://Relay.Damus.IO:443/')).toBe('wss://relay.damus.io');

    expect(normalizeWsFallbackUrl('wss://Relay.Damus.IO:443/', false)).toBe('wss://relay.damus.io');
    expect(normalizeWsFallbackUrl('ws://remote.example.com:8787', true)).toBeNull();
    expect(normalizeWsFallbackUrl('wss://192.168.1.1:8787', true)).toBeNull();
    expect(normalizeWsFallbackUrl('ws://127.0.0.1:8787/ws', false)).toBeNull();
    expect(normalizeWsFallbackUrl('ws://127.0.0.1:8787/ws', true)).toBe('ws://127.0.0.1:8787/ws');
  });

  it('returns empty lists for non-10002 events', () => {
    const ev = makeEvent({
      kind: 1,
      tags: [['r', 'wss://relay.damus.io']],
    });
    expect(parseNip65Relays(ev)).toEqual({ read: [], write: [] });
  });

  it('builds valid kind: 10002 event templates with deduplicated wss:// tags and empty content', () => {
    const template = buildNip65EventTemplate(
      [
        'wss://relay.damus.io',
        '  wss://nos.lol  ',
        'wss://relay.damus.io',
        'ws://insecure.example.com',
        'https://wrong-scheme.example.com',
      ],
      1_700_000_123
    );

    expect(template).toEqual({
      kind: 10002,
      created_at: 1_700_000_123,
      tags: [
        ['r', 'wss://relay.damus.io'],
        ['r', 'wss://nos.lol'],
      ],
      content: '',
    });
  });
});

describe('sanitizer: kind 10002 envelope validation', () => {
  it('accepts valid kind: 10002 relay lists and rejects non-empty content', () => {
    const valid = makeEvent({
      kind: 10002,
      tags: [
        ['r', 'wss://relay.damus.io'],
        ['r', 'wss://nos.lol', 'write'],
      ],
      content: '',
    });
    expect(validateEventEnvelope(valid).ok).toBe(true);

    const invalidContent = makeEvent({
      kind: 10002,
      tags: [['r', 'wss://relay.damus.io']],
      content: 'unexpected content',
    });
    expect(validateEventEnvelope(invalidContent).ok).toBe(false);

    const privateHost = makeEvent({
      kind: 10002,
      tags: [['r', 'wss://127.0.0.1:8787']],
      content: '',
    });
    expect(validateEventEnvelope(privateHost).ok).toBe(false);

    const tooManyRelays = makeEvent({
      kind: 10002,
      tags: Array.from({ length: 13 }, (_, i) => ['r', `wss://relay${i}.example.com`]),
      content: '',
    });
    expect(validateEventEnvelope(tooManyRelays).ok).toBe(false);
  });
});

describe('shards: multi-chunk buildRelaySyncFilters for >50 authors', () => {
  it('chunks >50 deduplicated human authors into <=50 author filters while preserving bot and mod-pack filters', () => {
    const myPubkey = '00'.repeat(32);
    const modPubkey = 'ee'.repeat(32);
    const excluded = 'ff'.repeat(32);
    const follows = Array.from({ length: 120 }, (_, i) =>
      (i + 1).toString(16).padStart(64, '0')
    );

    const filters = buildRelaySyncFilters({
      since: 1_700_000_000,
      modPackPubkeys: [modPubkey],
      hybridEnabled: true,
      myPubkey,
      followedPubkeys: [excluded, myPubkey, follows[0], ...follows],
      excludePubkeys: [excluded],
    });

    // Bot profile filter + bot post filter + mod-pack filter + 3 human chunks (1 + 120 = 121 authors -> 50, 50, 21)
    expect(filters).toHaveLength(6);
    expect(filters[0]).toEqual({ kinds: [0], '#t': ['zirp-bot'], limit: 100 });
    expect(filters[1]).toEqual({ kinds: [1], '#t': ['zirp-bot'], since: 1_700_000_000, limit: 100 });
    expect(filters[2]).toMatchObject({ kinds: [1985], authors: [modPubkey] });

    const humanFilters = filters.slice(3);
    expect(humanFilters).toHaveLength(3);
    for (const f of humanFilters) {
      expect(f.kinds).toEqual([0, 1, 3, 6, 10002]);
      expect((f.authors as string[]).length).toBeLessThanOrEqual(50);
    }

    const combinedAuthors = humanFilters.flatMap((f) => f.authors as string[]);
    expect(combinedAuthors).toHaveLength(121);
    expect(combinedAuthors[0]).toBe(myPubkey);
    expect(combinedAuthors).not.toContain(excluded);
    expect(new Set(combinedAuthors).size).toBe(121);
  });

  it('applies botProfileSince only when requested so directory polling never crowds out older profiles', () => {
    const pollingFilters = buildRelaySyncFilters({
      since: 1_700_000_000,
      modPackPubkeys: [],
      hybridEnabled: false,
    });
    expect(pollingFilters[0]).toEqual({ kinds: [0], '#t': ['zirp-bot'], limit: 100 });
    expect('since' in pollingFilters[0]).toBe(false);
    expect(pollingFilters[1]).toEqual({ kinds: [1], '#t': ['zirp-bot'], since: 1_700_000_000, limit: 100 });

    const streamFilters = buildRelaySyncFilters({
      since: 1_700_000_000,
      botProfileSince: 1_699_999_700,
      modPackPubkeys: [],
      hybridEnabled: false,
    });
    expect(streamFilters[0]).toEqual({
      kinds: [0],
      '#t': ['zirp-bot'],
      since: 1_699_999_700,
      limit: 100,
    });
  });
});

class MockWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];

  url: string;
  readyState = MockWebSocket.OPEN;
  sent: string[] = [];
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onclose: ((ev: unknown) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(data);
  }

  close() {
    this.closed = true;
    this.readyState = MockWebSocket.CLOSED;
  }

  triggerOpen() {
    this.onopen?.({});
  }

  triggerMessage(data: string) {
    this.onmessage?.({ data } as MessageEvent);
  }

  triggerClose() {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({});
  }
}

describe('relayStream: RelayStreamManager', () => {
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    MockWebSocket.instances = [];
    vi.useFakeTimers();
    (globalThis as unknown as { WebSocket: typeof MockWebSocket }).WebSocket = MockWebSocket;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    (globalThis as unknown as { WebSocket: typeof WebSocket }).WebSocket = originalWebSocket;
  });

  it('connects only to valid wss:// relays, sends REQ, forwards EVENTs, and drops >16KB frames', async () => {
    const received: NostrEvent[] = [];
    const manager = new RelayStreamManager({
      onEvents: (events) => {
        received.push(...events);
      },
    });

    manager.start(
      ['wss://relay.damus.io', 'ws://insecure.example.com', 'wss://relay.damus.io'],
      [{ kinds: [1], since: 1000 }]
    );

    expect(MockWebSocket.instances).toHaveLength(1);
    const ws = MockWebSocket.instances[0];
    expect(ws.url).toBe('wss://relay.damus.io');

    ws.triggerOpen();
    await Promise.resolve();

    expect(ws.sent).toHaveLength(1);
    const reqFrame = JSON.parse(ws.sent[0]) as [string, string, Record<string, unknown>];
    expect(reqFrame[0]).toBe('REQ');
    const subId = reqFrame[1];
    expect(reqFrame[2]).toEqual({ kinds: [1], since: 1000 });

    const ev = makeEvent({ id: '1'.repeat(64), content: 'Live streamed post' });
    ws.triggerMessage(JSON.stringify(['EVENT', subId, ev]));
    expect(received).toEqual([ev]);

    // Frame exceeding 16_384 chars must be ignored
    const oversizedEv = makeEvent({
      id: '2'.repeat(64),
      content: 'x'.repeat(MAX_RELAY_FRAME_BYTES + 100),
    });
    const oversizedRaw = JSON.stringify(['EVENT', subId, oversizedEv]);
    expect(oversizedRaw.length).toBeGreaterThan(MAX_RELAY_FRAME_BYTES);
    ws.triggerMessage(oversizedRaw);
    expect(received).toHaveLength(1);

    manager.stop();
    expect(ws.closed).toBe(true);
    expect(ws.sent.some((s) => JSON.parse(s)[0] === 'CLOSE')).toBe(true);
  });

  it('reconnects with exponential backoff and halts cleanly on stop()', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const manager = new RelayStreamManager({
      onEvents: () => {},
      baseBackoffMs: 1000,
      maxBackoffMs: 4000,
    });

    manager.start(['wss://nos.lol'], [{ kinds: [1] }]);
    expect(MockWebSocket.instances).toHaveLength(1);

    // 1st disconnect -> 1000ms backoff
    MockWebSocket.instances[0].triggerClose();
    vi.advanceTimersByTime(999);
    expect(MockWebSocket.instances).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(MockWebSocket.instances).toHaveLength(2);

    // 2nd disconnect -> 2000ms backoff
    MockWebSocket.instances[1].triggerClose();
    vi.advanceTimersByTime(1999);
    expect(MockWebSocket.instances).toHaveLength(2);
    vi.advanceTimersByTime(1);
    expect(MockWebSocket.instances).toHaveLength(3);

    // 3rd disconnect -> 4000ms backoff (capped at maxBackoffMs)
    MockWebSocket.instances[2].triggerClose();
    vi.advanceTimersByTime(3999);
    expect(MockWebSocket.instances).toHaveLength(3);
    vi.advanceTimersByTime(1);
    expect(MockWebSocket.instances).toHaveLength(4);

    // EOSE resets backoff back to 1000ms
    const ws4 = MockWebSocket.instances[3];
    ws4.triggerOpen();
    await Promise.resolve();
    const subId = JSON.parse(ws4.sent[0])[1] as string;
    ws4.triggerMessage(JSON.stringify(['EOSE', subId]));
    ws4.triggerClose();

    vi.advanceTimersByTime(1000);
    expect(MockWebSocket.instances).toHaveLength(5);

    // stop() cancels any pending reconnect and closes active socket
    MockWebSocket.instances[4].triggerClose();
    manager.stop();
    vi.advanceTimersByTime(60_000);
    expect(MockWebSocket.instances).toHaveLength(5);
    expect(manager.isActive()).toBe(false);
  });

  it('passes relayUrl to filter resolver so outbox relays receive scoped filters', async () => {
    const seenUrls: Array<string | undefined> = [];
    const manager = new RelayStreamManager({ onEvents: () => {} });

    manager.start(['wss://relay.damus.io', 'wss://outbox.example.com'], (relayUrl) => {
      seenUrls.push(relayUrl);
      if (relayUrl === 'wss://outbox.example.com') {
        return [{ kinds: [1], authors: ['aa'.repeat(32)] }];
      }
      return [{ kinds: [1], authors: ['bb'.repeat(32), 'cc'.repeat(32)] }];
    });

    expect(MockWebSocket.instances).toHaveLength(2);
    MockWebSocket.instances[0].triggerOpen();
    MockWebSocket.instances[1].triggerOpen();
    await Promise.resolve();
    await Promise.resolve();

    expect(seenUrls).toEqual(['wss://relay.damus.io', 'wss://outbox.example.com']);
    const outboxReq = JSON.parse(MockWebSocket.instances[1].sent[0]) as [
      string,
      string,
      { authors: string[] },
    ];
    expect(outboxReq[2].authors).toEqual(['aa'.repeat(32)]);
    manager.stop();
  });
});
