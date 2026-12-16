import { describe, it, expect, vi } from 'vitest';
import { SeedNodeClient, validateSeedUrl } from '../client.js';

describe('validateSeedUrl', () => {
  it('accepts localhost/127.0.0.1 HTTP/HTTPS by default and remote HTTPS only when opted in', () => {
    expect(validateSeedUrl('http://127.0.0.1:8787/')).toBe('http://127.0.0.1:8787');
    expect(validateSeedUrl('http://localhost:8787')).toBe('http://localhost:8787');
    expect(validateSeedUrl('https://localhost:8787/')).toBe('https://localhost:8787');
    expect(() => validateSeedUrl('https://seed.example.com/api/')).toThrow();
    expect(validateSeedUrl('https://seed.example.com/api/', true)).toBe(
      'https://seed.example.com/api'
    );
  });

  it('rejects plain HTTP on non-localhost hosts, credentials, query strings, and hashes', () => {
    expect(() => validateSeedUrl('http://seed.example.com:8787')).toThrow();
    expect(() => validateSeedUrl('https://user:pass@127.0.0.1:8787')).toThrow();
    expect(() => validateSeedUrl('https://seed.example.com/?x=1')).toThrow();
    expect(() => validateSeedUrl('https://seed.example.com/#frag')).toThrow();
    expect(() => validateSeedUrl('https://169.254.169.254/', true)).toThrow();
    expect(() => validateSeedUrl('https://10.0.0.5:8787/', true)).toThrow();
    expect(() => validateSeedUrl('https://[::ffff:127.0.0.1]:8787/', true)).toThrow();
    expect(() => validateSeedUrl('')).toThrow();
  });
});

describe('SeedNodeClient', () => {
  it('sends Bearer authorization and parses /info, /post, and /follow responses', async () => {
    const fetchMock = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) => {
      return new Response(
        JSON.stringify({
          accepted: true,
          cached_events: 2,
          event: {
            id: 'a'.repeat(64),
            pubkey: 'b'.repeat(64),
            created_at: 1_700_000_000,
            kind: 1,
            tags: [],
            content: 'Hello P2P',
            sig: 'c'.repeat(128),
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    });

    const client = new SeedNodeClient({
      seedUrl: 'http://127.0.0.1:8787',
      apiToken: 'secret-token',
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    const postRes = await client.post({ content: 'Hello P2P' });
    expect(postRes.accepted).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [callUrl, callInit] = fetchMock.mock.calls[0];
    expect(callUrl).toBe('http://127.0.0.1:8787/post');
    expect((callInit?.headers as Record<string, string>).Authorization).toBe('Bearer secret-token');

    await client.follow({ target_pubkey: 'npub1' + 'q'.repeat(58), action: 'follow' });
    expect(fetchMock.mock.calls[1][0]).toBe('http://127.0.0.1:8787/follow');
  });

  it('throws clear errors when SEED_API_TOKEN is missing or HTTP status fails', async () => {
    const noTokenClient = new SeedNodeClient({
      seedUrl: 'http://127.0.0.1:8787',
      apiToken: '',
      fetchFn: vi.fn() as unknown as typeof fetch,
    });
    await expect(noTokenClient.getInfo()).rejects.toThrow(/SEED_API_TOKEN/);

    const errFetch = vi.fn(async () => new Response('Links not allowed\n' + 'x'.repeat(500), { status: 400 }));
    const errClient = new SeedNodeClient({
      seedUrl: 'http://127.0.0.1:8787',
      apiToken: 'tok',
      fetchFn: errFetch as unknown as typeof fetch,
    });
    try {
      await errClient.post({ content: 'https://bad.example' });
      expect.unreachable('Should throw on 400');
    } catch (err) {
      const msg = (err as Error).message;
      expect(msg).toMatch(/400.*Links not allowed/);
      expect(msg).not.toContain('\n');
      expect(msg.length).toBeLessThan(360);
    }

    expect((errFetch.mock.calls[0]?.[1] as RequestInit | undefined)?.redirect).toBe('error');
  });
});
