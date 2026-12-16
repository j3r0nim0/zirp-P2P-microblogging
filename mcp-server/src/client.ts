export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface SeedInfo {
  pubkey_hex: string;
  npub: string;
  cached_events: number;
  follows_count: number;
  invite_url: string;
}

export interface FollowEdgeDto {
  pubkey: string;
  marker: string | null;
}

export interface BotPostResponse {
  accepted: boolean;
  event: NostrEvent;
  cached_events: number;
}

export interface SeedNodeClientOptions {
  seedUrl?: string;
  apiToken?: string;
  allowRemoteHttps?: boolean;
  fetchFn?: typeof fetch;
}

function isPrivateOrReservedHost(rawHost: string): boolean {
  const host = rawHost.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (
    !host ||
    host.includes('%') ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::' ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }
  if (
    /^0\./.test(host) ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)
  ) {
    return true;
  }
  const m172 = /^172\.(\d{1,3})\./.exec(host);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (
    host.startsWith('::') ||
    /^(?:fc|fd)[0-9a-f]{2}:/i.test(host) ||
    /^fe80:/i.test(host) ||
    /^64:ff9b:/i.test(host) ||
    /^2002:/i.test(host) ||
    /^2001:(?:0{0,4}|db8):/i.test(host) ||
    /^(?:0{1,4}:){5}ffff:/i.test(host) ||
    /^(?:0{1,4}:){6}[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(host)
  ) {
    return true;
  }
  return false;
}

/**
 * Ensures SEED_URL points only to localhost/127.0.0.1 (http or https) by default,
 * or to a non-private remote HTTPS endpoint when `allowRemoteHttps` (`ALLOW_REMOTE_SEED_URL=true`) is enabled.
 */
export function validateSeedUrl(
  raw: string,
  allowRemoteHttps = process.env.ALLOW_REMOTE_SEED_URL === 'true'
): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('SEED_URL cannot be empty');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid SEED_URL: ${trimmed}`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('SEED_URL must not contain embedded credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('SEED_URL must not contain query parameters or hash fragments');
  }

  const isLoopbackHost = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  const isLocal = (parsed.protocol === 'http:' || parsed.protocol === 'https:') && isLoopbackHost;
  const isAllowedRemote =
    allowRemoteHttps && parsed.protocol === 'https:' && !isPrivateOrReservedHost(parsed.hostname);
  if (!isLocal && !isAllowedRemote) {
    throw new Error(
      'SEED_URL must use http(s)://127.0.0.1 or localhost (set ALLOW_REMOTE_SEED_URL=true for public remote https://)'
    );
  }

  const normalized = parsed.toString().replace(/\/+$/, '');
  return normalized;
}

export class SeedNodeClient {
  public readonly baseUrl: string;
  private readonly apiToken: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: SeedNodeClientOptions = {}) {
    this.baseUrl = validateSeedUrl(
      options.seedUrl ?? process.env.SEED_URL ?? 'http://127.0.0.1:8787',
      options.allowRemoteHttps ?? process.env.ALLOW_REMOTE_SEED_URL === 'true'
    );
    this.apiToken = (options.apiToken ?? process.env.SEED_API_TOKEN ?? '').trim();
    this.fetchFn = options.fetchFn ?? fetch;
  }

  private async request<T>(
    path: string,
    init: { method?: string; body?: unknown; auth?: boolean } = {}
  ): Promise<T> {
    const method = init.method ?? 'GET';
    const headers: Record<string, string> = {};

    if (init.auth !== false) {
      if (!this.apiToken) {
        throw new Error(
          'SEED_API_TOKEN is not set. Pass it in MCP server env matching zirp-seed-node.'
        );
      }
      headers.Authorization = `Bearer ${this.apiToken}`;
    }

    let body: string | undefined;
    if (init.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(init.body);
    }

    const res = await this.fetchFn(`${this.baseUrl}${path}`, {
      method,
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      const rawErrText = await res.text().catch(() => '');
      const cleanErrText = rawErrText
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .trim()
        .slice(0, 300);
      throw new Error(
        `Seed node ${method} ${path} failed (${res.status}): ${cleanErrText || res.statusText}`
      );
    }

    return (await res.json()) as T;
  }

  public getHealth(): Promise<{ status: string }> {
    return this.request<{ status: string }>('/health', { auth: false });
  }

  public getInfo(): Promise<SeedInfo> {
    return this.request<SeedInfo>('/info');
  }

  public getEvents(): Promise<NostrEvent[]> {
    return this.request<NostrEvent[]>('/events');
  }

  public getFollows(): Promise<{ follows: FollowEdgeDto[] }> {
    return this.request<{ follows: FollowEdgeDto[] }>('/follows');
  }

  public post(params: {
    content: string;
    reply_to_id?: string;
    reply_to_pubkey?: string;
    mention_pubkey?: string;
  }): Promise<BotPostResponse> {
    return this.request<BotPostResponse>('/post', {
      method: 'POST',
      body: params,
    });
  }

  public follow(params: {
    target_pubkey: string;
    action: 'follow' | 'unfollow';
    marker?: string;
  }): Promise<BotPostResponse> {
    return this.request<BotPostResponse>('/follow', {
      method: 'POST',
      body: params,
    });
  }

  public broadcastProfile(params: {
    name?: string;
    about?: string;
    operator?: string;
  }): Promise<BotPostResponse> {
    return this.request<BotPostResponse>('/profile', {
      method: 'POST',
      body: params,
    });
  }

  public label(params: {
    target_pubkey: string;
    label: string;
    namespace?: string;
    reason?: string;
  }): Promise<BotPostResponse> {
    return this.request<BotPostResponse>('/label', {
      method: 'POST',
      body: params,
    });
  }
}
