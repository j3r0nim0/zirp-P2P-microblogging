import type { NostrEvent } from '../types/nostr';

export const MAX_RELAY_FRAME_BYTES = 16_384;
export const DEFAULT_BASE_BACKOFF_MS = 1_000;
export const DEFAULT_MAX_BACKOFF_MS = 60_000;

export type RelayFiltersInput =
  | Record<string, unknown>[]
  | ((relayUrl?: string) => Record<string, unknown>[] | Promise<Record<string, unknown>[]>);

export interface RelayStreamOptions {
  onEvents: (events: NostrEvent[]) => void | Promise<void>;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  maxFrameBytes?: number;
}

interface RelayConnectionState {
  url: string;
  subId: string;
  ws: WebSocket | null;
  attempt: number;
  reconnectTimer?: ReturnType<typeof setTimeout>;
  generation: number;
}

const WS_OPEN = typeof WebSocket !== 'undefined' && typeof WebSocket.OPEN === 'number' ? WebSocket.OPEN : 1;
const TEXT_ENCODER = new TextEncoder();

function isPrivateOrLocalHost(rawHost: string): boolean {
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
    /^(?:0{1,4}:){6}[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(host) ||
    /^(?:0{1,4}:){7}0{0,3}[01]$/i.test(host)
  ) {
    return true;
  }
  return false;
}

/**
 * Validates and canonicalizes a public WebSocket relay URL (`wss://` only, no credentials or private/local hosts).
 */
export function isValidWssUrl(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^wss:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'wss:' || !parsed.hostname) return null;
    if (parsed.username || parsed.password) return null;
    if (isPrivateOrLocalHost(parsed.hostname)) return null;
    const portPart = parsed.port && parsed.port !== '443' ? `:${parsed.port}` : '';
    const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
    return `wss://${parsed.hostname}${portPart}${cleanPath}${parsed.search}${parsed.hash}`;
  } catch {
    return null;
  }
}

/**
 * Validates and canonicalizes a manual WebSocket signaling fallback URL.
 * Accepts public `wss://` relays everywhere, and permits `ws://127.0.0.1` /
 * `ws://localhost` only when `allowLocalWs` is true (local development).
 */
export function normalizeWsFallbackUrl(
  raw: string,
  allowLocalWs = typeof window !== 'undefined' &&
    (window.location.protocol === 'file:' ||
      window.location.hostname === 'localhost' ||
      window.location.hostname === '127.0.0.1')
): string | null {
  const publicWss = isValidWssUrl(raw);
  if (publicWss) return publicWss;
  if (!allowLocalWs || typeof raw !== 'string') return null;

  const trimmed = raw.trim();
  if (!/^ws:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'ws:') return null;
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') return null;
    const portPart = parsed.port ? `:${parsed.port}` : '';
    const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
    return `ws://${parsed.hostname}${portPart}${cleanPath}`;
  } catch {
    return null;
  }
}

/**
 * Splits a list of author pubkeys into bounded chunks (default 50) for Nostr REQ filters.
 */
export function chunkAuthors(authors: string[], chunkSize = 50): string[][] {
  if (!Array.isArray(authors) || authors.length === 0) return [];
  const size = Number.isFinite(chunkSize) && chunkSize >= 1 ? Math.floor(chunkSize) : 50;
  const chunks: string[][] = [];
  for (let i = 0; i < authors.length; i += size) {
    chunks.push(authors.slice(i, i + size));
  }
  return chunks;
}

/**
 * Parses a NIP-65 (`kind: 10002`) relay list event into deduplicated `wss://` read and write lists.
 * Tags without a marker apply to both read and write; `"read"` and `"write"` apply to their respective sets.
 */
export function parseNip65Relays(ev: NostrEvent): { read: string[]; write: string[] } {
  const read = new Set<string>();
  const write = new Set<string>();

  if (!ev || ev.kind !== 10002 || !Array.isArray(ev.tags)) {
    return { read: [], write: [] };
  }

  for (const tag of ev.tags) {
    if (!Array.isArray(tag) || tag[0] !== 'r' || typeof tag[1] !== 'string') continue;
    const url = isValidWssUrl(tag[1]);
    if (!url) continue;

    const marker = typeof tag[2] === 'string' ? tag[2].trim().toLowerCase() : '';
    if (!marker) {
      read.add(url);
      write.add(url);
    } else if (marker === 'read') {
      read.add(url);
    } else if (marker === 'write') {
      write.add(url);
    }
  }

  return {
    read: Array.from(read),
    write: Array.from(write),
  };
}

/**
 * Builds an unsigned NIP-65 (`kind: 10002`) event template containing deduplicated valid `wss://` `["r", url]` tags.
 */
export function buildNip65EventTemplate(
  relays: string[],
  createdAt = Math.floor(Date.now() / 1000)
): {
  kind: 10002;
  created_at: number;
  tags: string[][];
  content: string;
} {
  const seen = new Set<string>();
  const tags: string[][] = [];

  for (const raw of relays) {
    const url = isValidWssUrl(raw);
    if (!url || seen.has(url)) continue;
    seen.add(url);
    tags.push(['r', url]);
  }

  return {
    kind: 10002,
    created_at: createdAt,
    tags,
    content: '',
  };
}

function makeSubId(): string {
  return `zirp-stream-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Maintains persistent WebSocket `REQ` subscriptions across active `wss://` relays
 * with exponential backoff reconnect, 16 KB frame cap, and clean `stop()` teardown.
 */
export class RelayStreamManager {
  private readonly onEvents: (events: NostrEvent[]) => void | Promise<void>;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly maxFrameBytes: number;
  private connections = new Map<string, RelayConnectionState>();
  private filtersInput: RelayFiltersInput = [];
  private stopped = true;
  private generation = 0;

  constructor(options: RelayStreamOptions) {
    this.onEvents = options.onEvents;
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.maxFrameBytes = options.maxFrameBytes ?? MAX_RELAY_FRAME_BYTES;
  }

  public isActive(): boolean {
    return !this.stopped;
  }

  public getActiveRelays(): string[] {
    return Array.from(this.connections.keys());
  }

  public start(relays: string[], filters: RelayFiltersInput): void {
    this.stop();

    const validRelays: string[] = [];
    const seen = new Set<string>();
    for (const raw of relays) {
      const url = isValidWssUrl(raw);
      if (url && !seen.has(url)) {
        seen.add(url);
        validRelays.push(url);
      }
    }

    if (validRelays.length === 0) return;

    this.stopped = false;
    this.filtersInput = filters;
    const gen = this.generation;

    for (const url of validRelays) {
      const state: RelayConnectionState = {
        url,
        subId: makeSubId(),
        ws: null,
        attempt: 0,
        generation: gen,
      };
      this.connections.set(url, state);
      this.connectRelay(state);
    }
  }

  public async updateFilters(filters: RelayFiltersInput): Promise<void> {
    this.filtersInput = filters;
    if (this.stopped) return;

    const gen = this.generation;
    if (this.stopped) return;

    for (const state of this.connections.values()) {
      const ws = state.ws;
      if (!ws || ws.readyState !== WS_OPEN) continue;

      const resolved = await this.resolveFilters(state.url);
      if (this.stopped || gen !== this.generation || resolved.length === 0) continue;

      const oldSubId = state.subId;
      state.subId = makeSubId();
      try {
        ws.send(JSON.stringify(['CLOSE', oldSubId]));
        ws.send(JSON.stringify(['REQ', state.subId, ...resolved]));
      } catch {
        // Reconnect flow will handle broken sockets
      }
    }
  }

  public stop(): void {
    this.stopped = true;
    this.generation += 1;

    for (const state of this.connections.values()) {
      if (state.reconnectTimer !== undefined) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = undefined;
      }
      if (state.ws) {
        const ws = state.ws;
        state.ws = null;
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        if (ws.readyState === WS_OPEN) {
          try {
            ws.send(JSON.stringify(['CLOSE', state.subId]));
          } catch {
            // Ignore close frame errors
          }
        }
        try {
          ws.close();
        } catch {
          // Ignore close errors
        }
      }
    }

    this.connections.clear();
  }

  private async resolveFilters(relayUrl?: string): Promise<Record<string, unknown>[]> {
    try {
      const result =
        typeof this.filtersInput === 'function' ? await this.filtersInput(relayUrl) : this.filtersInput;
      return Array.isArray(result) ? result : [];
    } catch {
      return [];
    }
  }

  private connectRelay(state: RelayConnectionState): void {
    if (this.stopped || state.generation !== this.generation) return;

    let ws: WebSocket;
    try {
      ws = new WebSocket(state.url);
    } catch {
      this.scheduleReconnect(state);
      return;
    }

    state.ws = ws;
    let closed = false;

    const handleDisconnect = () => {
      if (closed) return;
      closed = true;
      if (state.ws === ws) {
        state.ws = null;
      }
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      this.scheduleReconnect(state);
    };

    ws.onopen = () => {
      void (async () => {
        if (this.stopped || state.generation !== this.generation || state.ws !== ws) return;
        const filters = await this.resolveFilters(state.url);
        if (this.stopped || state.generation !== this.generation || state.ws !== ws) return;
        if (filters.length === 0) return;

        state.subId = makeSubId();
        if (ws.readyState === WS_OPEN) {
          try {
            ws.send(JSON.stringify(['REQ', state.subId, ...filters]));
          } catch {
            handleDisconnect();
          }
        }
      })();
    };

    ws.onmessage = (msg: MessageEvent) => {
      if (this.stopped || state.generation !== this.generation) return;
      const raw = typeof msg.data === 'string' ? msg.data : String(msg.data ?? '');
      if (raw.length > this.maxFrameBytes) return;
      if (
        raw.length > Math.floor(this.maxFrameBytes / 3) &&
        TEXT_ENCODER.encode(raw).byteLength > this.maxFrameBytes
      ) {
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return;
      }

      if (!Array.isArray(parsed)) return;

      if (parsed[0] === 'EOSE' && parsed[1] === state.subId) {
        state.attempt = 0;
        return;
      }

      if (parsed[0] === 'EVENT' && parsed[1] === state.subId && parsed[2] && typeof parsed[2] === 'object') {
        state.attempt = 0;
        try {
          void Promise.resolve(this.onEvents([parsed[2] as NostrEvent])).catch(() => {});
        } catch {
          // Ignore callback errors
        }
      }
    };

    ws.onerror = () => {
      try {
        ws.close();
      } catch {
        // Ignore close errors
      }
      handleDisconnect();
    };

    ws.onclose = () => {
      handleDisconnect();
    };
  }

  private scheduleReconnect(state: RelayConnectionState): void {
    if (this.stopped || state.generation !== this.generation) return;
    if (state.reconnectTimer !== undefined) return;

    const baseDelay = Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, state.attempt));
    const jitter = Math.floor(baseDelay * 0.25 * Math.random());
    const jitteredDelay = baseDelay + jitter;
    state.attempt = Math.min(state.attempt + 1, 10);

    state.reconnectTimer = setTimeout(() => {
      state.reconnectTimer = undefined;
      if (this.stopped || state.generation !== this.generation) return;
      this.connectRelay(state);
    }, jitteredDelay);
  }
}
