import { joinRoom, scale, type DataPayload, type Room } from 'trystero';
import { db, getSettings, runLruEviction, updateSettings } from './db';
import {
  applyDecryptedMuteTags,
  applyDecryptedPrefsPayload,
  buildEncryptedPrefsPayload,
  ENCRYPTED_PREFS_D_TAG,
  isPrivateSelfEventKind,
} from './encryptedPrefs';
import type { ActiveIdentity } from './keystore';
import { buildReportTemplate } from './moderation';
import { buildRanges, diffRanges, areRangesDisjointAndSorted } from './negentropy';
import { sanitizePostText } from './sanitizer';
import {
  GOSSIP_FANOUT,
  MAX_ACTIVE_SHARDS,
  MAX_PEERS_PER_SHARD,
  MAX_TOTAL_PEERS,
  PEER_SHED_COOLDOWN_MS,
  selectGossipTargets,
  selectPriorityShards,
  shouldAcceptPeer,
} from './overlay';
import {
  RelayStreamManager,
  buildNip65EventTemplate,
  chunkAuthors,
  isValidWssUrl,
  normalizeWsFallbackUrl,
  parseNip65Relays,
} from './relayStream';
import {
  DEFAULT_ICE_SERVERS,
  DEFAULT_NOSTR_RELAYS,
  DEFAULT_SHARD_COUNT,
  buildRelaySyncFilters,
  getAuthorShard,
  normalizeShardCount,
  parseIceServersInput,
} from './shards';
import { WELCOME_BOT_PUBKEY } from './welcomeBot';
import type {
  MeshStatus,
  NegentropyPayload,
  NostrEvent,
  ReportCategory,
  WorkerRequest,
  WorkerResponse,
} from '../types/nostr';

const APP_ID = 'zirp-p2p-v1';
const LEADER_LOCK_NAME = 'zirp-p2p-mesh-leader-v1';
const BROADCAST_CHANNEL_NAME = 'zirp-p2p-tabs-v1';
const MAX_BATCH_EVENTS = 12;
const PEER_BAN_THRESHOLD = -10;
const PEER_BAN_DURATION_MS = 15 * 60 * 1000;
const MAX_BANNED_MAP_SIZE = 1000;
const MAX_EVENTS_PER_MIN_PER_PEER = 60;
const MAX_NEG_ROUNDS_PER_MIN = 8;
const MAX_NEG_RANGES_PER_MSG = 16;
const MAX_GLOBAL_EGRESS_PER_MIN = 240;
const MAX_OFFERED_IDS_PER_PEER = 500;
const MAX_SHED_MAP_SIZE = 2000;
const WORKER_TIMEOUT_MS = 15_000;
const MAX_OUTBOX_RELAYS = 12;

type StatusListener = (status: MeshStatus) => void;

// Broadcast only eventId across tabs so the leader reads verified events from IndexedDB
interface TabBroadcast {
  type: 'PUBLISH_EVENT_ID' | 'STATUS_UPDATE' | 'DEVICE_PURGED';
  eventId?: string;
  status?: MeshStatus;
}

class MeshController {
  private worker: Worker;
  private pending = new Map<
    string,
    { resolve: (res: WorkerResponse) => void; reject: (err: Error) => void; timer: number }
  >();
  private channel: BroadcastChannel;
  private rooms = new Map<string, Room>();
  private shardPeers = new Map<string, Set<string>>();
  private sendBatchMap = new Map<string, (payload: { events: NostrEvent[] }, targetPeer?: string) => void>();
  private sendNegMap = new Map<string, (payload: NegentropyPayload, targetPeer?: string) => void>();
  private peers = new Set<string>();
  private bannedPeers = new Map<string, number>();
  private shedPeers = new Map<string, number>();
  private peerIngressCounts = new Map<string, { windowStart: number; count: number }>();
  private peerNegCounts = new Map<string, { windowStart: number; count: number }>();
  private offeredIdsByPeer = new Map<string, Set<string>>();
  private globalEgressWindow = { windowStart: Date.now(), count: 0 };
  private isLeader = false;
  private statusListeners = new Set<StatusListener>();
  private purgeListeners = new Set<() => void>();
  private started = false;
  private purged = false;
  private myPubkey?: string;
  private activeRelays: string[] = DEFAULT_NOSTR_RELAYS;
  private iceServers: RTCIceServer[] = DEFAULT_ICE_SERVERS;
  private forceTurnRelay = false;
  private hybridRelaySync = false;
  private encryptedPrefsSync = false;
  private relayFirstMode = false;
  private shardCount = DEFAULT_SHARD_COUNT;
  private mode: 'nostr-relays' | 'ws-fallback' = 'nostr-relays';
  private relayStream: RelayStreamManager;
  private streamBuffer = new Map<string, NostrEvent>();
  private streamFlushTimer: number | null = null;
  private streamFlushing = false;
  private streamRestartTimer: number | null = null;
  private relaySyncTimer: number | null = null;
  private evictionInterval: number | null = null;

  constructor() {
    this.relayStream = new RelayStreamManager({
      onEvents: (events) => this.handleStreamedRelayEvents(events),
    });

    this.worker = new Worker(new URL('../worker/crypto.worker.ts', import.meta.url), {
      type: 'module',
    });

    this.worker.onmessage = (msg: MessageEvent<WorkerResponse>) => {
      const entry = this.pending.get(msg.data.requestId);
      if (entry) {
        clearTimeout(entry.timer);
        this.pending.delete(msg.data.requestId);
        entry.resolve(msg.data);
      }
    };

    this.worker.onerror = (err) => {
      const error = new Error(err.message || 'Crypto worker error');
      for (const [id, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(error);
        this.pending.delete(id);
      }
    };

    this.channel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
    this.channel.onmessage = async (ev: MessageEvent<TabBroadcast>) => {
      const data = ev.data;
      if (this.purged) return;
      if (data.type === 'DEVICE_PURGED') {
        await this.teardownLocalRuntime(false);
        for (const listener of this.purgeListeners) {
          listener();
        }
        return;
      }
      if (data.type === 'PUBLISH_EVENT_ID' && data.eventId && this.isLeader) {
        // Load verified self-authored event from IndexedDB — never trust raw BroadcastChannel payloads
        const stored = await db.events.get(data.eventId);
        if (
          stored &&
          stored.pubkey !== WELCOME_BOT_PUBKEY &&
          Boolean(this.myPubkey && stored.pubkey === this.myPubkey)
        ) {
          const { id, pubkey, created_at, kind, tags, content, sig } = stored;
          const verifiedEvent: NostrEvent = { id, pubkey, created_at, kind, tags, content, sig };
          if (!isPrivateSelfEventKind(stored.kind)) {
            this.gossipEvents([verifiedEvent]);
            void this.publishEventToRelays(verifiedEvent);
          } else if (this.encryptedPrefsSync) {
            void this.publishEventToRelays(verifiedEvent);
          }
        }
      } else if (data.type === 'STATUS_UPDATE' && data.status && !this.isLeader) {
        this.emitStatus(data.status);
      }
    };
  }

  public onPurged(listener: () => void): () => void {
    this.purgeListeners.add(listener);
    return () => this.purgeListeners.delete(listener);
  }

  private async teardownLocalRuntime(broadcastPurge: boolean): Promise<void> {
    if (this.purged) return;
    this.purged = true;
    this.isLeader = false;
    this.hybridRelaySync = false;
    this.encryptedPrefsSync = false;

    if (this.relaySyncTimer !== null) {
      clearTimeout(this.relaySyncTimer);
      this.relaySyncTimer = null;
    }
    if (this.evictionInterval !== null) {
      clearInterval(this.evictionInterval);
      this.evictionInterval = null;
    }
    this.stopRelayStream();

    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error('Device purged'));
      this.pending.delete(id);
    }

    const activeRooms = Array.from(this.rooms.values());
    this.rooms.clear();
    this.shardPeers.clear();
    this.sendBatchMap.clear();
    this.sendNegMap.clear();
    this.peers.clear();
    await Promise.allSettled(activeRooms.map((room) => room.leave()));

    try {
      this.worker.terminate();
    } catch {
      // Ignore worker termination errors
    }

    if (broadcastPurge) {
      try {
        this.channel.postMessage({ type: 'DEVICE_PURGED' } satisfies TabBroadcast);
      } catch {
        // Ignore broadcast errors
      }
    }
    try {
      this.channel.close();
    } catch {
      // Ignore channel close errors
    }
    try {
      db.close();
    } catch {
      // Ignore DB close errors
    }
  }

  public async shutdownForPurge(): Promise<void> {
    await this.teardownLocalRuntime(true);
  }

  public setMyPubkey(pubkey: string) {
    this.myPubkey = pubkey;
    if (this.isLeader) {
      void this.joinWotShards();
      if (this.hybridRelaySync) {
        void this.startRelayStream();
      }
    }
  }

  public async switchIdentitySession(
    nextPubkey: string,
    prevPubkey?: string,
    restoredIdentity?: ActiveIdentity
  ): Promise<void> {
    if (prevPubkey && prevPubkey !== nextPubkey) {
      await db.blacklist.clear();
      await db.events
        .where('[pubkey+created_at]')
        .between([prevPubkey, 0], [prevPubkey, Number.MAX_SAFE_INTEGER])
        .filter((e) => isPrivateSelfEventKind(e.kind))
        .delete();
    }
    await this.callWorker({
      type: 'RESET_WORKER_SESSION',
      requestId: crypto.randomUUID(),
    }).catch(() => {});
    this.setMyPubkey(nextPubkey);
    if (this.isLeader) {
      void this.syncBotsFromRelays();
    }
    if (restoredIdentity) {
      void this.pullSelfAccountStateFromRelays(restoredIdentity);
    }
  }

  public getStatus(): MeshStatus {
    return {
      isLeader: this.isLeader,
      shards: Array.from(this.rooms.keys()),
      peerCount: this.peers.size,
      peers: Array.from(this.peers),
      relays: this.activeRelays,
      mode: this.mode,
    };
  }

  public onStatus(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    listener(this.getStatus());
    return () => this.statusListeners.delete(listener);
  }

  private emitStatus(override?: MeshStatus) {
    const status = override ?? this.getStatus();
    for (const listener of this.statusListeners) {
      listener(status);
    }
    if (this.isLeader) {
      this.channel.postMessage({ type: 'STATUS_UPDATE', status } satisfies TabBroadcast);
    }
  }

  private isPeerBanned(peerId: string): boolean {
    const until = this.bannedPeers.get(peerId);
    if (!until) return false;
    if (until > Date.now()) return true;
    this.bannedPeers.delete(peerId);
    return false;
  }

  private closePeerConnection(peerId: string) {
    for (const room of this.rooms.values()) {
      const pc = room.getPeers()[peerId]?.connection;
      if (pc) {
        try {
          pc.close();
        } catch {
          // Ignore close errors
        }
      }
    }
  }

  private closePeerInShard(shardId: string, peerId: string) {
    const pc = this.rooms.get(shardId)?.getPeers()[peerId]?.connection;
    if (pc) {
      try {
        pc.close();
      } catch {
        // Ignore close errors
      }
    }
  }

  private isPeerInAnyShard(peerId: string): boolean {
    for (const peers of this.shardPeers.values()) {
      if (peers.has(peerId)) return true;
    }
    return false;
  }

  private recordShedPeer(shardId: string, peerId: string) {
    if (this.shedPeers.size >= MAX_SHED_MAP_SIZE) {
      const oldest = this.shedPeers.keys().next().value;
      if (oldest) this.shedPeers.delete(oldest);
    }
    this.shedPeers.set(`${shardId}:${peerId}`, Date.now() + PEER_SHED_COOLDOWN_MS);
  }

  private callWorker(req: WorkerRequest): Promise<WorkerResponse> {
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(req.requestId);
        reject(new Error('Crypto worker request timed out'));
      }, WORKER_TIMEOUT_MS);

      this.pending.set(req.requestId, { resolve, reject, timer });
      this.worker.postMessage(req);
    });
  }

  public start() {
    if (this.started) return;
    this.started = true;

    if (typeof navigator !== 'undefined' && 'locks' in navigator) {
      navigator.locks.request(LEADER_LOCK_NAME, () => {
        void this.becomeLeader();
        return new Promise<void>(() => {});
      });
    } else {
      void this.becomeLeader();
    }
  }

  private async becomeLeader() {
    this.isLeader = true;
    const settings = await getSettings();

    const now = Date.now();
    const scores = await db.peer_scores.toArray();
    for (const s of scores) {
      if (s.bannedUntil && s.bannedUntil > now) {
        this.bannedPeers.set(s.peerId, s.bannedUntil);
      }
    }

    const validFallback = settings.useWsRelayFallback
      ? normalizeWsFallbackUrl(settings.wsRelayFallbackUrl)
      : null;
    if (validFallback) {
      this.activeRelays = [validFallback];
      this.mode = 'ws-fallback';
    } else {
      this.activeRelays = DEFAULT_NOSTR_RELAYS;
      this.mode = 'nostr-relays';
    }

    this.iceServers =
      settings.useCustomIceServers && settings.customIceServers?.trim()
        ? parseIceServersInput(settings.customIceServers)
        : DEFAULT_ICE_SERVERS;
    this.forceTurnRelay = Boolean(settings.useCustomIceServers && settings.forceTurnRelay);
    this.hybridRelaySync = Boolean(settings.enableHybridRelaySync);
    this.encryptedPrefsSync = Boolean(settings.enableEncryptedPrefsSync);
    this.relayFirstMode = Boolean(settings.relayFirstMode);
    this.shardCount = normalizeShardCount(settings.shardCount);

    await this.joinWotShards();
    void this.syncBotsFromRelays();
    if (this.hybridRelaySync) {
      void this.startRelayStream();
    }

    const scheduleRelaySync = () => {
      if (this.purged) return;
      const delay = 60_000 + Math.floor(Math.random() * 25_000);
      this.relaySyncTimer = window.setTimeout(() => {
        this.relaySyncTimer = null;
        if (this.purged) return;
        void this.syncBotsFromRelays().finally(scheduleRelaySync);
      }, delay);
    };
    scheduleRelaySync();

    this.evictionInterval = window.setInterval(() => {
      if (this.purged) return;
      void runLruEviction(this.myPubkey);
      // Sweep expired ban and shed cooldown entries
      const t = Date.now();
      for (const [pid, until] of this.bannedPeers) {
        if (until <= t) this.bannedPeers.delete(pid);
      }
      for (const [key, until] of this.shedPeers) {
        if (until <= t) this.shedPeers.delete(key);
      }
    }, 10 * 60 * 1000);

    this.emitStatus();
  }

  public async setRelayFirstMode(enabled: boolean): Promise<void> {
    this.relayFirstMode = enabled;
    if (!this.isLeader) return;
    await this.joinWotShards();
    this.emitStatus();
  }

  public async setShardCount(count: number): Promise<void> {
    const normalized = normalizeShardCount(count);
    if (normalized === this.shardCount) return;
    this.shardCount = normalized;
    if (!this.isLeader) return;
    const oldRooms = Array.from(this.rooms.values());
    this.rooms.clear();
    this.shardPeers.clear();
    this.sendBatchMap.clear();
    this.sendNegMap.clear();
    this.peers.clear();
    await Promise.allSettled(oldRooms.map((r) => r.leave()));
    await this.joinWotShards();
    this.emitStatus();
  }

  public async joinWotShards() {
    if (!this.isLeader) return;
    if (!this.myPubkey) return;

    const follows = await db.follows.where('follower').equals(this.myPubkey).toArray();
    const followedPubkeys = follows
      .map((edge) => edge.target)
      .filter((target) => target !== WELCOME_BOT_PUBKEY);

    const maxShards = this.relayFirstMode && this.hybridRelaySync ? 1 : MAX_ACTIVE_SHARDS;
    const targetShards = selectPriorityShards(
      this.myPubkey,
      followedPubkeys,
      maxShards,
      this.shardCount
    );
    const targetSet = new Set(targetShards);

    for (const [existingShard, room] of Array.from(this.rooms.entries())) {
      if (!targetSet.has(existingShard)) {
        this.rooms.delete(existingShard);
        this.shardPeers.delete(existingShard);
        this.sendBatchMap.delete(existingShard);
        this.sendNegMap.delete(existingShard);
        void room.leave().catch(() => {});
      }
    }
    this.peers.clear();
    for (const shardSet of this.shardPeers.values()) {
      for (const p of shardSet) this.peers.add(p);
    }

    for (const shardId of targetShards) {
      this.joinShard(shardId);
    }
  }

  private queryRelayOnce(
    url: string,
    filter: Record<string, unknown>,
    timeoutMs = 5000
  ): Promise<NostrEvent[]> {
    return new Promise((resolve) => {
      const collected: NostrEvent[] = [];
      const subId = `zirp-${Math.random().toString(36).slice(2, 10)}`;
      let settled = false;
      let ws: WebSocket | null = null;

      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (ws && ws.readyState === WebSocket.OPEN) {
          try {
            ws.send(JSON.stringify(['CLOSE', subId]));
          } catch {
            // ignore close frame errors
          }
        }
        try {
          ws?.close();
        } catch {
          // ignore
        }
        resolve(collected);
      };

      const timer = window.setTimeout(finish, timeoutMs);
      const isAllowedQueryUrl =
        Boolean(isValidWssUrl(url)) ||
        /^ws:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/i.test(url.trim());
      if (!isAllowedQueryUrl) {
        finish();
        return;
      }

      try {
        ws = new WebSocket(url);
        ws.onopen = () => {
          ws?.send(JSON.stringify(['REQ', subId, filter]));
        };
        ws.onmessage = (msg) => {
          const raw = String(msg.data ?? '');
          if (raw.length > 16_384) return;
          if (
            raw.length > Math.floor(16_384 / 3) &&
            new TextEncoder().encode(raw).byteLength > 16_384
          ) {
            return;
          }
          try {
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) return;
            if (parsed[0] === 'EVENT' && parsed[1] === subId && parsed[2]) {
              collected.push(parsed[2] as NostrEvent);
              if (collected.length >= 200) {
                finish();
              }
            } else if (parsed[0] === 'EOSE' && parsed[1] === subId) {
              finish();
            }
          } catch {
            // ignore malformed relay frames
          }
        };
        ws.onerror = finish;
        ws.onclose = finish;
      } catch {
        finish();
      }
    });
  }

  public setEncryptedPrefsSync(enabled: boolean) {
    this.encryptedPrefsSync = enabled;
  }

  public async reloadRuntimeSettings(): Promise<void> {
    const settings = await getSettings();
    this.hybridRelaySync = Boolean(settings.enableHybridRelaySync);
    this.encryptedPrefsSync = Boolean(settings.enableEncryptedPrefsSync);
    this.relayFirstMode = Boolean(settings.relayFirstMode);
    this.iceServers =
      settings.useCustomIceServers && settings.customIceServers?.trim()
        ? parseIceServersInput(settings.customIceServers)
        : DEFAULT_ICE_SERVERS;
    this.forceTurnRelay = Boolean(settings.useCustomIceServers && settings.forceTurnRelay);
    await this.setShardCount(settings.shardCount ?? DEFAULT_SHARD_COUNT);
    if (this.isLeader) {
      if (this.hybridRelaySync) {
        void this.startRelayStream();
      } else {
        this.stopRelayStream();
      }
      await this.joinWotShards();
    }
    this.emitStatus();
  }

  public setHybridRelaySync(enabled: boolean) {
    this.hybridRelaySync = enabled;
    if (!this.isLeader) return;
    if (enabled) {
      void this.syncBotsFromRelays();
      void this.startRelayStream();
    } else {
      this.stopRelayStream();
    }
    if (this.relayFirstMode) {
      void this.joinWotShards();
    }
  }

  private async getOutboxRelays(): Promise<{
    read: string[];
    write: string[];
    trustedRead: Set<string>;
    outboxAuthorsByRelay: Map<string, string[]>;
  }> {
    if (this.mode === 'ws-fallback') {
      return {
        read: this.activeRelays,
        write: this.activeRelays,
        trustedRead: new Set(this.activeRelays),
        outboxAuthorsByRelay: new Map(),
      };
    }

    const trustedRead = new Set<string>();
    const writeSet = new Set<string>();
    const outboxAuthors = new Map<string, Set<string>>();

    for (const r of this.activeRelays) {
      const valid = isValidWssUrl(r);
      if (valid) {
        trustedRead.add(valid);
        writeSet.add(valid);
      }
    }

    try {
      const nip65Events = await db.events.where('kind').equals(10002).toArray();
      const followTargets = new Set<string>();
      if (this.myPubkey) {
        const edges = await db.follows.where('follower').equals(this.myPubkey).toArray();
        for (const edge of edges) {
          if (edge.target !== WELCOME_BOT_PUBKEY) {
            followTargets.add(edge.target);
          }
        }
      }

      const followedWriteCounts = new Map<string, number>();
      for (const ev of nip65Events) {
        if (ev.pubkey === WELCOME_BOT_PUBKEY) continue;
        const parsed = parseNip65Relays(ev);
        if (this.myPubkey && ev.pubkey === this.myPubkey) {
          for (const url of parsed.read) {
            if (trustedRead.size < MAX_OUTBOX_RELAYS) trustedRead.add(url);
          }
          for (const url of parsed.write) {
            if (writeSet.size < MAX_OUTBOX_RELAYS) writeSet.add(url);
          }
        } else if (followTargets.has(ev.pubkey)) {
          // NIP-65 outbox model: fetch ONLY the advertising author(s) from third-party write relays
          for (const url of parsed.write) {
            followedWriteCounts.set(url, (followedWriteCounts.get(url) ?? 0) + 1);
            let set = outboxAuthors.get(url);
            if (!set) {
              set = new Set<string>();
              outboxAuthors.set(url, set);
            }
            set.add(ev.pubkey);
          }
        }
      }

      const readSet = new Set<string>(trustedRead);
      const rankedFollowRelays = Array.from(followedWriteCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .map(([url]) => url);
      for (const url of rankedFollowRelays) {
        if (readSet.size >= MAX_OUTBOX_RELAYS) break;
        readSet.add(url);
      }

      const outboxAuthorsByRelay = new Map<string, string[]>();
      for (const [url, set] of outboxAuthors) {
        outboxAuthorsByRelay.set(url, Array.from(set));
      }

      return {
        read: Array.from(readSet).slice(0, MAX_OUTBOX_RELAYS),
        write: Array.from(writeSet).slice(0, MAX_OUTBOX_RELAYS),
        trustedRead,
        outboxAuthorsByRelay,
      };
    } catch {
      return {
        read: Array.from(trustedRead).slice(0, MAX_OUTBOX_RELAYS),
        write: Array.from(writeSet).slice(0, MAX_OUTBOX_RELAYS),
        trustedRead,
        outboxAuthorsByRelay: new Map(),
      };
    }
  }

  private async buildLiveStreamFilters(relayUrl?: string): Promise<Record<string, unknown>[]> {
    const since = Math.floor(Date.now() / 1000) - 300;
    if (relayUrl && this.hybridRelaySync) {
      const { trustedRead, outboxAuthorsByRelay } = await this.getOutboxRelays();
      if (!trustedRead.has(relayUrl)) {
        const scopedAuthors = outboxAuthorsByRelay.get(relayUrl) ?? [];
        return chunkAuthors(scopedAuthors, 50).map((authors) => ({
          kinds: [0, 1, 3, 6, 10002],
          authors,
          since,
          limit: 150,
        }));
      }
    }

    const packs = await db.mod_packs.toArray();
    let followedPubkeys: string[] = [];
    if (this.hybridRelaySync && this.myPubkey) {
      const follows = await db.follows.where('follower').equals(this.myPubkey).toArray();
      followedPubkeys = follows.map((edge) => edge.target);
    }

    return buildRelaySyncFilters({
      since,
      botProfileSince: since,
      modPackPubkeys: packs.map((p) => p.pubkey),
      hybridEnabled: this.hybridRelaySync,
      myPubkey: this.myPubkey,
      followedPubkeys,
      excludePubkeys: [WELCOME_BOT_PUBKEY],
    });
  }

  private async startRelayStream(): Promise<void> {
    if (!this.isLeader || !this.hybridRelaySync || this.activeRelays.length === 0) return;
    const { read } = await this.getOutboxRelays();
    if (!this.isLeader || !this.hybridRelaySync || read.length === 0) return;
    this.relayStream.start(read, (relayUrl) => this.buildLiveStreamFilters(relayUrl));
  }

  private stopRelayStream(): void {
    this.relayStream.stop();
    if (this.streamFlushTimer !== null) {
      clearTimeout(this.streamFlushTimer);
      this.streamFlushTimer = null;
    }
    if (this.streamRestartTimer !== null) {
      clearTimeout(this.streamRestartTimer);
      this.streamRestartTimer = null;
    }
    this.streamBuffer.clear();
  }

  private scheduleRelayStreamRestart(): void {
    if (!this.isLeader || !this.hybridRelaySync || this.streamRestartTimer !== null) return;
    this.streamRestartTimer = window.setTimeout(() => {
      this.streamRestartTimer = null;
      if (!this.isLeader || !this.hybridRelaySync) return;
      void (async () => {
        const { read } = await this.getOutboxRelays();
        const current = this.relayStream.getActiveRelays();
        const changed =
          read.length !== current.length || read.some((url, idx) => current[idx] !== url);
        if (changed && this.hybridRelaySync) {
          this.relayStream.start(read, (relayUrl) => this.buildLiveStreamFilters(relayUrl));
        }
      })();
    }, 2000);
  }

  private handleStreamedRelayEvents(events: NostrEvent[]): void {
    if (!this.isLeader || !this.hybridRelaySync) return;

    for (const ev of events) {
      if (!ev || typeof ev.id !== 'string') continue;
      // Keep private self events (10000/30078) and local welcome bot strictly excluded
      if (isPrivateSelfEventKind(ev.kind) || ev.pubkey === WELCOME_BOT_PUBKEY) continue;
      if (!this.streamBuffer.has(ev.id) && this.streamBuffer.size < 200) {
        this.streamBuffer.set(ev.id, ev);
      }
    }

    if (this.streamBuffer.size === 0) return;
    if (this.streamBuffer.size >= 25) {
      void this.flushStreamBuffer();
    } else if (this.streamFlushTimer === null) {
      this.streamFlushTimer = window.setTimeout(() => {
        this.streamFlushTimer = null;
        void this.flushStreamBuffer();
      }, 75);
    }
  }

  private async flushStreamBuffer(): Promise<void> {
    if (this.streamFlushing || this.streamBuffer.size === 0) return;
    this.streamFlushing = true;
    const events = Array.from(this.streamBuffer.values());
    this.streamBuffer.clear();
    if (this.streamFlushTimer !== null) {
      clearTimeout(this.streamFlushTimer);
      this.streamFlushTimer = null;
    }

    try {
      const res = await this.callWorker({
        type: 'INGEST_EVENTS',
        requestId: crypto.randomUUID(),
        events,
        peerId: 'nostr-relay-stream',
        myPubkey: this.myPubkey,
      });
      if (res.type === 'INGEST_RESULT' && res.accepted.length > 0) {
        this.gossipEvents(res.accepted);
        if (this.hybridRelaySync && res.accepted.some((ev) => ev.kind === 10002)) {
          this.scheduleRelayStreamRestart();
        }
      }
    } catch {
      // Stream ingest is best-effort; WebRTC mesh remains primary
    } finally {
      this.streamFlushing = false;
      if (this.streamBuffer.size > 0 && this.hybridRelaySync) {
        void this.flushStreamBuffer();
      }
    }
  }

  private publishEventToRelay(
    url: string,
    event: NostrEvent,
    timeoutMs = 4000
  ): Promise<boolean> {
    if (!url.startsWith('wss://')) return Promise.resolve(false);
    return new Promise((resolve) => {
      let settled = false;
      let ws: WebSocket | null = null;

      const finish = (ok: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          ws?.close();
        } catch {
          // ignore close errors
        }
        resolve(ok);
      };

      const timer = window.setTimeout(() => finish(false), timeoutMs);

      try {
        ws = new WebSocket(url);
        ws.onopen = () => {
          ws?.send(JSON.stringify(['EVENT', event]));
        };
        ws.onmessage = (msg) => {
          const raw = String(msg.data ?? '');
          if (raw.length > 4096) return;
          try {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed) && parsed[0] === 'OK' && parsed[1] === event.id) {
              finish(parsed[2] === true);
            }
          } catch {
            // ignore malformed relay frames
          }
        };
        ws.onerror = () => finish(false);
        ws.onclose = () => finish(false);
      } catch {
        finish(false);
      }
    });
  }

  private async publishEventToRelays(event: NostrEvent): Promise<void> {
    if (!this.isLeader || this.activeRelays.length === 0) return;
    if (event.pubkey === WELCOME_BOT_PUBKEY) return;
    if (isPrivateSelfEventKind(event.kind)) {
      if (!this.encryptedPrefsSync || !this.myPubkey || event.pubkey !== this.myPubkey) return;
    } else if (!this.hybridRelaySync && event.kind !== 10002) {
      return;
    }

    const { write } = await this.getOutboxRelays();
    const targetSet = new Set<string>(write);
    if (event.kind === 10002 && this.mode === 'nostr-relays') {
      const parsed = parseNip65Relays(event);
      for (const url of parsed.write) {
        if (targetSet.size >= MAX_OUTBOX_RELAYS) break;
        targetSet.add(url);
      }
    }

    await Promise.allSettled(
      Array.from(targetSet).map((relay) => this.publishEventToRelay(relay, event))
    );
  }

  /**
   * Fetches signed bot profiles (kind: 0), bot posts (kind: 1) tagged
   * `#t: ['zirp-bot']`, subscribed NIP-32 mod pack labels (kind: 1985),
   * and (when Hybrid Relay Sync is enabled) followed human events from active
   * Nostr relays independently so one dead relay never blocks others.
   */
  public async syncBotsFromRelays() {
    if (!this.isLeader || this.activeRelays.length === 0) return;
    try {
      const since = Math.floor(Date.now() / 1000) - 7 * 24 * 3600;
      const packs = await db.mod_packs.toArray();
      let followedPubkeys: string[] = [];
      if (this.hybridRelaySync && this.myPubkey) {
        const follows = await db.follows.where('follower').equals(this.myPubkey).toArray();
        followedPubkeys = follows.map((edge) => edge.target);
      }

      const filters = buildRelaySyncFilters({
        since,
        modPackPubkeys: packs.map((p) => p.pubkey),
        hybridEnabled: this.hybridRelaySync,
        myPubkey: this.myPubkey,
        followedPubkeys,
        excludePubkeys: [WELCOME_BOT_PUBKEY],
      });

      let queries: Promise<NostrEvent[]>[];
      if (this.hybridRelaySync) {
        const { read, trustedRead, outboxAuthorsByRelay } = await this.getOutboxRelays();
        queries = read.flatMap((relay) => {
          if (trustedRead.has(relay)) {
            return filters.map((filter) => this.queryRelayOnce(relay, filter));
          }
          const scopedAuthors = outboxAuthorsByRelay.get(relay) ?? [];
          return chunkAuthors(scopedAuthors, 50).map((authors) =>
            this.queryRelayOnce(relay, {
              kinds: [0, 1, 3, 6, 10002],
              authors,
              since,
              limit: 150,
            })
          );
        });
      } else {
        queries = this.activeRelays.flatMap((relay) =>
          filters.map((filter) => this.queryRelayOnce(relay, filter))
        );
      }
      const settled = await Promise.allSettled(queries);

      const deduped = new Map<string, NostrEvent>();
      for (const item of settled) {
        if (item.status !== 'fulfilled') continue;
        for (const ev of item.value) {
          if (
            ev &&
            typeof ev.id === 'string' &&
            !isPrivateSelfEventKind(ev.kind) &&
            ev.pubkey !== WELCOME_BOT_PUBKEY &&
            !deduped.has(ev.id)
          ) {
            deduped.set(ev.id, ev);
          }
        }
      }

      const events = Array.from(deduped.values());
      if (events.length === 0) return;

      const res = await this.callWorker({
        type: 'INGEST_EVENTS',
        requestId: crypto.randomUUID(),
        events,
        peerId: 'nostr-relay-bots',
        myPubkey: this.myPubkey,
      });
      if (res.type === 'INGEST_RESULT' && res.accepted.length > 0) {
        this.gossipEvents(res.accepted);
      }
    } catch {
      // Relay query is best-effort; WebRTC mesh remains primary
    }
  }

  public joinShard(shardId: string) {
    if (!this.isLeader || this.rooms.has(shardId) || this.rooms.size >= MAX_ACTIVE_SHARDS) return;

    const rtcConfig: RTCConfiguration = this.forceTurnRelay
      ? { iceServers: this.iceServers, iceTransportPolicy: 'relay' }
      : { iceServers: this.iceServers };

    const room = joinRoom(
      {
        appId: APP_ID,
        relayConfig: { urls: this.activeRelays },
        rtcConfig,
        use: [scale({ maxDirectPeers: MAX_PEERS_PER_SHARD })],
      },
      shardId
    );

    const batchAction = room.makeAction<DataPayload>('ev-batch');
    const negAction = room.makeAction<DataPayload>('neg-sync');

    const sendBatch = (payload: { events: NostrEvent[] }, targetPeer?: string) => {
      void batchAction
        .send(payload as unknown as DataPayload, targetPeer ? { target: targetPeer } : undefined)
        .catch(() => {});
    };
    const onBatch = (cb: (payload: { events: NostrEvent[] }, peerId: string) => void) => {
      batchAction.onMessage((data, { peerId }) =>
        cb(data as unknown as { events: NostrEvent[] }, peerId)
      );
    };
    const sendNeg = (payload: NegentropyPayload, targetPeer?: string) => {
      void negAction
        .send(payload as unknown as DataPayload, targetPeer ? { target: targetPeer } : undefined)
        .catch(() => {});
    };
    const onNeg = (cb: (payload: NegentropyPayload, peerId: string) => void) => {
      negAction.onMessage((data, { peerId }) => cb(data as unknown as NegentropyPayload, peerId));
    };

    this.rooms.set(shardId, room);
    this.shardPeers.set(shardId, new Set());
    this.sendBatchMap.set(shardId, sendBatch);
    this.sendNegMap.set(shardId, sendNeg);

    room.onPeerJoin(async ({ peerId }) => {
      if (this.isPeerBanned(peerId)) {
        this.closePeerInShard(shardId, peerId);
        return;
      }

      const shardSet = this.shardPeers.get(shardId);
      if (!shardSet || shardSet.has(peerId)) return;

      if (!shouldAcceptPeer(shardSet.size, this.peers.size, MAX_PEERS_PER_SHARD, MAX_TOTAL_PEERS)) {
        this.recordShedPeer(shardId, peerId);
        this.closePeerInShard(shardId, peerId);
        return;
      }

      shardSet.add(peerId);
      this.peers.add(peerId);
      this.emitStatus();

      const now = Math.floor(Date.now() / 1000);
      const since = now - 7 * 86400;
      const localItems = await db.events
        .where('created_at')
        .between(since, now + 300, true, true)
        .filter(
          (e) =>
            !isPrivateSelfEventKind(e.kind) &&
            e.pubkey !== WELCOME_BOT_PUBKEY &&
            getAuthorShard(e.pubkey, this.shardCount) === shardId
        )
        .toArray();

      const ranges = buildRanges(
        localItems.map((e) => ({ id: e.id, created_at: e.created_at })),
        since,
        now,
        4
      );
      sendNeg({ type: 'ranges', ranges }, peerId);
    });

    room.onPeerLeave(({ peerId }) => {
      this.shardPeers.get(shardId)?.delete(peerId);
      if (!this.isPeerInAnyShard(peerId)) {
        this.peers.delete(peerId);
        // Prune per-peer counters to prevent unbounded memory growth
        this.peerIngressCounts.delete(peerId);
        this.peerNegCounts.delete(peerId);
        this.offeredIdsByPeer.delete(peerId);
      }
      this.emitStatus();
    });

    onNeg(async (payload, peerId) => {
      if (this.isPeerBanned(peerId)) {
        this.closePeerConnection(peerId);
        return;
      }

      const nowMs = Date.now();
      const negWin = this.peerNegCounts.get(peerId) ?? { windowStart: nowMs, count: 0 };
      if (nowMs - negWin.windowStart > 60_000) {
        negWin.windowStart = nowMs;
        negWin.count = 0;
      }
      if (negWin.count >= MAX_NEG_ROUNDS_PER_MIN) {
        await this.penalizePeer(peerId, 3);
        return;
      }
      negWin.count += 1;
      this.peerNegCounts.set(peerId, negWin);

      const now = Math.floor(Date.now() / 1000);
      const since = now - 7 * 86400;

      if (payload?.type === 'ranges' && Array.isArray(payload.ranges)) {
        if (payload.ranges.length === 0 || payload.ranges.length > MAX_NEG_RANGES_PER_MSG) {
          await this.penalizePeer(peerId, 3);
          return;
        }

        const validRanges = payload.ranges.filter(
          (r) =>
            r &&
            typeof r.minTime === 'number' &&
            typeof r.maxTime === 'number' &&
            Number.isSafeInteger(r.minTime) &&
            Number.isSafeInteger(r.maxTime) &&
            r.minTime <= r.maxTime &&
            r.minTime >= since - 3600 &&
            r.maxTime <= now + 600 &&
            typeof r.count === 'number' &&
            Number.isSafeInteger(r.count) &&
            r.count >= 0 &&
            r.count <= 100_000 &&
            typeof r.fingerprint === 'string' &&
            /^[0-9a-f]{32}$/.test(r.fingerprint) &&
            (r.minId === undefined || (typeof r.minId === 'string' && /^[0-9a-f]{64}$/.test(r.minId))) &&
            (r.maxId === undefined || (typeof r.maxId === 'string' && /^[0-9a-f]{64}$/.test(r.maxId)))
        );
        if (validRanges.length === 0) return;
        if (!areRangesDisjointAndSorted(validRanges)) {
          await this.penalizePeer(peerId, 3);
          return;
        }

        // Query ONLY the tight [minT, maxT] slice requested (avoids full 7-day table scan)
        const sliceMin = Math.min(...validRanges.map((r) => r.minTime));
        const sliceMax = Math.max(...validRanges.map((r) => r.maxTime));

        const localItems = await db.events
          .where('created_at')
          .between(sliceMin, sliceMax, true, true)
          .filter(
            (e) =>
              !isPrivateSelfEventKind(e.kind) &&
              e.pubkey !== WELCOME_BOT_PUBKEY &&
              getAuthorShard(e.pubkey, this.shardCount) === shardId
          )
          .toArray();

        const { subRanges, localIdsToSend } = diffRanges(
          localItems.map((e) => ({ id: e.id, created_at: e.created_at })),
          validRanges,
          MAX_NEG_RANGES_PER_MSG,
          64
        );

        if (subRanges.length > 0) {
          sendNeg({ type: 'ranges', ranges: subRanges }, peerId);
        }
        if (localIdsToSend.length > 0) {
          this.recordOfferedIds(peerId, localIdsToSend);
          sendNeg({ type: 'ids', ids: localIdsToSend }, peerId);
        }
      } else if (payload?.type === 'ids' && Array.isArray(payload.ids)) {
        const missing: string[] = [];
        for (const id of payload.ids.slice(0, 64)) {
          if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) continue;
          const exists = await db.events.get(id);
          if (!exists) missing.push(id);
        }
        if (missing.length > 0) {
          sendNeg({ type: 'want_ids', ids: missing }, peerId);
        }
      } else if (payload?.type === 'want_ids' && Array.isArray(payload.ids)) {
        const offered = this.offeredIdsByPeer.get(peerId);
        if (!offered || offered.size === 0) return;

        const safeIds = payload.ids
          .slice(0, 36)
          .filter(
            (id): id is string =>
              typeof id === 'string' && /^[0-9a-f]{64}$/.test(id) && offered.has(id)
          );
        if (safeIds.length === 0) return;

        for (const id of safeIds) offered.delete(id);

        const found = await db.events.bulkGet(safeIds);
        // Never serve private kind: 10000/30078 self events or local NPC guide to peers
        const wireEvents: NostrEvent[] = found
          .filter(
            (e): e is NonNullable<typeof e> =>
              Boolean(e) && !isPrivateSelfEventKind(e!.kind) && e!.pubkey !== WELCOME_BOT_PUBKEY
          )
          .map(({ id, pubkey, created_at, kind, tags, content, sig }) => ({
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig,
          }));

        for (let i = 0; i < wireEvents.length; i += MAX_BATCH_EVENTS) {
          const chunk = wireEvents.slice(i, i + MAX_BATCH_EVENTS);
          if (!this.consumeGlobalEgress(chunk.length)) break;
          sendBatch({ events: chunk }, peerId);
        }
      }
    });

    onBatch(async (payload, peerId) => {
      if (this.isPeerBanned(peerId)) {
        this.closePeerConnection(peerId);
        return;
      }

      if (!Array.isArray(payload?.events) || payload.events.length === 0) return;

      const nowMs = Date.now();
      const ingress = this.peerIngressCounts.get(peerId) ?? { windowStart: nowMs, count: 0 };
      if (nowMs - ingress.windowStart > 60_000) {
        ingress.windowStart = nowMs;
        ingress.count = 0;
      }
      if (ingress.count + payload.events.length > MAX_EVENTS_PER_MIN_PER_PEER * 2) {
        await this.penalizePeer(peerId, 4);
        return;
      }
      ingress.count += payload.events.length;
      this.peerIngressCounts.set(peerId, ingress);

      try {
        const res = await this.callWorker({
          type: 'INGEST_EVENTS',
          requestId: crypto.randomUUID(),
          events: payload.events.slice(0, 50),
          peerId,
          myPubkey: this.myPubkey,
        });

        if (res.type === 'INGEST_RESULT') {
          if (res.peerPenalty > 0) {
            await this.penalizePeer(peerId, res.peerPenalty);
          }
          if (res.accepted.length > 0) {
            this.gossipEvents(res.accepted, peerId);
          }
        }
      } catch {
        // Worker timeout or error; ignore batch safely
      }
    });
  }

  private async penalizePeer(peerId: string, points: number) {
    const existing = await db.peer_scores.get(peerId);
    const nextScore = (existing?.score ?? 0) - points;
    const bannedUntil =
      nextScore <= PEER_BAN_THRESHOLD ? Date.now() + PEER_BAN_DURATION_MS : existing?.bannedUntil;

    await db.peer_scores.put({
      peerId,
      score: nextScore,
      lastSeen: Date.now(),
      bannedUntil,
    });

    if (nextScore <= PEER_BAN_THRESHOLD && bannedUntil) {
      const nowMs = Date.now();
      for (const [pid, until] of this.bannedPeers) {
        if (until <= nowMs) this.bannedPeers.delete(pid);
      }
      if (this.bannedPeers.size >= MAX_BANNED_MAP_SIZE) {
        const oldest = this.bannedPeers.keys().next().value;
        if (oldest) this.bannedPeers.delete(oldest);
      }
      this.bannedPeers.set(peerId, bannedUntil);
      for (const shardSet of this.shardPeers.values()) {
        shardSet.delete(peerId);
      }
      this.peers.delete(peerId);
      this.offeredIdsByPeer.delete(peerId);
      this.closePeerConnection(peerId);
      this.emitStatus();
    }

    const totalScores = await db.peer_scores.count();
    if (totalScores > 2000) {
      const overflow = totalScores - 2000;
      const stale = await db.peer_scores.orderBy('lastSeen').limit(overflow).primaryKeys();
      if (stale.length > 0) {
        await db.peer_scores.bulkDelete(stale);
      }
    }
  }

  private recordOfferedIds(peerId: string, ids: string[]) {
    let set = this.offeredIdsByPeer.get(peerId);
    if (!set) {
      set = new Set<string>();
      this.offeredIdsByPeer.set(peerId, set);
    }
    for (const id of ids) {
      if (set.size >= MAX_OFFERED_IDS_PER_PEER) {
        const oldest = set.values().next().value;
        if (oldest) set.delete(oldest);
      }
      set.add(id);
    }
  }

  private consumeGlobalEgress(count: number): boolean {
    const now = Date.now();
    if (now - this.globalEgressWindow.windowStart >= 60_000) {
      this.globalEgressWindow = { windowStart: now, count: 0 };
    }
    if (this.globalEgressWindow.count + count > MAX_GLOBAL_EGRESS_PER_MIN) {
      return false;
    }
    this.globalEgressWindow.count += count;
    return true;
  }

  private gossipEvents(events: NostrEvent[], excludePeerId?: string) {
    const publicEvents = events.filter(
      (e) => !isPrivateSelfEventKind(e.kind) && e.pubkey !== WELCOME_BOT_PUBKEY
    );
    if (publicEvents.length === 0) return;

    const byShard = new Map<string, NostrEvent[]>();
    for (const ev of publicEvents) {
      const shardId = getAuthorShard(ev.pubkey, this.shardCount);
      const list = byShard.get(shardId);
      if (list) list.push(ev);
      else byShard.set(shardId, [ev]);
    }

    for (const [shardId, shardEvents] of byShard) {
      const sendBatch = this.sendBatchMap.get(shardId);
      const peersInShard = this.shardPeers.get(shardId);
      if (!sendBatch || !peersInShard || peersInShard.size === 0) continue;

      const targets = selectGossipTargets(
        peersInShard,
        GOSSIP_FANOUT,
        excludePeerId,
        (id) => this.isPeerBanned(id)
      );
      for (const peerId of targets) {
        for (let i = 0; i < shardEvents.length; i += MAX_BATCH_EVENTS) {
          const chunk = shardEvents.slice(i, i + MAX_BATCH_EVENTS);
          if (!this.consumeGlobalEgress(chunk.length)) return;
          sendBatch({ events: chunk }, peerId);
        }
      }
    }
  }

  private async signAndBroadcast(
    template: { kind: number; created_at: number; tags: string[][]; content: string },
    identity: ActiveIdentity,
    minePowBits = 0
  ): Promise<NostrEvent> {
    let signed: NostrEvent;

    if (identity.mode === 'nip07' && window.nostr) {
      let preparedTemplate = template;
      if (minePowBits > 0) {
        const powRes = await this.callWorker({
          type: 'MINE_POW',
          requestId: crypto.randomUUID(),
          unsigned: { ...template, pubkey: identity.pubkey },
          targetBits: minePowBits,
        });
        if (powRes.type === 'POW_RESULT') {
          if (powRes.error) {
            throw new Error(powRes.error);
          }
          preparedTemplate = { ...template, tags: powRes.tags };
        }
      }

      signed = await window.nostr.signEvent(preparedTemplate);
      if (!signed || signed.pubkey !== identity.pubkey) {
        throw new Error('NIP-07 extension signed with an unexpected pubkey');
      }

      const ingestRes = await this.callWorker({
        type: 'INGEST_EVENTS',
        requestId: crypto.randomUUID(),
        events: [signed],
        peerId: 'local',
        myPubkey: identity.pubkey,
      });
      if (ingestRes.type !== 'INGEST_RESULT' || ingestRes.accepted.length === 0) {
        throw new Error('Signed event failed local validation');
      }
    } else {
      const res = await this.callWorker({
        type: 'SIGN_EVENT',
        requestId: crypto.randomUUID(),
        template,
        minePowBits,
        myPubkey: identity.pubkey,
      });
      if (res.type !== 'SIGN_RESULT' || !res.event) {
        throw new Error(res.type === 'SIGN_RESULT' ? res.error : 'Signing failed');
      }
      signed = res.event;
    }

    if (!isPrivateSelfEventKind(signed.kind)) {
      if (this.isLeader) {
        this.gossipEvents([signed]);
        void this.publishEventToRelays(signed);
      } else {
        this.channel.postMessage({ type: 'PUBLISH_EVENT_ID', eventId: signed.id } satisfies TabBroadcast);
      }
    } else if (this.encryptedPrefsSync) {
      if (this.isLeader) {
        void this.publishEventToRelays(signed);
      } else {
        this.channel.postMessage({ type: 'PUBLISH_EVENT_ID', eventId: signed.id } satisfies TabBroadcast);
      }
    }

    return signed;
  }

  public async publishPost(
    content: string,
    identity: ActiveIdentity,
    replyTo?: { id: string; pubkey: string }
  ): Promise<NostrEvent> {
    const check = sanitizePostText(content);
    if (!check.ok || !check.normalized) {
      throw new Error(check.reason ?? 'Invalid post content');
    }

    const tags: string[][] = [];
    if (replyTo) {
      tags.push(['e', replyTo.id, '', 'reply']);
      tags.push(['p', replyTo.pubkey]);
    }

    const settings = await getSettings();
    const powBits = settings.requirePowForUnknown ? settings.humanPowBits : 0;

    return this.signAndBroadcast(
      {
        kind: 1,
        created_at: Math.floor(Date.now() / 1000),
        tags,
        content: check.normalized,
      },
      identity,
      powBits
    );
  }

  public async publishRepost(original: NostrEvent, identity: ActiveIdentity): Promise<NostrEvent> {
    return this.signAndBroadcast(
      {
        kind: 6,
        created_at: Math.floor(Date.now() / 1000),
        tags: [
          ['e', original.id],
          ['p', original.pubkey],
        ],
        content: JSON.stringify(original),
      },
      identity
    );
  }

  public async publishProfile(
    name: string,
    about: string,
    identity: ActiveIdentity
  ): Promise<NostrEvent> {
    const cleanName = name.trim() ? sanitizePostText(name) : { ok: true, normalized: '' };
    const cleanAbout = about.trim() ? sanitizePostText(about) : { ok: true, normalized: '' };
    if (!cleanName.ok) throw new Error(cleanName.reason);
    if (!cleanAbout.ok) throw new Error(cleanAbout.reason);

    return this.signAndBroadcast(
      {
        kind: 0,
        created_at: Math.floor(Date.now() / 1000),
        tags: [],
        content: JSON.stringify({
          name: (cleanName.normalized ?? '').slice(0, 64),
          about: (cleanAbout.normalized ?? '').slice(0, 240),
        }),
      },
      identity
    );
  }

  public async followPubkey(
    targetPubkey: string,
    identity: ActiveIdentity,
    marker?: string
  ): Promise<void> {
    if (targetPubkey === WELCOME_BOT_PUBKEY) {
      const edgeId = `${identity.pubkey}:${WELCOME_BOT_PUBKEY}`;
      const existing = await db.follows.get(edgeId);
      if (!existing) {
        await db.follows.put({
          id: edgeId,
          follower: identity.pubkey,
          target: WELCOME_BOT_PUBKEY,
          hop: 1,
          added_at: Math.floor(Date.now() / 1000),
        });
      }
      return;
    }

    const existingEdges = await db.follows.where('follower').equals(identity.pubkey).toArray();
    if (existingEdges.some((e) => e.target === targetPubkey)) return;

    const nextEdges = [...existingEdges, { target: targetPubkey, marker }].filter(
      (e) => e.target !== WELCOME_BOT_PUBKEY
    );
    const tags = nextEdges.map((e) =>
      e.marker ? ['p', e.target, '', e.marker] : ['p', e.target]
    );

    await this.signAndBroadcast(
      {
        kind: 3,
        created_at: Math.floor(Date.now() / 1000),
        tags,
        content: '',
      },
      identity
    );
    if (this.isLeader) {
      if (!(this.relayFirstMode && this.hybridRelaySync)) {
        this.joinShard(getAuthorShard(targetPubkey, this.shardCount));
      }
      if (this.hybridRelaySync) {
        void this.relayStream.updateFilters((relayUrl) => this.buildLiveStreamFilters(relayUrl));
      }
      this.emitStatus();
    }
  }

  public async toggleFollow(
    targetPubkey: string,
    identity: ActiveIdentity,
    marker?: string
  ): Promise<boolean> {
    if (targetPubkey === WELCOME_BOT_PUBKEY) {
      const edgeId = `${identity.pubkey}:${WELCOME_BOT_PUBKEY}`;
      const existing = await db.follows.get(edgeId);
      if (existing) {
        await db.follows.delete(edgeId);
        return false;
      }
      await db.follows.put({
        id: edgeId,
        follower: identity.pubkey,
        target: WELCOME_BOT_PUBKEY,
        hop: 1,
        added_at: Math.floor(Date.now() / 1000),
      });
      return true;
    }

    const existingEdges = await db.follows.where('follower').equals(identity.pubkey).toArray();
    const alreadyFollowing = existingEdges.some((e) => e.target === targetPubkey);

    const nextEdges = (
      alreadyFollowing
        ? existingEdges.filter((e) => e.target !== targetPubkey)
        : [...existingEdges, { target: targetPubkey, marker }]
    ).filter((e) => e.target !== WELCOME_BOT_PUBKEY);

    const tags = nextEdges.map((e) =>
      e.marker ? ['p', e.target, '', e.marker] : ['p', e.target]
    );

    await this.signAndBroadcast(
      {
        kind: 3,
        created_at: Math.floor(Date.now() / 1000),
        tags,
        content: '',
      },
      identity
    );

    if (!alreadyFollowing && this.isLeader) {
      if (!(this.relayFirstMode && this.hybridRelaySync)) {
        this.joinShard(getAuthorShard(targetPubkey, this.shardCount));
      }
      this.emitStatus();
    }
    if (this.isLeader && this.hybridRelaySync) {
      void this.relayStream.updateFilters((relayUrl) => this.buildLiveStreamFilters(relayUrl));
    }

    return !alreadyFollowing;
  }

  /**
   * Signs and broadcasts a kind: 3 follow list marking (or unmarking) `botPubkey`
   * with the NIP-02 `"operator-of"` marker so peers can cryptographically verify
   * the 2-way operator claim alongside the bot's kind: 0 `operator` field.
   */
  public async setBotOperatorClaim(
    botPubkey: string,
    claimed: boolean,
    identity: ActiveIdentity
  ): Promise<void> {
    if (botPubkey === WELCOME_BOT_PUBKEY) return;

    const existingEdges = await db.follows.where('follower').equals(identity.pubkey).toArray();
    const hasEdge = existingEdges.some((e) => e.target === botPubkey);

    const nextEdges = (
      hasEdge
        ? existingEdges.map((e) =>
            e.target === botPubkey ? { ...e, marker: claimed ? 'operator-of' : undefined } : e
          )
        : claimed
          ? [...existingEdges, { target: botPubkey, marker: 'operator-of' }]
          : existingEdges
    ).filter((e) => e.target !== WELCOME_BOT_PUBKEY);

    const tags = nextEdges.map((e) =>
      e.marker ? ['p', e.target, '', e.marker] : ['p', e.target]
    );

    await this.signAndBroadcast(
      {
        kind: 3,
        created_at: Math.floor(Date.now() / 1000),
        tags,
        content: '',
      },
      identity
    );

    if (claimed && this.isLeader) {
      void this.joinWotShards();
      if (this.hybridRelaySync) {
        void this.relayStream.updateFilters((relayUrl) => this.buildLiveStreamFilters(relayUrl));
      }
      this.emitStatus();
    }
  }

  public async publishReport(
    targetPubkey: string,
    category: ReportCategory,
    identity: ActiveIdentity,
    targetEventId?: string
  ): Promise<NostrEvent> {
    const template = buildReportTemplate(targetPubkey, category, targetEventId);
    return this.signAndBroadcast(template, identity);
  }

  /**
   * Signs and broadcasts a NIP-65 (`kind: 10002`) relay list metadata event
   * containing valid `wss://` relays.
   */
  public async publishRelayList(
    relays: string[],
    identity: ActiveIdentity
  ): Promise<NostrEvent> {
    const template = buildNip65EventTemplate(relays);
    const signed = await this.signAndBroadcast(template, identity);
    if (this.isLeader && this.hybridRelaySync) {
      void this.startRelayStream();
    }
    return signed;
  }

  /**
   * Encrypts & signs kind: 10000 inside the Web Worker (or via NIP-07 nip44),
   * keeping kind: 10000 strictly excluded from public shard gossip and only
   * mirroring to relays when opt-in encryptedPrefsSync is enabled.
   */
  public async syncMuteList(identity: ActiveIdentity): Promise<NostrEvent | null> {
    if (identity.mode === 'nip07' && window.nostr?.nip44) {
      const entries = await db.blacklist.toArray();
      const privateTags = entries.map((e) =>
        e.type === 'pubkey' ? ['p', e.key] : e.type === 'event' ? ['e', e.key] : ['word', e.key]
      );
      const encrypted = await window.nostr.nip44.encrypt(
        identity.pubkey,
        JSON.stringify(privateTags)
      );
      return this.signAndBroadcast(
        { kind: 10000, created_at: Math.floor(Date.now() / 1000), tags: [], content: encrypted },
        identity
      );
    }

    if (identity.mode === 'local-webcrypto') {
      const res = await this.callWorker({
        type: 'SYNC_ENCRYPTED_MUTE_LIST',
        requestId: crypto.randomUUID(),
        myPubkey: identity.pubkey,
      });
      const signed = res.type === 'SIGN_RESULT' ? (res.event ?? null) : null;
      if (signed && this.encryptedPrefsSync) {
        if (this.isLeader) {
          void this.publishEventToRelays(signed);
        } else {
          this.channel.postMessage({ type: 'PUBLISH_EVENT_ID', eventId: signed.id } satisfies TabBroadcast);
        }
      }
      return signed;
    }

    return null;
  }

  /**
   * Encrypts & signs replaceable NIP-78 preferences (kind: 30078, d=zirp-prefs-v1),
   * keeping ciphertext strictly off public WebRTC shards and publishing to relays
   * only when opt-in encryptedPrefsSync is enabled.
   */
  public async syncEncryptedPreferences(identity: ActiveIdentity): Promise<NostrEvent | null> {
    let signed: NostrEvent | null = null;
    if (identity.mode === 'nip07' && window.nostr?.nip44) {
      const createdAt = Math.floor(Date.now() / 1000);
      const payload = await buildEncryptedPrefsPayload(createdAt);
      const encrypted = await window.nostr.nip44.encrypt(
        identity.pubkey,
        JSON.stringify(payload)
      );
      signed = await this.signAndBroadcast(
        {
          kind: 30078,
          created_at: createdAt,
          tags: [['d', ENCRYPTED_PREFS_D_TAG]],
          content: encrypted,
        },
        identity
      );
    } else if (identity.mode === 'local-webcrypto') {
      const res = await this.callWorker({
        type: 'SYNC_ENCRYPTED_PREFS',
        requestId: crypto.randomUUID(),
        myPubkey: identity.pubkey,
      });
      signed = res.type === 'SIGN_RESULT' ? (res.event ?? null) : null;
      if (signed && this.encryptedPrefsSync) {
        if (this.isLeader) {
          void this.publishEventToRelays(signed);
        } else {
          this.channel.postMessage({ type: 'PUBLISH_EVENT_ID', eventId: signed.id } satisfies TabBroadcast);
        }
      }
    }

    if (signed) {
      await updateSettings({ prefsUpdatedAt: signed.created_at });
    }
    return signed;
  }

  /**
   * Pulls self-authored replaceable state (kind 0, 3, 10000, 10002, 30078)
   * directly from configured relays so cross-mirror logins restore profile,
   * follows, relays, and (when decryptable) encrypted mutes & preferences.
   */
  public async pullSelfAccountStateFromRelays(identity: ActiveIdentity): Promise<number> {
    if (this.activeRelays.length === 0) return 0;
    try {
      const { read } = await this.getOutboxRelays();
      const relays = read.length > 0 ? read : this.activeRelays;
      const filter = {
        kinds: [0, 3, 10000, 10002, 30078],
        authors: [identity.pubkey],
        limit: 20,
      };
      const settled = await Promise.allSettled(
        relays.map((relay) => this.queryRelayOnce(relay, filter))
      );

      const latestBySlot = new Map<string, NostrEvent>();
      for (const item of settled) {
        if (item.status !== 'fulfilled') continue;
        for (const ev of item.value) {
          if (!ev || typeof ev.id !== 'string' || ev.pubkey !== identity.pubkey) continue;
          const dTag = ev.kind === 30078 ? (ev.tags.find((t) => t[0] === 'd')?.[1] ?? '') : '';
          const slot = `${ev.kind}:${dTag}`;
          const prev = latestBySlot.get(slot);
          if (
            !prev ||
            ev.created_at > prev.created_at ||
            (ev.created_at === prev.created_at && ev.id < prev.id)
          ) {
            latestBySlot.set(slot, ev);
          }
        }
      }

      const events = Array.from(latestBySlot.values());
      if (events.length === 0) return 0;

      const res = await this.callWorker({
        type: 'INGEST_EVENTS',
        requestId: crypto.randomUUID(),
        events,
        peerId: 'nostr-relay-self',
        myPubkey: identity.pubkey,
      });

      if (identity.mode === 'nip07' && window.nostr?.nip44?.decrypt) {
        for (const ev of events) {
          if (ev.kind === 10000 && ev.content) {
            try {
              const plain = await window.nostr.nip44.decrypt(identity.pubkey, ev.content);
              await applyDecryptedMuteTags(plain);
            } catch {
              // Ignore undecryptable NIP-07 ciphertext
            }
          } else if (ev.kind === 30078 && ev.content) {
            try {
              const plain = await window.nostr.nip44.decrypt(identity.pubkey, ev.content);
              await applyDecryptedPrefsPayload(plain, ev.created_at);
            } catch {
              // Ignore undecryptable NIP-07 ciphertext
            }
          }
        }
      }

      await this.reloadRuntimeSettings();
      return res.type === 'INGEST_RESULT' ? res.accepted.length : events.length;
    } catch {
      return 0;
    }
  }
}

export const mesh = new MeshController();
