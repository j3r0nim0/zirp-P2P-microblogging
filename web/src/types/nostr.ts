export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface StoredEvent extends NostrEvent {
  received_at: number;
  is_bot: boolean;
  pow_bits: number;
  reply_to?: string;
  repost_of?: string;
}

export interface ProfileMetadata {
  pubkey: string;
  name: string;
  about: string;
  bot: boolean;
  operator?: string;
  updated_at: number;
}

export type ReportCategory =
  | 'spam'
  | 'unlabeled-bot'
  | 'impersonation'
  | 'illegal'
  | 'nudity'
  | 'profanity'
  | 'malware'
  | 'other';

export interface SanitizerResult {
  ok: boolean;
  normalized?: string;
  reason?: string;
}

export interface NegentropyRange {
  minTime: number;
  maxTime: number;
  minId?: string;
  maxId?: string;
  fingerprint: string;
  count: number;
}

export interface NegentropyPayload {
  type: 'ranges' | 'ids' | 'want_ids';
  ranges?: NegentropyRange[];
  ids?: string[];
}

export interface AppSettings {
  id: string;
  hideUnfollowedBots: boolean;
  enableBotDiscovery: boolean;
  requirePowForUnknown: boolean;
  humanPowBits: number;
  botPowBits: number;
  wotReportThreshold1Hop: number;
  wotReportThreshold2Hop: number;
  maxCacheEvents: number;
  maxCacheDays: number;
  maxCacheMb?: number;
  strictMultiPathWot?: boolean;
  relayFirstMode?: boolean;
  shardCount?: number;
  wsRelayFallbackUrl: string;
  useWsRelayFallback: boolean;
  customIceServers: string;
  useCustomIceServers: boolean;
  forceTurnRelay?: boolean;
  enableHybridRelaySync?: boolean;
  enableEncryptedPrefsSync?: boolean;
  prefsUpdatedAt?: number;
  welcomeBotSeeded?: boolean;
  ipNoticeDismissed?: boolean;
}

export const DEFAULT_SETTINGS: AppSettings = {
  id: 'user-settings',
  hideUnfollowedBots: true,
  enableBotDiscovery: false,
  requirePowForUnknown: false,
  humanPowBits: 16,
  botPowBits: 20,
  wotReportThreshold1Hop: 3,
  wotReportThreshold2Hop: 10,
  maxCacheEvents: 50_000,
  maxCacheDays: 30,
  maxCacheMb: 50,
  strictMultiPathWot: false,
  relayFirstMode: false,
  shardCount: 16,
  wsRelayFallbackUrl: '',
  useWsRelayFallback: false,
  customIceServers: '',
  useCustomIceServers: false,
  forceTurnRelay: false,
  enableHybridRelaySync: false,
  enableEncryptedPrefsSync: false,
  welcomeBotSeeded: false,
  ipNoticeDismissed: false,
};

/**
 * All private key operations (signing + NIP-44 mute list encryption/decryption)
 * execute exclusively inside the Dedicated Web Worker.
 */
export type WorkerRequest =
  | {
      type: 'INGEST_EVENTS';
      requestId: string;
      events: NostrEvent[];
      peerId: string;
      myPubkey?: string;
    }
  | {
      type: 'SIGN_EVENT';
      requestId: string;
      template: {
        kind: number;
        created_at: number;
        tags: string[][];
        content: string;
      };
      minePowBits?: number;
      myPubkey?: string;
    }
  | {
      type: 'SYNC_ENCRYPTED_MUTE_LIST';
      requestId: string;
      myPubkey: string;
    }
  | {
      type: 'SYNC_ENCRYPTED_PREFS';
      requestId: string;
      myPubkey: string;
    }
  | {
      type: 'MINE_POW';
      requestId: string;
      unsigned: {
        pubkey: string;
        created_at: number;
        kind: number;
        tags: string[][];
        content: string;
      };
      targetBits: number;
    }
  | {
      type: 'RESET_WORKER_SESSION';
      requestId: string;
    };

export type WorkerResponse =
  | {
      type: 'INGEST_RESULT';
      requestId: string;
      accepted: NostrEvent[];
      rejectedCount: number;
      peerPenalty: number;
      peerId: string;
    }
  | {
      type: 'SIGN_RESULT';
      requestId: string;
      event?: NostrEvent;
      error?: string;
    }
  | {
      type: 'POW_RESULT';
      requestId: string;
      tags: string[][];
      id: string;
      bits: number;
      error?: string;
    }
  | {
      type: 'RESET_RESULT';
      requestId: string;
    };

export interface MeshStatus {
  isLeader: boolean;
  shards: string[];
  peerCount: number;
  peers: string[];
  relays: string[];
  mode: 'nostr-relays' | 'ws-fallback';
}

declare global {
  interface Window {
    nostr?: {
      getPublicKey(): Promise<string>;
      signEvent(event: Omit<NostrEvent, 'id' | 'sig' | 'pubkey'>): Promise<NostrEvent>;
      nip44?: {
        encrypt(pubkey: string, plaintext: string): Promise<string>;
        decrypt(pubkey: string, ciphertext: string): Promise<string>;
      };
    };
  }
}
