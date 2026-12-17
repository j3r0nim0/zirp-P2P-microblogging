import { db, getSettings, updateSettings } from './db';
import { addToLocalBlacklist, subscribeModPack } from './moderation';
import { normalizeWsFallbackUrl } from './relayStream';
import { sanitizePostText } from './sanitizer';
import { normalizeShardCount } from './shards';
import type { AppSettings } from '../types/nostr';

export const ENCRYPTED_PREFS_D_TAG = 'zirp-prefs-v1';

export function isPrivateSelfEventKind(kind: number): boolean {
  return kind === 10000 || kind === 30078;
}

export interface PortableSettingsSnapshot {
  hideUnfollowedBots: boolean;
  enableBotDiscovery: boolean;
  requirePowForUnknown: boolean;
  humanPowBits: number;
  botPowBits: number;
  wotReportThreshold1Hop: number;
  wotReportThreshold2Hop: number;
  maxCacheEvents: number;
  maxCacheDays: number;
  maxCacheMb: number;
  strictMultiPathWot: boolean;
  relayFirstMode: boolean;
  shardCount: number;
  wsRelayFallbackUrl: string;
  useWsRelayFallback: boolean;
  customIceServers: string;
  useCustomIceServers: boolean;
  forceTurnRelay: boolean;
  enableHybridRelaySync: boolean;
  enableEncryptedPrefsSync: boolean;
}

export interface EncryptedPrefsPayloadV1 {
  v: 1;
  updatedAt: number;
  settings: PortableSettingsSnapshot;
  modPacks: Array<{ pubkey: string; name: string }>;
}

function clampSafeInt(val: unknown, fallback: number, min: number, max: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
  const rounded = Math.trunc(val);
  return Math.min(max, Math.max(min, rounded));
}

export function extractPortableSettings(settings: AppSettings): PortableSettingsSnapshot {
  return {
    hideUnfollowedBots: Boolean(settings.hideUnfollowedBots),
    enableBotDiscovery: Boolean(settings.enableBotDiscovery),
    requirePowForUnknown: Boolean(settings.requirePowForUnknown),
    humanPowBits: clampSafeInt(settings.humanPowBits, 16, 0, 28),
    botPowBits: clampSafeInt(settings.botPowBits, 20, 0, 28),
    wotReportThreshold1Hop: clampSafeInt(settings.wotReportThreshold1Hop, 3, 1, 50),
    wotReportThreshold2Hop: clampSafeInt(settings.wotReportThreshold2Hop, 10, 2, 100),
    maxCacheEvents: clampSafeInt(settings.maxCacheEvents, 50_000, 500, 200_000),
    maxCacheDays: clampSafeInt(settings.maxCacheDays, 30, 1, 365),
    maxCacheMb: clampSafeInt(settings.maxCacheMb, 50, 5, 500),
    strictMultiPathWot: Boolean(settings.strictMultiPathWot),
    relayFirstMode: Boolean(settings.relayFirstMode),
    shardCount: normalizeShardCount(settings.shardCount),
    wsRelayFallbackUrl: normalizeWsFallbackUrl(settings.wsRelayFallbackUrl ?? '') ?? '',
    useWsRelayFallback: Boolean(settings.useWsRelayFallback),
    customIceServers:
      typeof settings.customIceServers === 'string' ? settings.customIceServers.slice(0, 2048) : '',
    useCustomIceServers: Boolean(settings.useCustomIceServers),
    forceTurnRelay: Boolean(settings.forceTurnRelay),
    enableHybridRelaySync: Boolean(settings.enableHybridRelaySync),
    enableEncryptedPrefsSync: Boolean(settings.enableEncryptedPrefsSync),
  };
}

export function sanitizePortableSettings(raw: unknown): Partial<AppSettings> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const obj = raw as Record<string, unknown>;
  const out: Partial<AppSettings> = {};

  if (typeof obj.hideUnfollowedBots === 'boolean') out.hideUnfollowedBots = obj.hideUnfollowedBots;
  if (typeof obj.enableBotDiscovery === 'boolean') out.enableBotDiscovery = obj.enableBotDiscovery;
  if (typeof obj.requirePowForUnknown === 'boolean') out.requirePowForUnknown = obj.requirePowForUnknown;
  if (typeof obj.humanPowBits === 'number') {
    out.humanPowBits = clampSafeInt(obj.humanPowBits, 16, 0, 28);
  }
  if (typeof obj.botPowBits === 'number') {
    out.botPowBits = clampSafeInt(obj.botPowBits, 20, 0, 28);
  }
  if (typeof obj.wotReportThreshold1Hop === 'number') {
    out.wotReportThreshold1Hop = clampSafeInt(obj.wotReportThreshold1Hop, 3, 1, 50);
  }
  if (typeof obj.wotReportThreshold2Hop === 'number') {
    out.wotReportThreshold2Hop = clampSafeInt(obj.wotReportThreshold2Hop, 10, 2, 100);
  }
  if (typeof obj.maxCacheEvents === 'number') {
    out.maxCacheEvents = clampSafeInt(obj.maxCacheEvents, 50_000, 500, 200_000);
  }
  if (typeof obj.maxCacheDays === 'number') {
    out.maxCacheDays = clampSafeInt(obj.maxCacheDays, 30, 1, 365);
  }
  if (typeof obj.maxCacheMb === 'number') {
    out.maxCacheMb = clampSafeInt(obj.maxCacheMb, 50, 5, 500);
  }
  if (typeof obj.strictMultiPathWot === 'boolean') out.strictMultiPathWot = obj.strictMultiPathWot;
  if (typeof obj.relayFirstMode === 'boolean') out.relayFirstMode = obj.relayFirstMode;
  if (typeof obj.shardCount === 'number') {
    out.shardCount = normalizeShardCount(obj.shardCount);
  }
  if (typeof obj.wsRelayFallbackUrl === 'string') {
    out.wsRelayFallbackUrl = normalizeWsFallbackUrl(obj.wsRelayFallbackUrl) ?? '';
  }
  if (typeof obj.useWsRelayFallback === 'boolean') out.useWsRelayFallback = obj.useWsRelayFallback;
  if (typeof obj.customIceServers === 'string') {
    out.customIceServers = obj.customIceServers.slice(0, 2048);
  }
  if (typeof obj.useCustomIceServers === 'boolean') out.useCustomIceServers = obj.useCustomIceServers;
  if (typeof obj.forceTurnRelay === 'boolean') out.forceTurnRelay = obj.forceTurnRelay;
  if (typeof obj.enableHybridRelaySync === 'boolean') {
    out.enableHybridRelaySync = obj.enableHybridRelaySync;
  }
  if (typeof obj.enableEncryptedPrefsSync === 'boolean') {
    out.enableEncryptedPrefsSync = obj.enableEncryptedPrefsSync;
  }

  return out;
}

export function sanitizeModPackList(raw: unknown): Array<{ pubkey: string; name: string }> {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const clean: Array<{ pubkey: string; name: string }> = [];

  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const row = item as { pubkey?: unknown; name?: unknown };
    if (typeof row.pubkey !== 'string' || !/^[0-9a-f]{64}$/i.test(row.pubkey)) continue;
    const pubkey = row.pubkey.toLowerCase();
    if (seen.has(pubkey)) continue;
    seen.add(pubkey);

    let safeName = 'Mod Pack';
    if (typeof row.name === 'string' && row.name.trim().length > 0) {
      const check = sanitizePostText(row.name.trim().slice(0, 64));
      if (check.ok && check.normalized) {
        safeName = check.normalized.slice(0, 64);
      }
    }
    clean.push({ pubkey, name: safeName });
    if (clean.length >= 50) break;
  }

  return clean;
}

export function parseEncryptedPrefsJson(plainJson: string): EncryptedPrefsPayloadV1 | null {
  try {
    const parsed = JSON.parse(plainJson) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    if (parsed.v !== 1) return null;

    const updatedAt =
      typeof parsed.updatedAt === 'number' && Number.isSafeInteger(parsed.updatedAt)
        ? parsed.updatedAt
        : Math.floor(Date.now() / 1000);
    const sanitized = sanitizePortableSettings(parsed.settings);
    const settings: PortableSettingsSnapshot = {
      hideUnfollowedBots: sanitized.hideUnfollowedBots ?? true,
      enableBotDiscovery: sanitized.enableBotDiscovery ?? false,
      requirePowForUnknown: sanitized.requirePowForUnknown ?? false,
      humanPowBits: sanitized.humanPowBits ?? 16,
      botPowBits: sanitized.botPowBits ?? 20,
      wotReportThreshold1Hop: sanitized.wotReportThreshold1Hop ?? 3,
      wotReportThreshold2Hop: sanitized.wotReportThreshold2Hop ?? 10,
      maxCacheEvents: sanitized.maxCacheEvents ?? 50_000,
      maxCacheDays: sanitized.maxCacheDays ?? 30,
      maxCacheMb: sanitized.maxCacheMb ?? 50,
      strictMultiPathWot: sanitized.strictMultiPathWot ?? false,
      relayFirstMode: sanitized.relayFirstMode ?? false,
      shardCount: sanitized.shardCount ?? 16,
      wsRelayFallbackUrl: sanitized.wsRelayFallbackUrl ?? '',
      useWsRelayFallback: sanitized.useWsRelayFallback ?? false,
      customIceServers: sanitized.customIceServers ?? '',
      useCustomIceServers: sanitized.useCustomIceServers ?? false,
      forceTurnRelay: sanitized.forceTurnRelay ?? false,
      enableHybridRelaySync: sanitized.enableHybridRelaySync ?? false,
      enableEncryptedPrefsSync: sanitized.enableEncryptedPrefsSync ?? false,
    };

    return {
      v: 1,
      updatedAt,
      settings,
      modPacks: sanitizeModPackList(parsed.modPacks),
    };
  } catch {
    return null;
  }
}

export async function applyDecryptedMuteTags(plainJson: string): Promise<number> {
  try {
    const parsed = JSON.parse(plainJson) as string[][];
    if (!Array.isArray(parsed)) return 0;

    let applied = 0;
    for (const tag of parsed.slice(0, 2000)) {
      if (!Array.isArray(tag) || tag.length < 2 || typeof tag[1] !== 'string') continue;
      if (tag[0] === 'p') {
        await addToLocalBlacklist(tag[1], 'pubkey');
        applied++;
      } else if (tag[0] === 'e') {
        await addToLocalBlacklist(tag[1], 'event');
        applied++;
      } else if (tag[0] === 'word') {
        await addToLocalBlacklist(tag[1], 'word');
        applied++;
      }
    }
    return applied;
  } catch {
    return 0;
  }
}

export async function applyDecryptedPrefsPayload(
  plainJson: string,
  eventCreatedAt: number
): Promise<boolean> {
  const payload = parseEncryptedPrefsJson(plainJson);
  if (!payload) return false;

  const current = await getSettings();
  if (current.prefsUpdatedAt && eventCreatedAt < current.prefsUpdatedAt) {
    return false;
  }

  await updateSettings({
    ...payload.settings,
    prefsUpdatedAt: eventCreatedAt,
  });

  for (const pack of payload.modPacks) {
    await subscribeModPack(pack.pubkey, pack.name);
  }
  return true;
}

export async function buildEncryptedPrefsPayload(createdAt: number): Promise<EncryptedPrefsPayloadV1> {
  const [settings, modPacks] = await Promise.all([getSettings(), db.mod_packs.toArray()]);
  return {
    v: 1,
    updatedAt: createdAt,
    settings: extractPortableSettings(settings),
    modPacks: sanitizeModPackList(modPacks),
  };
}
