import { DEFAULT_SETTINGS } from '../types/nostr';
import { db, getSettings, updateSettings } from './db';
import {
  extractPortableSettings,
  sanitizeModPackList,
  sanitizePortableSettings,
  type PortableSettingsSnapshot,
} from './encryptedPrefs';
import {
  exportLocalMnemonic,
  exportLocalNsec,
  importLocalMnemonic,
  importLocalNsec,
  loadOrCreateIdentity,
  type ActiveIdentity,
} from './keystore';
import { addToLocalBlacklist, subscribeModPack } from './moderation';
import { sanitizePostText } from './sanitizer';
import { seedWelcomeBotIfFirstRun, WELCOME_BOT_PUBKEY } from './welcomeBot';

export const SESSION_BUNDLE_PREFIX = 'zirp-session-v1:';
export const PBKDF2_ITERATIONS = 210_000;
const MAX_BUNDLE_CHARS = 262_144;
const MIN_PASSPHRASE_LENGTH = 8;

export interface SessionBundlePayloadV1 {
  v: 1;
  createdAt: number;
  mode: 'mnemonic' | 'nsec' | 'nip07';
  pubkey: string;
  nsec?: string;
  mnemonic?: string;
  profile?: { name: string; about: string };
  follows: Array<{ target: string; marker?: string }>;
  blacklist: Array<{ type: 'pubkey' | 'event' | 'word'; key: string }>;
  modPacks: Array<{ pubkey: string; name: string }>;
  settings: PortableSettingsSnapshot;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveBundleAesKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  usage: 'encrypt' | 'decrypt'
): Promise<CryptoKey> {
  const rawBytes = new TextEncoder().encode(passphrase);
  try {
    const keyMaterial = await crypto.subtle.importKey('raw', rawBytes, 'PBKDF2', false, [
      'deriveKey',
    ]);
    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage]
    );
  } finally {
    rawBytes.fill(0);
  }
}

export async function encryptSessionPayload(
  payload: SessionBundlePayloadV1,
  passphrase: string
): Promise<string> {
  if (passphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  const salt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const plainBytes = new TextEncoder().encode(JSON.stringify(payload));
  try {
    const key = await deriveBundleAesKey(passphrase, salt, 'encrypt');
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
    const cipherBytes = new Uint8Array(cipherBuf);
    const combined = new Uint8Array(new ArrayBuffer(salt.length + iv.length + cipherBytes.length));
    combined.set(salt, 0);
    combined.set(iv, salt.length);
    combined.set(cipherBytes, salt.length + iv.length);
    return `${SESSION_BUNDLE_PREFIX}${toBase64Url(combined)}`;
  } finally {
    plainBytes.fill(0);
  }
}

export async function decryptSessionPayload(
  bundleStr: string,
  passphrase: string
): Promise<SessionBundlePayloadV1> {
  const trimmed = bundleStr.trim();
  if (trimmed.length > MAX_BUNDLE_CHARS) {
    throw new Error('Encrypted session bundle exceeds maximum allowed size');
  }
  if (!trimmed.startsWith(SESSION_BUNDLE_PREFIX)) {
    throw new Error('Invalid bundle format (expected zirp-session-v1: prefix)');
  }
  if (passphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }

  let packed: Uint8Array<ArrayBuffer>;
  try {
    packed = fromBase64Url(trimmed.slice(SESSION_BUNDLE_PREFIX.length));
  } catch {
    throw new Error('Malformed session bundle encoding');
  }

  if (packed.length < 16 + 12 + 16) {
    throw new Error('Truncated session bundle');
  }

  const salt = new Uint8Array(packed.slice(0, 16));
  const iv = new Uint8Array(packed.slice(16, 28));
  const ciphertext = new Uint8Array(packed.slice(28));

  const key = await deriveBundleAesKey(passphrase, salt, 'decrypt');
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch {
    throw new Error('Wrong passphrase or corrupted session bundle');
  }

  const plainBytes = new Uint8Array(plainBuf);
  try {
    const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as Partial<SessionBundlePayloadV1>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      parsed.v !== 1 ||
      typeof parsed.pubkey !== 'string' ||
      !/^[0-9a-f]{64}$/.test(parsed.pubkey) ||
      (parsed.mode !== 'mnemonic' && parsed.mode !== 'nsec' && parsed.mode !== 'nip07')
    ) {
      throw new Error('Invalid session bundle payload');
    }
    return {
      v: 1,
      createdAt:
        typeof parsed.createdAt === 'number' && Number.isSafeInteger(parsed.createdAt)
          ? parsed.createdAt
          : Math.floor(Date.now() / 1000),
      mode: parsed.mode,
      pubkey: parsed.pubkey,
      nsec: typeof parsed.nsec === 'string' ? parsed.nsec : undefined,
      mnemonic: typeof parsed.mnemonic === 'string' ? parsed.mnemonic : undefined,
      profile:
        parsed.profile && typeof parsed.profile === 'object'
          ? {
              name: typeof parsed.profile.name === 'string' ? parsed.profile.name : '',
              about: typeof parsed.profile.about === 'string' ? parsed.profile.about : '',
            }
          : undefined,
      follows: Array.isArray(parsed.follows) ? parsed.follows.slice(0, 500) : [],
      blacklist: Array.isArray(parsed.blacklist) ? parsed.blacklist.slice(0, 2000) : [],
      modPacks: sanitizeModPackList(parsed.modPacks),
      settings: extractPortableSettings({
        ...DEFAULT_SETTINGS,
        ...sanitizePortableSettings(parsed.settings),
      }),
    };
  } finally {
    plainBytes.fill(0);
  }
}

export async function exportEncryptedSessionBundle(
  passphrase: string,
  identity: ActiveIdentity
): Promise<string> {
  const [settings, followEdges, blacklistRows, modPacks, myProfile] = await Promise.all([
    getSettings(),
    db.follows.where('follower').equals(identity.pubkey).toArray(),
    db.blacklist.toArray(),
    db.mod_packs.toArray(),
    db.profiles.get(identity.pubkey),
  ]);

  let mode: SessionBundlePayloadV1['mode'] = 'nip07';
  let mnemonic: string | undefined;
  let nsec: string | undefined;

  if (identity.mode === 'local-webcrypto') {
    const phrase = await exportLocalMnemonic();
    if (phrase) {
      mode = 'mnemonic';
      mnemonic = phrase;
    } else {
      mode = 'nsec';
      nsec = await exportLocalNsec();
    }
  }

  const payload: SessionBundlePayloadV1 = {
    v: 1,
    createdAt: Math.floor(Date.now() / 1000),
    mode,
    pubkey: identity.pubkey,
    mnemonic,
    nsec,
    profile: myProfile ? { name: myProfile.name, about: myProfile.about } : undefined,
    follows: followEdges
      .filter((e) => e.target !== WELCOME_BOT_PUBKEY && /^[0-9a-f]{64}$/.test(e.target))
      .slice(0, 500)
      .map((e) => ({
        target: e.target,
        marker: e.marker === 'operator-of' ? 'operator-of' : undefined,
      })),
    blacklist: blacklistRows.slice(0, 2000).map((b) => ({ type: b.type, key: b.key })),
    modPacks: sanitizeModPackList(modPacks),
    settings: extractPortableSettings(settings),
  };

  return encryptSessionPayload(payload, passphrase);
}

export async function importEncryptedSessionBundle(
  bundleStr: string,
  passphrase: string,
  _currentIdentity: ActiveIdentity | null
): Promise<ActiveIdentity> {
  const payload = await decryptSessionPayload(bundleStr, passphrase);

  let restored: ActiveIdentity;
  if (payload.mode === 'mnemonic' && payload.mnemonic) {
    restored = await importLocalMnemonic(payload.mnemonic);
  } else if (payload.mode === 'nsec' && payload.nsec) {
    restored = await importLocalNsec(payload.nsec);
  } else if (payload.mode === 'nip07') {
    restored = await loadOrCreateIdentity(true);
    if (restored.pubkey !== payload.pubkey) {
      throw new Error(
        'NIP-07 extension returned a different pubkey than this bundle; switch accounts in your extension first'
      );
    }
  } else {
    throw new Error('Session bundle is missing recoverable key material');
  }

  const sanitizedSettings = sanitizePortableSettings(payload.settings);
  await updateSettings(sanitizedSettings);
  await seedWelcomeBotIfFirstRun(restored.pubkey);

  const now = Math.floor(Date.now() / 1000);
  await db.transaction('rw', db.follows, async () => {
    for (const edge of payload.follows) {
      if (
        !edge ||
        typeof edge.target !== 'string' ||
        !/^[0-9a-f]{64}$/.test(edge.target) ||
        edge.target === WELCOME_BOT_PUBKEY
      ) {
        continue;
      }
      await db.follows.put({
        id: `${restored.pubkey}:${edge.target}`,
        follower: restored.pubkey,
        target: edge.target,
        hop: 1,
        marker: edge.marker === 'operator-of' ? 'operator-of' : undefined,
        added_at: now,
      });
    }
  });

  await db.blacklist.clear();
  for (const item of payload.blacklist) {
    if (
      item &&
      typeof item.key === 'string' &&
      (item.type === 'pubkey' || item.type === 'event' || item.type === 'word')
    ) {
      await addToLocalBlacklist(item.key, item.type);
    }
  }

  for (const pack of sanitizeModPackList(payload.modPacks)) {
    await subscribeModPack(pack.pubkey, pack.name);
  }

  if (payload.profile) {
    const nameCheck = payload.profile.name
      ? sanitizePostText(payload.profile.name)
      : { ok: true, normalized: '' };
    const aboutCheck = payload.profile.about
      ? sanitizePostText(payload.profile.about)
      : { ok: true, normalized: '' };
    const existing = await db.profiles.get(restored.pubkey);
    if (!existing || payload.createdAt >= existing.updated_at) {
      await db.profiles.put({
        pubkey: restored.pubkey,
        name: nameCheck.ok ? (nameCheck.normalized ?? '').slice(0, 64) : '',
        about: aboutCheck.ok ? (aboutCheck.normalized ?? '').slice(0, 240) : '',
        bot: existing?.bot ?? false,
        operator: existing?.operator,
        updated_at: payload.createdAt,
      });
    }
  }

  return restored;
}
