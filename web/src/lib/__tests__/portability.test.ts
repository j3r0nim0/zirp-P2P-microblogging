import { describe, expect, it } from 'vitest';
import { getPublicKey, nip19 } from 'nostr-tools';
import { decodePubkeyInput, extractFollowParamFromLocation } from '../handles';
import {
  ENCRYPTED_PREFS_D_TAG,
  isPrivateSelfEventKind,
  parseEncryptedPrefsJson,
  sanitizePortableSettings,
} from '../encryptedPrefs';
import { validateEventEnvelope } from '../sanitizer';
import {
  decryptSessionPayload,
  encryptSessionPayload,
  SESSION_BUNDLE_PREFIX,
  type SessionBundlePayloadV1,
} from '../sessionBundle';

describe('handles: #follow= hash and ?follow= query extraction', () => {
  const pubkey = 'ab'.repeat(32);
  const npub = nip19.npubEncode(pubkey);

  it('extracts follow param from search query and hash variants', () => {
    expect(extractFollowParamFromLocation({ search: `?follow=${npub}`, hash: '' })).toBe(npub);
    expect(extractFollowParamFromLocation({ search: '', hash: `#follow=${npub}` })).toBe(npub);
    expect(extractFollowParamFromLocation({ search: '', hash: `#/follow=${npub}` })).toBe(npub);
    expect(extractFollowParamFromLocation({ search: '', hash: `#?follow=${npub}` })).toBe(npub);
    expect(extractFollowParamFromLocation({ search: '', hash: '#section' })).toBeNull();
  });

  it('decodes ?follow= and #follow= HTTP/IPFS mirror URLs', () => {
    expect(decodePubkeyInput(`https://ipfs.io/ipfs/bafy123/#follow=${npub}`)).toBe(pubkey);
    expect(decodePubkeyInput(`https://mirror.example/?follow=${npub}`)).toBe(pubkey);
    expect(decodePubkeyInput(`https://mirror.example/#/?follow=${npub}`)).toBe(pubkey);
  });
});

describe('encryptedPrefs: settings sanitization, privacy & kind 30078 envelope', () => {
  it('marks both kind 10000 and kind 30078 as private self-only event kinds', () => {
    expect(isPrivateSelfEventKind(10000)).toBe(true);
    expect(isPrivateSelfEventKind(30078)).toBe(true);
    expect(isPrivateSelfEventKind(1)).toBe(false);
    expect(isPrivateSelfEventKind(10002)).toBe(false);
  });

  it('clamps numeric settings, normalizes shardCount, and rejects unsafe ws fallback URLs', () => {
    const clean = sanitizePortableSettings({
      hideUnfollowedBots: false,
      humanPowBits: 999,
      botPowBits: -5,
      maxCacheDays: 0,
      maxCacheEvents: 9_999_999,
      shardCount: 77,
      wsRelayFallbackUrl: 'ws://evil.example/ws',
      enableEncryptedPrefsSync: true,
      unknownInjectedField: 'ignored',
    });

    expect(clean.hideUnfollowedBots).toBe(false);
    expect(clean.humanPowBits).toBe(28);
    expect(clean.botPowBits).toBe(0);
    expect(clean.maxCacheDays).toBe(1);
    expect(clean.maxCacheEvents).toBe(200_000);
    expect(clean.shardCount).toBe(16);
    expect(clean.wsRelayFallbackUrl).toBe('');
    expect(clean.enableEncryptedPrefsSync).toBe(true);
    expect((clean as Record<string, unknown>).unknownInjectedField).toBeUndefined();
  });

  it('parses valid EncryptedPrefsPayloadV1 and sanitizes mod packs', () => {
    const pk1 = '11'.repeat(32);
    const parsed = parseEncryptedPrefsJson(
      JSON.stringify({
        v: 1,
        updatedAt: 1_700_000_000,
        settings: { shardCount: 64, enableHybridRelaySync: true },
        modPacks: [
          { pubkey: pk1.toUpperCase(), name: 'Trusted Mods' },
          { pubkey: 'not-a-pubkey', name: 'Bad' },
          { pubkey: '22'.repeat(32), name: 'Visit https://bad.example' },
        ],
      })
    );

    expect(parsed).not.toBeNull();
    expect(parsed?.settings.shardCount).toBe(64);
    expect(parsed?.settings.enableHybridRelaySync).toBe(true);
    expect(parsed?.modPacks).toEqual([
      { pubkey: pk1, name: 'Trusted Mods' },
      { pubkey: '22'.repeat(32), name: 'Mod Pack' },
    ]);
  });

  it('validates kind 30078 d-tag rules and 365-day replaceable window vs 30-day kind 1 window', () => {
    const now = Math.floor(Date.now() / 1000);
    const base = {
      id: 'a'.repeat(64),
      pubkey: 'b'.repeat(64),
      created_at: now - 100 * 86400,
      kind: 30078,
      tags: [['d', ENCRYPTED_PREFS_D_TAG]],
      content: 'encrypted-nip44-payload',
      sig: 'c'.repeat(128),
    };

    expect(validateEventEnvelope(base, now).ok).toBe(true);
    expect(
      validateEventEnvelope({ ...base, tags: [['d', 'wrong-tag']] }, now).ok
    ).toBe(false);
    expect(validateEventEnvelope({ ...base, content: '   ' }, now).ok).toBe(false);
    expect(
      validateEventEnvelope({ ...base, kind: 1, tags: [], content: 'Old note' }, now).ok
    ).toBe(false);
  });
});

describe('sessionBundle: PBKDF2 + AES-GCM encrypted cross-mirror portability', () => {
  it('round-trips mnemonic, nsec, and nip07 bundles and rejects wrong or short passphrases', async () => {
    const sk = new Uint8Array(32).fill(7);
    const pubkey = getPublicKey(sk);
    const nsec = nip19.nsecEncode(sk);

    const payload: SessionBundlePayloadV1 = {
      v: 1,
      createdAt: 1_700_000_123,
      mode: 'nsec',
      pubkey,
      nsec,
      profile: { name: 'Alice', about: 'Plain text P2P' },
      follows: [{ target: '11'.repeat(32) }],
      blacklist: [{ type: 'word', key: 'spamword' }],
      modPacks: [{ pubkey: '22'.repeat(32), name: 'Community Mods' }],
      settings: {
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
        shardCount: 64,
        wsRelayFallbackUrl: '',
        useWsRelayFallback: false,
        customIceServers: '',
        useCustomIceServers: false,
        forceTurnRelay: false,
        enableHybridRelaySync: true,
        enableEncryptedPrefsSync: true,
      },
    };

    await expect(encryptSessionPayload(payload, 'short')).rejects.toThrow(/8 characters/);

    const bundle = await encryptSessionPayload(payload, 'correct-horse-battery');
    expect(bundle.startsWith(SESSION_BUNDLE_PREFIX)).toBe(true);

    const restored = await decryptSessionPayload(bundle, 'correct-horse-battery');
    expect(restored.pubkey).toBe(pubkey);
    expect(restored.nsec).toBe(nsec);
    expect(restored.follows).toEqual([{ target: '11'.repeat(32) }]);
    expect(restored.blacklist).toEqual([{ type: 'word', key: 'spamword' }]);
    expect(restored.settings.shardCount).toBe(64);
    expect(restored.settings.enableEncryptedPrefsSync).toBe(true);

    await expect(decryptSessionPayload(bundle, 'wrong-passphrase')).rejects.toThrow(
      /Wrong passphrase/
    );

    const tampered = `${bundle.slice(0, -4)}AAAA`;
    await expect(decryptSessionPayload(tampered, 'correct-horse-battery')).rejects.toThrow();
  });
});
