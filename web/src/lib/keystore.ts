import { generateSecretKey, getPublicKey, nip19 } from 'nostr-tools';
import { db } from './db';

const PRIMARY_KEY_ID = 'primary-secp256k1';

export interface ActiveIdentity {
  pubkey: string;
  npub: string;
  mode: 'local-webcrypto' | 'nip07';
}

/**
 * Generates or loads a local secp256k1 keypair encrypted at rest in IndexedDB
 * using a non-extractable Web Crypto AES-GCM key (zero localStorage usage).
 */
export async function loadOrCreateIdentity(preferNip07 = false): Promise<ActiveIdentity> {
  if (preferNip07 && typeof window !== 'undefined' && window.nostr) {
    const pubkey = await window.nostr.getPublicKey();
    return {
      pubkey,
      npub: nip19.npubEncode(pubkey),
      mode: 'nip07',
    };
  }

  const existing = await db.keystore.get(PRIMARY_KEY_ID);
  if (existing) {
    return {
      pubkey: existing.pubkey,
      npub: nip19.npubEncode(existing.pubkey),
      mode: 'local-webcrypto',
    };
  }

  const sk = generateSecretKey();
  const pubkey = getPublicKey(sk);

  // Non-extractable AES-GCM wrapping key stored in IndexedDB structured clone
  const wrappingKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable
    ['encrypt', 'decrypt']
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrappingKey,
    sk.buffer as ArrayBuffer
  );

  // Zero plaintext secret key bytes immediately
  sk.fill(0);

  await db.keystore.put({
    id: PRIMARY_KEY_ID,
    wrappingKey,
    iv,
    ciphertext,
    pubkey,
    createdAt: Math.floor(Date.now() / 1000),
  });

  return {
    pubkey,
    npub: nip19.npubEncode(pubkey),
    mode: 'local-webcrypto',
  };
}

/**
 * Decrypts the local secret key into a mutable Uint8Array.
 * Callers (especially the Web Worker) MUST call `sk.fill(0)` in a `finally` block.
 */
export async function decryptLocalSecretKeyBytes(): Promise<Uint8Array> {
  const rec = await db.keystore.get(PRIMARY_KEY_ID);
  if (!rec) {
    throw new Error('No local identity found');
  }

  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(rec.iv) },
    rec.wrappingKey,
    rec.ciphertext
  );

  return new Uint8Array(plainBuffer);
}

/**
 * Explicit user-triggered backup export only.
 */
export async function exportLocalNsec(): Promise<string> {
  const sk = await decryptLocalSecretKeyBytes();
  try {
    return nip19.nsecEncode(sk);
  } finally {
    sk.fill(0);
  }
}
