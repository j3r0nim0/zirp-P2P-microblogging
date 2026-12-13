import { generateSecretKey, getPublicKey, nip19 } from 'nostr-tools';
import { db } from './db';

const PRIMARY_KEY_ID = 'primary-secp256k1';

export interface ActiveIdentity {
  pubkey: string;
  npub: string;
  mode: 'local-webcrypto' | 'nip07';
}

/**
 * Encrypts `sk` with a non-extractable Web Crypto AES-GCM key in IndexedDB
 * and zeroes the plaintext secret key bytes before returning.
 */
async function saveEncryptedSecretKey(sk: Uint8Array): Promise<ActiveIdentity> {
  try {
    const pubkey = getPublicKey(sk);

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
  } finally {
    sk.fill(0);
  }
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

  return saveEncryptedSecretKey(generateSecretKey());
}

/**
 * Imports an existing `nsec1...` (or 64-char hex) secret key, encrypting it
 * into IndexedDB and replacing the active local identity.
 */
export async function importLocalNsec(rawInput: string): Promise<ActiveIdentity> {
  const trimmed = rawInput.trim();
  let sk: Uint8Array | null = null;

  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    sk = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      sk[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
  } else {
    let decoded;
    try {
      decoded = nip19.decode(trimmed);
    } catch {
      throw new Error('Invalid nsec key format');
    }
    if (decoded.type !== 'nsec' || !(decoded.data instanceof Uint8Array) || decoded.data.length !== 32) {
      throw new Error('Expected a valid nsec1… secret key');
    }
    sk = new Uint8Array(decoded.data);
  }

  return saveEncryptedSecretKey(sk);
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

/**
 * Permanently erases the local encrypted keypair and wipes all IndexedDB
 * tables/storage from this browser origin.
 */
export async function purgeLocalKeyAndData(): Promise<void> {
  await db.keystore.delete(PRIMARY_KEY_ID);
  await Promise.all(db.tables.map((table) => table.clear()));
  await db.delete();
}
