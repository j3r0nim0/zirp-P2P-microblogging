import { getPublicKey, nip19 } from 'nostr-tools';
import { db, type KeystoreRecord } from './db';
import {
  deriveSecretFromMnemonic,
  generateMnemonicPhrase,
  normalizeMnemonicPhrase,
} from './mnemonic';

const PRIMARY_KEY_ID = 'primary-secp256k1';
const MNEMONIC_KEY_ID = 'primary-bip39-mnemonic';

export interface ActiveIdentity {
  pubkey: string;
  npub: string;
  mode: 'local-webcrypto' | 'nip07';
}

/**
 * Encrypts `sk` with a non-extractable Web Crypto AES-GCM key and zeroes plaintext
 * key bytes before returning the record to store inside an IndexedDB transaction.
 */
async function prepareEncryptedSecretKeyRecord(
  sk: Uint8Array
): Promise<{ record: KeystoreRecord; identity: ActiveIdentity }> {
  try {
    const pubkey = getPublicKey(sk);

    const wrappingKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt']
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const skCopy = Uint8Array.from(sk);
    let ciphertext: ArrayBuffer;
    try {
      ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        wrappingKey,
        skCopy
      );
    } finally {
      skCopy.fill(0);
    }

    return {
      record: {
        id: PRIMARY_KEY_ID,
        wrappingKey,
        iv,
        ciphertext,
        pubkey,
        createdAt: Math.floor(Date.now() / 1000),
      },
      identity: {
        pubkey,
        npub: nip19.npubEncode(pubkey),
        mode: 'local-webcrypto',
      },
    };
  } finally {
    sk.fill(0);
  }
}

/**
 * Encrypts a normalized BIP-39 mnemonic phrase with its own non-extractable
 * Web Crypto AES-GCM wrapping key and zeroes plaintext bytes before returning.
 */
async function prepareEncryptedMnemonicRecord(
  phrase: string,
  pubkey: string
): Promise<KeystoreRecord> {
  const encoded = new TextEncoder().encode(normalizeMnemonicPhrase(phrase));
  try {
    const wrappingKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt']
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      wrappingKey,
      encoded
    );

    return {
      id: MNEMONIC_KEY_ID,
      wrappingKey,
      iv,
      ciphertext,
      pubkey,
      createdAt: Math.floor(Date.now() / 1000),
    };
  } finally {
    encoded.fill(0);
  }
}

/**
 * Generates or loads a local secp256k1 keypair encrypted at rest in IndexedDB
 * using a non-extractable Web Crypto AES-GCM key (zero localStorage usage).
 */
export async function loadOrCreateIdentity(preferNip07 = false): Promise<ActiveIdentity> {
  if (preferNip07 && typeof window !== 'undefined' && window.nostr) {
    const rawPubkey = await window.nostr.getPublicKey();
    const pubkey = typeof rawPubkey === 'string' ? rawPubkey.trim().toLowerCase() : '';
    if (!/^[0-9a-f]{64}$/.test(pubkey)) {
      throw new Error('NIP-07 extension returned an invalid pubkey');
    }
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

  const phrase = generateMnemonicPhrase();
  const sk = deriveSecretFromMnemonic(phrase);
  const { record: keyRecord, identity } = await prepareEncryptedSecretKeyRecord(sk);
  const mnemonicRecord = await prepareEncryptedMnemonicRecord(phrase, identity.pubkey);
  await db.transaction('rw', db.keystore, async () => {
    await db.keystore.put(keyRecord);
    await db.keystore.put(mnemonicRecord);
  });
  return identity;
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
      if (decoded.data instanceof Uint8Array) decoded.data.fill(0);
      throw new Error('Expected a valid nsec1… secret key');
    }
    try {
      sk = new Uint8Array(decoded.data);
    } finally {
      decoded.data.fill(0);
    }
  }

  const { record: keyRecord, identity } = await prepareEncryptedSecretKeyRecord(sk);
  await db.transaction('rw', db.keystore, async () => {
    await db.keystore.put(keyRecord);
    // Clear any previously stored mnemonic so a raw nsec import never exposes a stale phrase
    await db.keystore.delete(MNEMONIC_KEY_ID);
  });
  return identity;
}

/**
 * Validates a 12-word BIP-39 recovery phrase, derives its deterministic secp256k1
 * secret key, and stores both encrypted at rest in IndexedDB.
 */
export async function importLocalMnemonic(phrase: string): Promise<ActiveIdentity> {
  const sk = deriveSecretFromMnemonic(phrase);
  const { record: keyRecord, identity } = await prepareEncryptedSecretKeyRecord(sk);
  const mnemonicRecord = await prepareEncryptedMnemonicRecord(phrase, identity.pubkey);
  await db.transaction('rw', db.keystore, async () => {
    await db.keystore.put(keyRecord);
    await db.keystore.put(mnemonicRecord);
  });
  return identity;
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
 * Explicit user-triggered backup export of the 12-word BIP-39 phrase, if available.
 * Returns null for identities imported from raw nsec/hex or created prior to BIP-39 support.
 */
export async function exportLocalMnemonic(): Promise<string | null> {
  const [primary, rec] = await Promise.all([
    db.keystore.get(PRIMARY_KEY_ID),
    db.keystore.get(MNEMONIC_KEY_ID),
  ]);
  if (!primary || !rec || rec.pubkey !== primary.pubkey) {
    return null;
  }

  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(rec.iv) },
    rec.wrappingKey,
    rec.ciphertext
  );
  const bytes = new Uint8Array(plainBuffer);
  try {
    return new TextDecoder().decode(bytes);
  } finally {
    bytes.fill(0);
  }
}

/**
 * Permanently erases the local encrypted keypair and wipes all IndexedDB
 * tables/storage from this browser origin.
 */
export async function purgeLocalKeyAndData(): Promise<void> {
  await db.keystore.delete(PRIMARY_KEY_ID);
  await db.keystore.delete(MNEMONIC_KEY_ID);
  await Promise.all(db.tables.map((table) => table.clear()));
  await db.delete();
}
