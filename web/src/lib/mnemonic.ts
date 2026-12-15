import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { getPublicKey } from 'nostr-tools';

const DOMAIN_SEPARATOR = new TextEncoder().encode('project-tweeter:nostr-secp256k1-v1:');

/**
 * Normalizes whitespace and casing of a BIP-39 mnemonic phrase.
 */
export function normalizeMnemonicPhrase(phrase: string): string {
  return phrase.trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * Generates a fresh 12-word BIP-39 English mnemonic phrase (128 bits of entropy).
 */
export function generateMnemonicPhrase(): string {
  return generateMnemonic(wordlist, 128);
}

/**
 * Normalizes whitespace/case and validates a BIP-39 English mnemonic checksum.
 */
export function isValidMnemonicPhrase(phrase: string): boolean {
  if (typeof phrase !== 'string') return false;
  const normalized = normalizeMnemonicPhrase(phrase);
  if (!normalized) return false;
  return validateMnemonic(normalized, wordlist);
}

/**
 * Deterministically derives a valid 32-byte secp256k1 secret key from a
 * validated BIP-39 mnemonic phrase using domain-separated SHA-256 over the
 * 64-byte BIP-39 seed. Zeroes intermediate seed buffers before returning.
 */
export function deriveSecretFromMnemonic(phrase: string): Uint8Array {
  if (typeof phrase !== 'string') {
    throw new Error('Invalid BIP-39 recovery phrase');
  }
  const normalized = normalizeMnemonicPhrase(phrase);
  if (!normalized || !validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid BIP-39 recovery phrase');
  }

  const seed = mnemonicToSeedSync(normalized);
  const input = new Uint8Array(DOMAIN_SEPARATOR.length + seed.length + 1);
  input.set(DOMAIN_SEPARATOR, 0);
  input.set(seed, DOMAIN_SEPARATOR.length);

  try {
    for (let counter = 0; counter < 256; counter++) {
      input[input.length - 1] = counter;
      const candidate = sha256(input);
      if (secp256k1.utils.isValidSecretKey(candidate)) {
        const pubkey = getPublicKey(candidate);
        if (/^[0-9a-f]{64}$/.test(pubkey)) {
          return candidate;
        }
      }
      candidate.fill(0);
    }
    throw new Error('Failed to derive a valid secp256k1 secret key from mnemonic');
  } finally {
    seed.fill(0);
    input.fill(0);
  }
}
