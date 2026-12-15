import { describe, expect, it } from 'vitest';
import { getPublicKey, nip19 } from 'nostr-tools';
import {
  deriveSecretFromMnemonic,
  generateMnemonicPhrase,
  isValidMnemonicPhrase,
  normalizeMnemonicPhrase,
} from '../mnemonic';

describe('mnemonic: BIP-39 12-word key recovery', () => {
  it('generates a valid 12-word English mnemonic phrase', () => {
    const phrase = generateMnemonicPhrase();
    const words = phrase.split(' ');
    expect(words).toHaveLength(12);
    expect(isValidMnemonicPhrase(phrase)).toBe(true);
  });

  it('normalizes whitespace and casing during validation', () => {
    const phrase = generateMnemonicPhrase();
    const messy = `  ${phrase.toUpperCase().split(' ').join('   \n  ')}  `;
    expect(normalizeMnemonicPhrase(messy)).toBe(phrase);
    expect(isValidMnemonicPhrase(messy)).toBe(true);
  });

  it('derives deterministic 32-byte secp256k1 secret keys and matching Nostr pubkeys', () => {
    const vector =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    expect(isValidMnemonicPhrase(vector)).toBe(true);

    const sk1 = deriveSecretFromMnemonic(vector);
    const sk2 = deriveSecretFromMnemonic(`  ABANDON  ${vector.slice(8).toUpperCase()} `);

    expect(sk1).toBeInstanceOf(Uint8Array);
    expect(sk1).toHaveLength(32);
    expect(sk2).toEqual(sk1);

    const pubkey1 = getPublicKey(sk1);
    const pubkey2 = getPublicKey(sk2);
    expect(pubkey1).toMatch(/^[0-9a-f]{64}$/);
    expect(pubkey1).toBe(pubkey2);
    expect(nip19.npubEncode(pubkey1)).toMatch(/^npub1/);

    const otherPhrase = generateMnemonicPhrase();
    const otherSk = deriveSecretFromMnemonic(otherPhrase);
    expect(getPublicKey(otherSk)).not.toBe(pubkey1);
  });

  it('rejects invalid checksums, wrong word counts, and non-wordlist words', () => {
    expect(isValidMnemonicPhrase('')).toBe(false);
    expect(isValidMnemonicPhrase('   ')).toBe(false);
    expect(isValidMnemonicPhrase('abandon abandon abandon')).toBe(false);
    // Valid words, invalid BIP-39 checksum (last word changed from "about" to "abandon")
    const badChecksum =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';
    expect(isValidMnemonicPhrase(badChecksum)).toBe(false);
    expect(() => deriveSecretFromMnemonic(badChecksum)).toThrow();

    const unknownWord =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword';
    expect(isValidMnemonicPhrase(unknownWord)).toBe(false);
    expect(() => deriveSecretFromMnemonic(unknownWord)).toThrow();
  });
});
