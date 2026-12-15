import { nip19 } from 'nostr-tools';

/**
 * Decodes an `npub1…` or 64-char hex pubkey into lowercase 64-char hex, or null.
 */
export function decodePubkeyInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(trimmed)) return trimmed.toLowerCase();
  if (trimmed.startsWith('npub1')) {
    try {
      const decoded = nip19.decode(trimmed);
      if (decoded.type === 'npub' && typeof decoded.data === 'string') {
        return decoded.data;
      }
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Shortens a 64-char hex pubkey to `first8…last6`.
 */
export function shortKey(pubkey: string): string {
  if (pubkey.length <= 16) return pubkey;
  return `${pubkey.slice(0, 8)}…${pubkey.slice(-6)}`;
}

/**
 * Formats a user or bot handle as `<displayname>_<last6>` derived strictly
 * from the verified pubkey suffix (stripping any user-supplied `_xxxxxx`
 * suffix so nobody can spoof another key's discriminator).
 */
export function formatHandle(name: string | undefined, pubkey: string): string {
  const suffix = pubkey.slice(-6);
  const raw = (name ?? '').trim();
  if (!raw) return shortKey(pubkey);

  const base = raw.replace(/_[0-9a-f]{6}$/i, '').trim();
  return base ? `${base}_${suffix}` : shortKey(pubkey);
}
