import { nip19 } from 'nostr-tools';

/**
 * Extracts a `?follow=` or `#follow=` / `#/follow=` / `#?follow=` invite parameter
 * from a URL search + hash pair.
 */
export function extractFollowParamFromLocation(
  loc?: Pick<Location, 'search' | 'hash'>
): string | null {
  if (!loc) return null;
  const searchFollow = new URLSearchParams(loc.search ?? '').get('follow')?.trim();
  if (searchFollow) return searchFollow;
  const hashPart = (loc.hash ?? '').replace(/^#\/?\??/, '');
  const hashFollow = new URLSearchParams(hashPart).get('follow')?.trim();
  return hashFollow || null;
}

/**
 * Decodes an `npub1…`, `nostr:npub1…`, `?follow=npub1…` / `#follow=npub1…` URL,
 * or 64-char hex pubkey into lowercase 64-char hex, or null.
 */
export function decodePubkeyInput(raw: string): string | null {
  let candidate = raw.trim();
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      const follow = extractFollowParamFromLocation(parsed);
      if (!follow) return null;
      candidate = follow;
    } catch {
      return null;
    }
  }
  candidate = candidate.replace(/^nostr:/i, '').trim();
  if (/^[0-9a-f]{64}$/i.test(candidate)) return candidate.toLowerCase();
  if (candidate.toLowerCase().startsWith('npub1')) {
    try {
      const decoded = nip19.decode(candidate.toLowerCase());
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
 * Builds a shareable invite target for QR codes and copy buttons.
 * Uses `?follow=<npub>` on HTTP(S) origins (including IPFS/Arweave gateways),
 * and falls back to domainless `nostr:<npub>` (NIP-21) on `file://` or opaque origins
 * so local filesystem paths are never leaked.
 */
export function getInviteTarget(
  npub: string,
  loc: Pick<Location, 'protocol' | 'origin' | 'pathname'> | undefined = typeof window !== 'undefined'
    ? window.location
    : undefined
): string {
  if (
    loc &&
    (loc.protocol === 'http:' || loc.protocol === 'https:') &&
    loc.origin &&
    loc.origin !== 'null'
  ) {
    return `${loc.origin}${loc.pathname}?follow=${npub}`;
  }
  return `nostr:${npub}`;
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
