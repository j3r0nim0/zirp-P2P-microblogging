import { getEventHash } from 'nostr-tools';

/**
 * Counts leading zero bits in a 64-char hex Nostr event ID (NIP-13).
 */
export function countLeadingZeroBits(hexId: string): number {
  let bits = 0;
  for (let i = 0; i < hexId.length; i++) {
    const nibble = parseInt(hexId[i], 16);
    if (Number.isNaN(nibble)) return 0;
    if (nibble === 0) {
      bits += 4;
    } else {
      if (nibble < 2) bits += 3;
      else if (nibble < 4) bits += 2;
      else if (nibble < 8) bits += 1;
      break;
    }
  }
  return bits;
}

/**
 * Mines a NIP-13 Proof-of-Work nonce tag until the event ID meets targetBits.
 * Intended to run inside the Dedicated Web Worker.
 */
export function mineNip13Nonce(
  unsigned: {
    pubkey: string;
    created_at: number;
    kind: number;
    tags: string[][];
    content: string;
  },
  targetBits: number
): { tags: string[][]; id: string; bits: number } {
  if (targetBits <= 0) {
    const id = getEventHash(unsigned);
    return { tags: unsigned.tags, id, bits: countLeadingZeroBits(id) };
  }

  const baseTags = unsigned.tags.filter((t) => t[0] !== 'nonce');
  let nonce = 0;

  while (true) {
    const tags = [...baseTags, ['nonce', String(nonce), String(targetBits)]];
    const id = getEventHash({ ...unsigned, tags });
    const bits = countLeadingZeroBits(id);
    if (bits >= targetBits) {
      return { tags, id, bits };
    }
    nonce++;
  }
}
