/// <reference lib="webworker" />
import { finalizeEvent, getPublicKey, verifyEvent } from 'nostr-tools';
import * as nip44 from 'nostr-tools/nip44';
import { db, getSettings, putEventWithReplaceableRules, type FollowEdge } from '../lib/db';
import {
  assessPubkey,
  detectBehavioralAutomation,
  loadPrefetchedWotContext,
  type PrefetchedWotContext,
} from '../lib/heuristics';
import {
  applyDecryptedMuteTags,
  applyDecryptedPrefsPayload,
  buildEncryptedPrefsPayload,
  ENCRYPTED_PREFS_D_TAG,
  isPrivateSelfEventKind,
} from '../lib/encryptedPrefs';
import { decryptLocalSecretKeyBytes } from '../lib/keystore';
import { countLeadingZeroBits, mineNip13Nonce } from '../lib/pow';
import {
  isBotTaggedEvent,
  MAX_TAGS_FOLLOW_LIST,
  sanitizePostText,
  validateEventEnvelope,
} from '../lib/sanitizer';
import { WELCOME_BOT_PUBKEY } from '../lib/welcomeBot';
import type { NostrEvent, ProfileMetadata, StoredEvent, WorkerRequest, WorkerResponse } from '../types/nostr';

const MAX_HUMAN_POSTS_PER_HOUR = 5;
const MAX_HUMAN_POSTS_PER_DAY = 30;
const MAX_HUMAN_BURST_PER_MIN = 2;
const MAX_VOUCHED_BOT_POSTS_PER_HOUR = 10;
const MAX_META_EVENTS_PER_HOUR = 15;
const MAX_SEEN_IDS = 30_000;

// Bounded in-memory deduplication ring buffer to stop replay CPU DoS before Schnorr verification
const seenIds = new Set<string>();
function rememberId(id: string) {
  if (seenIds.size >= MAX_SEEN_IDS) {
    const oldest = seenIds.values().next().value;
    if (oldest) seenIds.delete(oldest);
  }
  seenIds.add(id);
}

/**
 * Dual-timestamp per-pubkey token bucket check enforced across ALL allowed event kinds.
 */
async function passesRateLimit(
  ev: NostrEvent,
  isBot: boolean,
  isDirectFollow: boolean,
  nowSec: number
): Promise<boolean> {
  const dayAgo = nowSec - 86400;
  const hourAgo = nowSec - 3600;
  const minAgo = nowSec - 60;

  const [byCreated, byReceived] = await Promise.all([
    db.events
      .where('[pubkey+created_at]')
      .between([ev.pubkey, dayAgo], [ev.pubkey, nowSec + 600])
      .toArray(),
    db.events
      .where('[pubkey+received_at]')
      .between([ev.pubkey, dayAgo], [ev.pubkey, nowSec + 600])
      .toArray(),
  ]);

  const seenMap = new Map<string, StoredEvent>();
  for (const r of byCreated) seenMap.set(r.id, r);
  for (const r of byReceived) seenMap.set(r.id, r);
  const recentByAuthor = Array.from(seenMap.values());

  if (ev.kind !== 1) {
    const sameKindHour = recentByAuthor.filter(
      (r) => r.kind === ev.kind && (r.created_at >= hourAgo || r.received_at >= hourAgo)
    ).length;
    return sameKindHour < MAX_META_EVENTS_PER_HOUR;
  }

  const recentPosts = recentByAuthor.filter((row) => row.kind === 1);
  const hourCreated = recentPosts.filter((r) => r.created_at >= hourAgo).length;
  const hourReceived = recentPosts.filter((r) => r.received_at >= hourAgo).length;
  const minCreated = recentPosts.filter((r) => r.created_at >= minAgo).length;
  const minReceived = recentPosts.filter((r) => r.received_at >= minAgo).length;

  if (isBot && isDirectFollow) {
    return minCreated < 6 && minReceived < 6 && hourCreated < 60 && hourReceived < 60;
  }

  if (isBot) {
    return (
      recentPosts.length < 100 &&
      minCreated < 3 &&
      minReceived < 3 &&
      hourCreated < MAX_VOUCHED_BOT_POSTS_PER_HOUR &&
      hourReceived < MAX_VOUCHED_BOT_POSTS_PER_HOUR
    );
  }

  if (recentPosts.length >= MAX_HUMAN_POSTS_PER_DAY) return false;
  if (hourCreated >= MAX_HUMAN_POSTS_PER_HOUR || hourReceived >= MAX_HUMAN_POSTS_PER_HOUR) {
    return false;
  }

  if (minCreated >= MAX_HUMAN_BURST_PER_MIN || minReceived >= MAX_HUMAN_BURST_PER_MIN) {
    return false;
  }

  return true;
}

async function isBlacklisted(ev: NostrEvent): Promise<boolean> {
  if (await db.blacklist.get(ev.pubkey)) return true;
  if (await db.blacklist.get(ev.id)) return true;

  const replyTag = ev.tags.find((t) => t[0] === 'e' && t[1]);
  if (replyTag && (await db.blacklist.get(replyTag[1]))) return true;

  if (ev.kind === 1 && ev.content) {
    const words = await db.blacklist.where('type').equals('word').toArray();
    if (words.length > 0) {
      const lower = ev.content.toLowerCase();
      for (const w of words) {
        if (lower.includes(w.key)) return true;
      }
    }
  }

  return false;
}

async function validateRepostPayload(
  ev: NostrEvent,
  nowSec: number,
  myPubkey?: string,
  prefetchedWot?: PrefetchedWotContext
): Promise<boolean> {
  if (ev.kind !== 6) return true;
  const eTag = ev.tags.find((t) => t[0] === 'e' && typeof t[1] === 'string' && /^[0-9a-f]{64}$/.test(t[1]));
  if (!eTag) return false;
  if (!ev.content) return true;
  try {
    const embedded = JSON.parse(ev.content) as NostrEvent;
    if (embedded.kind !== 1) return false;
    if (eTag[1] !== embedded.id) return false;
    const pTag = ev.tags.find((t) => t[0] === 'p' && t[1]);
    if (pTag && pTag[1] !== embedded.pubkey) return false;
    const check = validateEventEnvelope(embedded, nowSec);
    if (!check.ok) return false;
    if (!verifyEvent(embedded)) return false;
    if (await isBlacklisted(embedded)) return false;
    const trust = await assessPubkey(embedded.pubkey, myPubkey, {
      skipBehavioral: true,
      prefetched: prefetchedWot,
    });
    return !trust.isQuarantined;
  } catch {
    return false;
  }
}

async function mergeSelfMuteListInWorker(encryptedContent: string, myPubkey: string): Promise<void> {
  if (!encryptedContent) return;
  let sk: Uint8Array | null = null;
  try {
    sk = await decryptLocalSecretKeyBytes();
    const convKey = nip44.v2.utils.getConversationKey(sk, myPubkey);
    const plain = nip44.v2.decrypt(encryptedContent, convKey);
    await applyDecryptedMuteTags(plain);
  } catch {
    // Ignore if encrypted for another key or NIP-07 mode
  } finally {
    if (sk) sk.fill(0);
  }
}

async function mergeSelfEncryptedPrefsInWorker(
  encryptedContent: string,
  myPubkey: string,
  createdAt: number
): Promise<void> {
  if (!encryptedContent) return;
  let sk: Uint8Array | null = null;
  try {
    sk = await decryptLocalSecretKeyBytes();
    const convKey = nip44.v2.utils.getConversationKey(sk, myPubkey);
    const plain = nip44.v2.decrypt(encryptedContent, convKey);
    await applyDecryptedPrefsPayload(plain, createdAt);
  } catch {
    // Ignore if encrypted for another key or NIP-07 mode
  } finally {
    if (sk) sk.fill(0);
  }
}

async function indexSideEffects(ev: NostrEvent, myPubkey?: string): Promise<void> {
  if (ev.kind === 0) {
    try {
      const parsed = JSON.parse(ev.content) as Partial<ProfileMetadata>;
      const nameCheck = parsed.name ? sanitizePostText(String(parsed.name)) : { ok: true, normalized: '' };
      const aboutCheck = parsed.about ? sanitizePostText(String(parsed.about)) : { ok: true, normalized: '' };
      const profile: ProfileMetadata = {
        pubkey: ev.pubkey,
        name: nameCheck.ok ? (nameCheck.normalized ?? '').slice(0, 64) : '',
        about: aboutCheck.ok ? (aboutCheck.normalized ?? '').slice(0, 240) : '',
        bot: Boolean(parsed.bot),
        operator:
          typeof parsed.operator === 'string' && /^[0-9a-f]{64}$/.test(parsed.operator)
            ? parsed.operator
            : undefined,
        updated_at: ev.created_at,
      };
      const existing = await db.profiles.get(ev.pubkey);
      if (!existing || ev.created_at >= existing.updated_at) {
        await db.profiles.put(profile);
      }
    } catch {
      // Ignore malformed kind: 0 JSON
    }
    return;
  }

  if (ev.kind === 3) {
    if (!myPubkey) return;
    const isSelf = ev.pubkey === myPubkey;

    // CRITICAL ANTI-SYBIL FIX: Only index kind: 3 at hop=1 for myPubkey,
    // and at hop=2 ONLY if ev.pubkey is already in myPubkey's verified 1-hop follows!
    if (!isSelf) {
      const isDirectFollow = await db.follows.get(`${myPubkey}:${ev.pubkey}`);
      if (!isDirectFollow || isDirectFollow.hop !== 1) {
        return; // Refuse Sybil kind: 3 WoT pollution
      }
    }

    const hop: 1 | 2 = isSelf ? 1 : 2;
    const pTags = ev.tags
      .filter(
        (t) =>
          t[0] === 'p' &&
          typeof t[1] === 'string' &&
          /^[0-9a-f]{64}$/.test(t[1]) &&
          t[1] !== WELCOME_BOT_PUBKEY
      )
      .slice(0, MAX_TAGS_FOLLOW_LIST);

    await db.transaction('rw', db.follows, async () => {
      const prevEdges = await db.follows.where('follower').equals(ev.pubkey).toArray();
      const preservedGuide = isSelf
        ? await db.follows.get(`${ev.pubkey}:${WELCOME_BOT_PUBKEY}`)
        : undefined;
      await db.follows.where('follower').equals(ev.pubkey).delete();

      const nextTargets = new Set<string>();
      const edges: FollowEdge[] = pTags.map((t) => {
        nextTargets.add(t[1]);
        return {
          id: `${ev.pubkey}:${t[1]}`,
          follower: ev.pubkey,
          target: t[1],
          hop,
          marker: t[3] === 'operator-of' ? 'operator-of' : undefined,
          added_at: ev.created_at,
        };
      });

      if (preservedGuide) {
        edges.push(preservedGuide);
      }

      if (edges.length > 0) {
        await db.follows.bulkPut(edges);
      }

      // Prune orphaned hop=2 edges when myPubkey unfollows someone
      if (isSelf) {
        for (const old of prevEdges) {
          if (old.target !== WELCOME_BOT_PUBKEY && !nextTargets.has(old.target)) {
            await db.follows.where('follower').equals(old.target).delete();
          }
        }
      }
    });
    return;
  }

  if (ev.kind === 10000 && myPubkey && ev.pubkey === myPubkey) {
    await mergeSelfMuteListInWorker(ev.content, myPubkey);
    return;
  }

  if (ev.kind === 30078 && myPubkey && ev.pubkey === myPubkey) {
    await mergeSelfEncryptedPrefsInWorker(ev.content, myPubkey, ev.created_at);
    return;
  }

  if (ev.kind === 1984) {
    const pTag = ev.tags.find((t) => t[0] === 'p' && /^[0-9a-f]{64}$/.test(t[1] ?? ''));
    const eTag = ev.tags.find((t) => t[0] === 'e' && /^[0-9a-f]{64}$/.test(t[1] ?? ''));
    if (pTag) {
      const targetEvId = eTag?.[1] ?? '';
      const existingDupes = await db.reports
        .where('targetPubkey')
        .equals(pTag[1])
        .filter((r) => r.reporter === ev.pubkey && (r.targetEventId ?? '') === targetEvId)
        .toArray();
      const newerExists = existingDupes.some(
        (r) => r.created_at > ev.created_at || (r.created_at === ev.created_at && r.id <= ev.id)
      );
      if (newerExists) {
        return;
      }
      if (existingDupes.length > 0) {
        await db.reports.bulkDelete(existingDupes.map((r) => r.id));
      }
      await db.reports.put({
        id: ev.id,
        reporter: ev.pubkey,
        targetPubkey: pTag[1],
        targetEventId: eTag?.[1],
        category: pTag[2] || eTag?.[2] || 'other',
        created_at: ev.created_at,
      });
    }
    return;
  }

  if (ev.kind === 1985) {
    const pTag = ev.tags.find((t) => t[0] === 'p' && /^[0-9a-f]{64}$/.test(t[1] ?? ''));
    const eTag = ev.tags.find((t) => t[0] === 'e' && /^[0-9a-f]{64}$/.test(t[1] ?? ''));
    const nsTag = ev.tags.find((t) => t[0] === 'L' && t[1]);
    const lblTag = ev.tags.find((t) => t[0] === 'l' && t[1]);
    if (pTag && lblTag) {
      await db.mod_labels.put({
        id: ev.id,
        moderator: ev.pubkey,
        targetPubkey: pTag[1],
        targetEventId: eTag?.[1],
        namespace: nsTag?.[1] ?? 'moderation',
        label: lblTag[1],
        created_at: ev.created_at,
      });
    }
  }
}

async function handleIngest(events: NostrEvent[], peerId: string, myPubkey?: string) {
  const nowSec = Math.floor(Date.now() / 1000);
  const settings = await getSettings();
  let prefetchedWot = peerId !== 'local' ? await loadPrefetchedWotContext(myPubkey) : undefined;
  const accepted: NostrEvent[] = [];
  let rejectedCount = 0;
  let peerPenalty = 0;

  const batch = events.slice(0, 100);
  for (const ev of batch) {
    // 1. Cheap schema, kind allowlist, byte/tag caps, clock skew & text sanitizer
    const envCheck = validateEventEnvelope(ev, nowSec);
    if (!envCheck.ok) {
      rejectedCount++;
      peerPenalty += 2;
      continue;
    }

    // 2. Reject private self events (kind 10000/30078) unless self-authored from local or self relay pull
    const isTrustedPrivateSelf =
      Boolean(myPubkey && ev.pubkey === myPubkey) &&
      (peerId === 'local' || peerId === 'nostr-relay-self');
    if (isPrivateSelfEventKind(ev.kind) && !isTrustedPrivateSelf) {
      rejectedCount++;
      continue;
    }

    // 3. Fast in-memory deduplication BEFORE expensive Schnorr verification (CPU DoS defense)
    if (seenIds.has(ev.id)) {
      continue;
    }

    // 4. Inbound blacklist check BEFORE Schnorr verification
    if (await isBlacklisted(ev)) {
      rememberId(ev.id);
      rejectedCount++;
      peerPenalty += 1;
      continue;
    }

    // 5. IndexedDB deduplication BEFORE Schnorr verification
    const exists = await db.events.get(ev.id);
    if (exists) {
      rememberId(ev.id);
      continue;
    }

    // 6. Cryptographic Schnorr signature check
    let validSig = false;
    try {
      validSig = verifyEvent(ev);
    } catch {
      validSig = false;
    }
    if (!validSig) {
      rejectedCount++;
      peerPenalty += 5;
      continue;
    }

    // 6b. Validate embedded JSON for kind: 6 reposts
    if (ev.kind === 6 && !(await validateRepostPayload(ev, nowSec, myPubkey, prefetchedWot))) {
      rejectedCount++;
      peerPenalty += 3;
      continue;
    }

    const powBits = countLeadingZeroBits(ev.id);
    const profile = await db.profiles.get(ev.pubkey);
    let isBot = isBotTaggedEvent(ev) || Boolean(profile?.bot);
    const isSelf = Boolean(myPubkey && ev.pubkey === myPubkey);
    let suspectedAutomated = false;
    let suppressReclassifiedBotGossip = false;

    // 7. Trust, Rate-Limit, PoW & Quarantine checks for remote events
    if (peerId !== 'local') {
      const trust = await assessPubkey(ev.pubkey, myPubkey, {
        skipBehavioral: true,
        prefetched: prefetchedWot,
      });

      if (trust.isQuarantined) {
        rememberId(ev.id);
        rejectedCount++;
        continue;
      }

      if (trust.reclassifiedAsBot) {
        isBot = true;
        suppressReclassifiedBotGossip = trust.hop !== 1 && trust.hop !== 0;
      }

      const isDirectFollow = trust.hop === 1 || trust.hop === 0;
      const isVouchedBot =
        isBot &&
        Boolean(trust.verifiedOperator) &&
        Boolean(myPubkey && (await db.follows.get(`${myPubkey}:${trust.verifiedOperator}`)));

      if (!(await passesRateLimit(ev, isBot, isDirectFollow, nowSec))) {
        rejectedCount++;
        continue;
      }

      if (ev.kind === 1985) {
        const isSubscribedMod = Boolean(await db.mod_packs.get(ev.pubkey));
        if (!isSubscribedMod) {
          rejectedCount++;
          continue;
        }
      } else if (ev.kind === 1984) {
        if (trust.hop === null) {
          rejectedCount++;
          continue;
        }
      } else if (ev.kind === 3 || ev.kind === 10002) {
        if (!isSelf && trust.hop !== 1) {
          rejectedCount++;
          continue;
        }
      } else if (ev.kind === 1 || ev.kind === 6 || ev.kind === 0) {
        const isRelayBotChannel =
          peerId === 'nostr-relay-bots' || peerId === 'nostr-relay-stream';
        if (
          isBot &&
          !isDirectFollow &&
          !isVouchedBot &&
          !settings.enableBotDiscovery &&
          (ev.kind !== 0 || !isRelayBotChannel)
        ) {
          rejectedCount++;
          continue;
        }

        if (settings.requirePowForUnknown && trust.hop === null && !isVouchedBot) {
          const requiredBits = isBot ? settings.botPowBits : settings.humanPowBits;
          if (powBits < requiredBits) {
            rejectedCount++;
            continue;
          }
        }
      }
    }

    const replyTag = ev.kind === 1 ? ev.tags.find((t) => t[0] === 'e' && t[1]) : undefined;
    const repostTag = ev.kind === 6 ? ev.tags.find((t) => t[0] === 'e' && t[1]) : undefined;

    const stored: StoredEvent = {
      ...ev,
      received_at: nowSec,
      is_bot: isBot,
      pow_bits: powBits,
      reply_to: replyTag?.[1],
      repost_of: repostTag?.[1],
    };

    const inserted = await putEventWithReplaceableRules(stored);
    rememberId(ev.id);
    if (inserted) {
      await indexSideEffects(ev, myPubkey);
      if (ev.kind === 3 && peerId !== 'local' && myPubkey && ev.pubkey === myPubkey) {
        prefetchedWot = await loadPrefetchedWotContext(myPubkey);
      }

      // Evaluate passive behavioral heuristics once post-insert so an incoming
      // post that crosses the 24/7 cadence or sub-human reply threshold is gated immediately.
      if (peerId !== 'local' && !isBot && !isSelf && ev.kind === 1) {
        const behavioral = await detectBehavioralAutomation(ev.pubkey, nowSec);
        suspectedAutomated = behavioral.suspectedAutomated;
      }

      // Never gossip private kind: 10000/30078 self events, consensus-reclassified unlabeled bots,
      // or behaviorally flagged non-declared-bot non-self events back out to public shards
      const suppressGossip =
        suppressReclassifiedBotGossip || (suspectedAutomated && !isBot && !isSelf);
      if (!isPrivateSelfEventKind(ev.kind) && !suppressGossip) {
        accepted.push(ev);
      }
    }
  }

  return { accepted, rejectedCount, peerPenalty };
}

self.onmessage = async (msg: MessageEvent<WorkerRequest>) => {
  const req = msg.data;

  if (req.type === 'RESET_WORKER_SESSION') {
    seenIds.clear();
    const res: WorkerResponse = {
      type: 'RESET_RESULT',
      requestId: req.requestId,
    };
    self.postMessage(res);
    return;
  }

  if (req.type === 'INGEST_EVENTS') {
    const { accepted, rejectedCount, peerPenalty } = await handleIngest(
      req.events,
      req.peerId,
      req.myPubkey
    );
    const res: WorkerResponse = {
      type: 'INGEST_RESULT',
      requestId: req.requestId,
      accepted,
      rejectedCount,
      peerPenalty,
      peerId: req.peerId,
    };
    self.postMessage(res);
    return;
  }

  if (req.type === 'SYNC_ENCRYPTED_MUTE_LIST') {
    let sk: Uint8Array | null = null;
    try {
      const entries = await db.blacklist.toArray();
      const privateTags: string[][] = entries.map((e) => {
        if (e.type === 'pubkey') return ['p', e.key];
        if (e.type === 'event') return ['e', e.key];
        return ['word', e.key];
      });

      sk = await decryptLocalSecretKeyBytes();
      const convKey = nip44.v2.utils.getConversationKey(sk, req.myPubkey);
      const encryptedContent = nip44.v2.encrypt(JSON.stringify(privateTags), convKey);

      const signed = finalizeEvent(
        {
          kind: 10000,
          created_at: Math.floor(Date.now() / 1000),
          tags: [], // Strictly empty outer tags so mute list remains private
          content: encryptedContent,
        },
        sk
      ) as NostrEvent;

      await handleIngest([signed], 'local', req.myPubkey);
      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        event: signed,
      };
      self.postMessage(res);
    } catch (err) {
      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        error: err instanceof Error ? err.message : 'Failed to encrypt mute list',
      };
      self.postMessage(res);
    } finally {
      if (sk) sk.fill(0);
    }
    return;
  }

  if (req.type === 'SYNC_ENCRYPTED_PREFS') {
    let sk: Uint8Array | null = null;
    try {
      const createdAt = Math.floor(Date.now() / 1000);
      const payload = await buildEncryptedPrefsPayload(createdAt);

      sk = await decryptLocalSecretKeyBytes();
      const convKey = nip44.v2.utils.getConversationKey(sk, req.myPubkey);
      const encryptedContent = nip44.v2.encrypt(JSON.stringify(payload), convKey);

      const signed = finalizeEvent(
        {
          kind: 30078,
          created_at: createdAt,
          tags: [['d', ENCRYPTED_PREFS_D_TAG]],
          content: encryptedContent,
        },
        sk
      ) as NostrEvent;

      await handleIngest([signed], 'local', req.myPubkey);
      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        event: signed,
      };
      self.postMessage(res);
    } catch (err) {
      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        error: err instanceof Error ? err.message : 'Failed to encrypt preferences',
      };
      self.postMessage(res);
    } finally {
      if (sk) sk.fill(0);
    }
    return;
  }

  if (req.type === 'MINE_POW') {
    try {
      const mined = mineNip13Nonce(req.unsigned, req.targetBits);
      const res: WorkerResponse = {
        type: 'POW_RESULT',
        requestId: req.requestId,
        tags: mined.tags,
        id: mined.id,
        bits: mined.bits,
      };
      self.postMessage(res);
    } catch (err) {
      const res: WorkerResponse = {
        type: 'POW_RESULT',
        requestId: req.requestId,
        tags: req.unsigned.tags,
        id: '',
        bits: 0,
        error: err instanceof Error ? err.message : 'PoW mining failed',
      };
      self.postMessage(res);
    }
    return;
  }

  if (req.type === 'SIGN_EVENT') {
    if (req.template.kind === 1) {
      const check = sanitizePostText(req.template.content);
      if (!check.ok || !check.normalized) {
        const res: WorkerResponse = {
          type: 'SIGN_RESULT',
          requestId: req.requestId,
          error: check.reason ?? 'Sanitizer rejected post',
        };
        self.postMessage(res);
        return;
      }
      req.template.content = check.normalized;
    }

    let sk: Uint8Array | null = null;
    try {
      sk = await decryptLocalSecretKeyBytes();
      const pubkey = getPublicKey(sk);

      let tags = req.template.tags;
      if (req.minePowBits && req.minePowBits > 0) {
        const mined = mineNip13Nonce(
          {
            pubkey,
            created_at: req.template.created_at,
            kind: req.template.kind,
            tags,
            content: req.template.content,
          },
          req.minePowBits
        );
        tags = mined.tags;
      }

      const signed = finalizeEvent({ ...req.template, tags }, sk) as NostrEvent;
      await handleIngest([signed], 'local', req.myPubkey ?? pubkey);

      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        event: signed,
      };
      self.postMessage(res);
    } catch (err) {
      const res: WorkerResponse = {
        type: 'SIGN_RESULT',
        requestId: req.requestId,
        error: err instanceof Error ? err.message : 'Failed to sign event',
      };
      self.postMessage(res);
    } finally {
      if (sk) sk.fill(0);
    }
  }
};
