import { db, getSettings } from './db';

export interface TrustAssessment {
  hop: 0 | 1 | 2 | null;
  pathCount: number;
  isQuarantined: boolean;
  quarantineReason?: string;
  reclassifiedAsBot?: boolean;
  suspectedAutomated: boolean;
  automationReason?: string;
  verifiedOperator?: string;
}

export function passesWotHopFilter(
  hop: 0 | 1 | 2 | null,
  pathCount: number,
  strictMultiPathWot = false
): boolean {
  if (hop === 0 || hop === 1) return true;
  if (hop === 2) return !strictMultiPathWot || pathCount >= 2;
  return false;
}

export interface BehavioralAssessment {
  suspectedAutomated: boolean;
  automationReason?: string;
}

export interface PrefetchedWotContext {
  oneHopSet: Set<string>;
  twoHopSet: Set<string>;
  subscribedMods: Set<string>;
}

export interface AssessPubkeyOptions {
  skipBehavioral?: boolean;
  prefetched?: PrefetchedWotContext;
}

export interface BehavioralPostSample {
  created_at: number;
  content: string;
  reply_to?: string;
}

/**
 * Evaluates passive behavioral heuristics on recent 48h kind: 1 posts:
 * - Heuristic A: 24/7 no-sleep cadence (>= 22 distinct hourly buckets in 48h)
 * - Heuristic B: Sub-human long reply latency (0..4s with > 150 chars, >= 3 times)
 */
export function evaluateBehavioralAutomation(
  recent48h: BehavioralPostSample[],
  parentCreatedAtById: ReadonlyMap<string, number>
): BehavioralAssessment {
  // Heuristic A: No-Sleep / 24/7 Cadence (>= 22 distinct hourly buckets in 48h)
  if (recent48h.length >= 22) {
    const hourBuckets = new Set(recent48h.map((e) => Math.floor(e.created_at / 3600) % 24));
    if (hourBuckets.size >= 22) {
      return {
        suspectedAutomated: true,
        automationReason: '24/7 no-sleep posting cadence detected',
      };
    }
  }

  // Heuristic B: Sub-human reply latency (<= 4s with > 150 chars, >= 3 occurrences)
  const longReplies = recent48h.filter((e) => e.reply_to && e.content.length > 150);
  if (longReplies.length >= 3) {
    let fastCount = 0;
    for (const reply of longReplies) {
      if (!reply.reply_to) continue;
      const parentCreatedAt = parentCreatedAtById.get(reply.reply_to);
      if (
        parentCreatedAt !== undefined &&
        reply.created_at - parentCreatedAt >= 0 &&
        reply.created_at - parentCreatedAt <= 4
      ) {
        fastCount++;
      }
    }
    if (fastCount >= 3) {
      return {
        suspectedAutomated: true,
        automationReason: 'Sub-human long-form reply latency detected',
      };
    }
  }

  return { suspectedAutomated: false };
}

/**
 * Queries IndexedDB for a pubkey's last 48h kind: 1 posts and evaluates
 * passive behavioral automation heuristics.
 */
export async function detectBehavioralAutomation(
  targetPubkey: string,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<BehavioralAssessment> {
  const recent48h = await db.events
    .where('[pubkey+created_at]')
    .between([targetPubkey, nowSec - 48 * 3600], [targetPubkey, nowSec + 300])
    .filter((e) => e.kind === 1)
    .toArray();

  const parentCreatedAtById = new Map<string, number>();
  const hourBuckets =
    recent48h.length >= 22
      ? new Set(recent48h.map((e) => Math.floor(e.created_at / 3600) % 24))
      : null;

  if (!hourBuckets || hourBuckets.size < 22) {
    const parentIds = Array.from(
      new Set(
        recent48h
          .filter((e) => e.reply_to && e.content.length > 150)
          .map((e) => e.reply_to as string)
      )
    );
    if (parentIds.length > 0 && recent48h.filter((e) => e.reply_to && e.content.length > 150).length >= 3) {
      const parents = await db.events.bulkGet(parentIds);
      for (const parent of parents) {
        if (parent) parentCreatedAtById.set(parent.id, parent.created_at);
      }
    }
  }

  return evaluateBehavioralAutomation(recent48h, parentCreatedAtById);
}

export async function loadPrefetchedWotContext(
  myPubkey?: string
): Promise<PrefetchedWotContext> {
  const oneHopSet = new Set<string>();
  const twoHopSet = new Set<string>();

  if (myPubkey) {
    const myFollows = await db.follows.where('follower').equals(myPubkey).toArray();
    for (const f of myFollows) {
      oneHopSet.add(f.target);
    }

    if (oneHopSet.size > 0) {
      const allTwoHop = await db.follows
        .where('follower')
        .anyOf(Array.from(oneHopSet))
        .toArray();
      for (const e of allTwoHop) {
        if (!oneHopSet.has(e.target) && e.target !== myPubkey) {
          twoHopSet.add(e.target);
        }
      }
    }
  }

  const modPacks = await db.mod_packs.toArray();
  const subscribedMods = new Set(modPacks.map((m) => m.pubkey));
  return { oneHopSet, twoHopSet, subscribedMods };
}

/**
 * Evaluates a pubkey's Multi-Path Web of Trust score, WoT report consensus,
 * subscribed NIP-32 mod pack labels, two-way operator claim, and velocity heuristics.
 */
export async function assessPubkey(
  targetPubkey: string,
  myPubkey?: string,
  options?: AssessPubkeyOptions
): Promise<TrustAssessment> {
  if (myPubkey && targetPubkey === myPubkey) {
    return { hop: 0, pathCount: 1, isQuarantined: false, suspectedAutomated: false };
  }

  const settings = await getSettings();

  // 1. Multi-path Web of Trust (1-hop & 2-hop)
  let hop: 0 | 1 | 2 | null = null;
  let pathCount = 0;
  const prefetched = options?.prefetched;
  const oneHopSet = prefetched?.oneHopSet ?? new Set<string>();
  const twoHopSet = prefetched?.twoHopSet ?? new Set<string>();

  if (myPubkey) {
    if (!prefetched) {
      const myFollows = await db.follows.where('follower').equals(myPubkey).toArray();
      for (const f of myFollows) {
        oneHopSet.add(f.target);
      }
    }

    if (oneHopSet.has(targetPubkey)) {
      hop = 1;
      pathCount += 1;
    }

    if (oneHopSet.size > 0) {
      const secondHopEdges = await db.follows
        .where('target')
        .equals(targetPubkey)
        .filter((e) => oneHopSet.has(e.follower))
        .toArray();

      if (secondHopEdges.length > 0) {
        if (hop === null) hop = 2;
        pathCount += secondHopEdges.length;
      }

      if (!prefetched) {
        const allTwoHop = await db.follows
          .where('follower')
          .anyOf(Array.from(oneHopSet))
          .toArray();
        for (const e of allTwoHop) {
          if (!oneHopSet.has(e.target) && e.target !== myPubkey) {
            twoHopSet.add(e.target);
          }
        }
      }
    }
  }

  // 2. Two-way operator claim verification for bots
  let verifiedOperator: string | undefined;
  const profile = await db.profiles.get(targetPubkey);
  if (profile?.bot && profile.operator) {
    const claimEdge = await db.follows.get(`${profile.operator}:${targetPubkey}`);
    if (claimEdge && claimEdge.marker === 'operator-of') {
      verifiedOperator = profile.operator;
    }
  }

  // 3. Subscribed NIP-32 Moderator Labels (kind: 1985, pubkey-level)
  const subscribedMods =
    prefetched?.subscribedMods ?? new Set((await db.mod_packs.toArray()).map((m) => m.pubkey));
  if (subscribedMods.size > 0) {
    const labels = await db.mod_labels
      .where('targetPubkey')
      .equals(targetPubkey)
      .filter((l) => subscribedMods.has(l.moderator) && !l.targetEventId)
      .toArray();

    if (labels.length > 0) {
      const onlyUnlabeledBot = labels.every((l) => l.label === 'unlabeled-bot');
      if (onlyUnlabeledBot) {
        return {
          hop,
          pathCount,
          isQuarantined: false,
          reclassifiedAsBot: true,
          suspectedAutomated: true,
          automationReason: 'Labeled "unlabeled-bot" by subscribed moderator',
          verifiedOperator,
        };
      }
      const nonBotLabel = labels.find((l) => l.label !== 'unlabeled-bot') ?? labels[0];
      return {
        hop,
        pathCount,
        isQuarantined: true,
        quarantineReason: `Labeled "${nonBotLabel.label}" by subscribed moderator`,
        suspectedAutomated: labels.some((l) => l.label === 'unlabeled-bot'),
        verifiedOperator,
      };
    }
  }

  // 4. WoT Consensus Reporting (kind: 1984)
  const reports = await db.reports.where('targetPubkey').equals(targetPubkey).toArray();
  const oneHopReporters = new Set<string>();
  const twoHopReporters = new Set<string>();
  const countedReports: typeof reports = [];

  for (const r of reports) {
    if (oneHopSet.has(r.reporter)) {
      oneHopReporters.add(r.reporter);
      countedReports.push(r);
    } else if (twoHopSet.has(r.reporter)) {
      twoHopReporters.add(r.reporter);
      countedReports.push(r);
    }
  }

  if (
    oneHopReporters.size >= settings.wotReportThreshold1Hop ||
    twoHopReporters.size >= settings.wotReportThreshold2Hop
  ) {
    const onlyUnlabeledBot = countedReports.every((r) => r.category === 'unlabeled-bot');
    const reason =
      oneHopReporters.size >= settings.wotReportThreshold1Hop
        ? `Flagged by ${oneHopReporters.size} followed peers`
        : `Flagged by ${twoHopReporters.size} 2-hop peers`;

    if (onlyUnlabeledBot) {
      return {
        hop,
        pathCount,
        isQuarantined: false,
        reclassifiedAsBot: true,
        suspectedAutomated: true,
        automationReason: `${reason} (unlabeled-bot)`,
        verifiedOperator,
      };
    }
    return {
      hop,
      pathCount,
      isQuarantined: true,
      quarantineReason: reason,
      suspectedAutomated: countedReports.some((r) => r.category === 'unlabeled-bot'),
      verifiedOperator,
    };
  }

  // 5. Passive Velocity & Behavioral Heuristics (skip for declared bots)
  let suspectedAutomated = false;
  let automationReason: string | undefined;

  if (!options?.skipBehavioral && !profile?.bot) {
    const behavioral = await detectBehavioralAutomation(targetPubkey);
    suspectedAutomated = behavioral.suspectedAutomated;
    automationReason = behavioral.automationReason;
  }

  return {
    hop,
    pathCount,
    isQuarantined: false,
    suspectedAutomated,
    automationReason,
    verifiedOperator,
  };
}

/**
 * Evaluates event-level quarantine via subscribed NIP-32 labels (`e` tag)
 * or WoT NIP-56 consensus reports targeting a specific `eventId`.
 */
export async function assessEventQuarantine(
  eventId: string,
  myPubkey?: string,
  prefetched?: PrefetchedWotContext
): Promise<boolean> {
  const settings = await getSettings();
  const ctx = prefetched ?? (await loadPrefetchedWotContext(myPubkey));

  if (ctx.subscribedMods.size > 0) {
    const labels = await db.mod_labels
      .where('targetEventId')
      .equals(eventId)
      .filter((l) => ctx.subscribedMods.has(l.moderator) && l.label !== 'unlabeled-bot')
      .toArray();
    if (labels.length > 0) return true;
  }

  const reports = await db.reports
    .where('targetEventId')
    .equals(eventId)
    .filter((r) => r.category !== 'unlabeled-bot')
    .toArray();
  if (reports.length === 0) return false;

  const oneHop = new Set<string>();
  const twoHop = new Set<string>();
  for (const r of reports) {
    if (ctx.oneHopSet.has(r.reporter)) oneHop.add(r.reporter);
    else if (ctx.twoHopSet.has(r.reporter)) twoHop.add(r.reporter);
  }
  return (
    oneHop.size >= settings.wotReportThreshold1Hop ||
    twoHop.size >= settings.wotReportThreshold2Hop
  );
}
