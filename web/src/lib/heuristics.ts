import { db, getSettings } from './db';

export interface TrustAssessment {
  hop: 0 | 1 | 2 | null;
  pathCount: number;
  isQuarantined: boolean;
  quarantineReason?: string;
  suspectedAutomated: boolean;
  automationReason?: string;
  verifiedOperator?: string;
}

/**
 * Evaluates a pubkey's Multi-Path Web of Trust score, WoT report consensus,
 * subscribed NIP-32 mod pack labels, two-way operator claim, and velocity heuristics.
 */
export async function assessPubkey(
  targetPubkey: string,
  myPubkey?: string
): Promise<TrustAssessment> {
  if (myPubkey && targetPubkey === myPubkey) {
    return { hop: 0, pathCount: 1, isQuarantined: false, suspectedAutomated: false };
  }

  const settings = await getSettings();

  // 1. Multi-path Web of Trust (1-hop & 2-hop)
  let hop: 0 | 1 | 2 | null = null;
  let pathCount = 0;
  const oneHopSet = new Set<string>();
  const twoHopSet = new Set<string>();

  if (myPubkey) {
    const myFollows = await db.follows.where('follower').equals(myPubkey).toArray();
    for (const f of myFollows) {
      oneHopSet.add(f.target);
      if (f.target === targetPubkey) {
        hop = 1;
        pathCount += 1;
      }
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

      // Gather 2-hop set for WoT report weighting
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

  // 2. Two-way operator claim verification for bots
  let verifiedOperator: string | undefined;
  const profile = await db.profiles.get(targetPubkey);
  if (profile?.bot && profile.operator) {
    const claimEdge = await db.follows.get(`${profile.operator}:${targetPubkey}`);
    if (claimEdge && claimEdge.marker === 'operator-of') {
      verifiedOperator = profile.operator;
    }
  }

  // 3. Subscribed NIP-32 Moderator Labels (kind: 1985)
  const modPacks = await db.mod_packs.toArray();
  const subscribedMods = new Set(modPacks.map((m) => m.pubkey));
  if (subscribedMods.size > 0) {
    const labels = await db.mod_labels
      .where('targetPubkey')
      .equals(targetPubkey)
      .filter((l) => subscribedMods.has(l.moderator))
      .toArray();

    if (labels.length > 0) {
      return {
        hop,
        pathCount,
        isQuarantined: true,
        quarantineReason: `Labeled "${labels[0].label}" by subscribed moderator`,
        suspectedAutomated: labels[0].label === 'unlabeled-bot',
        verifiedOperator,
      };
    }
  }

  // 4. WoT Consensus Reporting (kind: 1984)
  const reports = await db.reports.where('targetPubkey').equals(targetPubkey).toArray();
  const oneHopReporters = new Set<string>();
  const twoHopReporters = new Set<string>();

  for (const r of reports) {
    if (oneHopSet.has(r.reporter)) oneHopReporters.add(r.reporter);
    else if (twoHopSet.has(r.reporter)) twoHopReporters.add(r.reporter);
  }

  if (oneHopReporters.size >= settings.wotReportThreshold1Hop) {
    return {
      hop,
      pathCount,
      isQuarantined: true,
      quarantineReason: `Flagged by ${oneHopReporters.size} followed peers`,
      suspectedAutomated: reports.some((r) => r.category === 'unlabeled-bot'),
      verifiedOperator,
    };
  }

  if (twoHopReporters.size >= settings.wotReportThreshold2Hop) {
    return {
      hop,
      pathCount,
      isQuarantined: true,
      quarantineReason: `Flagged by ${twoHopReporters.size} 2-hop peers`,
      suspectedAutomated: reports.some((r) => r.category === 'unlabeled-bot'),
      verifiedOperator,
    };
  }

  // 5. Passive Velocity & Behavioral Heuristics (skip for declared bots)
  let suspectedAutomated = false;
  let automationReason: string | undefined;

  if (!profile?.bot) {
    const nowSec = Math.floor(Date.now() / 1000);
    const recent48h = await db.events
      .where('[pubkey+created_at]')
      .between([targetPubkey, nowSec - 48 * 3600], [targetPubkey, nowSec + 300])
      .filter((e) => e.kind === 1)
      .toArray();

    // Heuristic A: No-Sleep / 24/7 Cadence (>= 22 distinct hourly buckets in 48h)
    if (recent48h.length >= 22) {
      const hourBuckets = new Set(recent48h.map((e) => Math.floor(e.created_at / 3600) % 24));
      if (hourBuckets.size >= 22) {
        suspectedAutomated = true;
        automationReason = '24/7 no-sleep posting cadence detected';
      }
    }

    // Heuristic B: Sub-human reply latency (< 4s with > 150 chars, >= 3 occurrences)
    if (!suspectedAutomated) {
      const longReplies = recent48h.filter((e) => e.reply_to && e.content.length > 150);
      if (longReplies.length >= 3) {
        let fastCount = 0;
        for (const reply of longReplies) {
          if (!reply.reply_to) continue;
          const parent = await db.events.get(reply.reply_to);
          if (parent && reply.created_at - parent.created_at >= 0 && reply.created_at - parent.created_at <= 4) {
            fastCount++;
          }
        }
        if (fastCount >= 3) {
          suspectedAutomated = true;
          automationReason = 'Sub-human long-form reply latency detected';
        }
      }
    }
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
