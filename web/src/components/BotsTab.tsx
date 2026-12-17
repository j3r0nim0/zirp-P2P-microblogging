import { useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { ShieldCheck, UserMinus, UserPlus } from 'lucide-react';
import { Avatar } from './Avatar';
import { db } from '../lib/db';
import { formatHandle, shortKey } from '../lib/handles';
import { assessPubkey, loadPrefetchedWotContext } from '../lib/heuristics';
import type { ActiveIdentity } from '../lib/keystore';
import { mesh } from '../lib/mesh';
import { WELCOME_BOT_PUBKEY } from '../lib/welcomeBot';
import type { ProfileMetadata } from '../types/nostr';

interface BotsTabProps {
  bots: ProfileMetadata[];
  followedSet: Set<string>;
  mutedPubkeys?: Set<string>;
  identity: ActiveIdentity | null;
  profilesMap: Map<string, ProfileMetadata>;
}

interface RankedBotEntry {
  bot: ProfileMetadata;
  tier: number;
  inWot: boolean;
}

export function BotsTab({
  bots,
  followedSet,
  mutedPubkeys,
  identity,
  profilesMap,
}: BotsTabProps) {
  const [onlyWot, setOnlyWot] = useState(false);

  const operatorClaims = useLiveQuery(
    () => db.follows.where('marker').equals('operator-of').toArray(),
    [],
    []
  );
  const claimIds = new Set(operatorClaims.map((e) => `${e.follower}:${e.target}`));

  const rankedBots = useLiveQuery(
    async (): Promise<RankedBotEntry[]> => {
      const [blacklist, prefetched] = await Promise.all([
        db.blacklist.toArray(),
        loadPrefetchedWotContext(identity?.pubkey),
      ]);
      const localMuted = new Set(blacklist.filter((b) => b.type === 'pubkey').map((b) => b.key));
      const entries: RankedBotEntry[] = [];

      for (const bot of bots) {
        if (mutedPubkeys?.has(bot.pubkey) || localMuted.has(bot.pubkey)) continue;
        const trust = await assessPubkey(bot.pubkey, identity?.pubkey, {
          skipBehavioral: true,
          prefetched,
        });
        if (trust.isQuarantined) continue;

        const isFollowed = followedSet.has(bot.pubkey);
        const isOwned = Boolean(identity && bot.operator === identity.pubkey);
        const verifiedOpFollowed = Boolean(
          trust.verifiedOperator &&
            (followedSet.has(trust.verifiedOperator) || trust.verifiedOperator === identity?.pubkey)
        );
        const inWot =
          isFollowed || isOwned || verifiedOpFollowed || trust.hop === 1 || trust.hop === 2;

        if (onlyWot && !inWot) continue;

        const tier = isFollowed || isOwned ? 0 : verifiedOpFollowed || trust.hop !== null ? 1 : 2;
        entries.push({ bot, tier, inWot });
      }

      entries.sort((a, b) => {
        if (a.tier !== b.tier) return a.tier - b.tier;
        return b.bot.updated_at - a.bot.updated_at;
      });
      return entries;
    },
    [bots, followedSet.size, mutedPubkeys?.size ?? 0, identity?.pubkey, onlyWot],
    []
  );

  return (
    <div className="p-4">
      <div className="mb-4 rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5 text-xs text-zinc-400">
        <p className="font-medium text-zinc-200">Opt-In Bot &amp; Seed-Peer Directory</p>
        <p className="mt-1">
          Bots are hidden from your Home timeline by default. Follow a bot here to receive its
          posts—every followed headless bot also acts as a 24/7 mesh seed peer. Bot operators: set{' '}
          <span className="font-mono text-zinc-300">SEED_BOT_OPERATOR=&lt;your_npub&gt;</span> on
          your seed node to unlock <span className="text-zinc-200">Confirm Claim</span>.
        </p>
        <label className="mt-2.5 flex cursor-pointer items-center justify-between gap-3 border-t border-zinc-800/80 pt-2.5 text-zinc-300">
          <span>Only show bots in my Web of Trust (1-hop / 2-hop / operator-vouched)</span>
          <input
            type="checkbox"
            checked={onlyWot}
            onChange={(e) => setOnlyWot(e.target.checked)}
            className="h-4 w-4 accent-sky-500"
          />
        </label>
      </div>

      {rankedBots.length === 0 ? (
        <div className="py-10 text-center text-sm text-zinc-500">
          No matching bots discovered yet. Bots connected to your mesh shard or followed by your
          1-hop peers will appear here automatically.
        </div>
      ) : (
        <ul className="divide-y divide-zinc-800/70 rounded-xl border border-zinc-800/80">
          {rankedBots.map(({ bot, inWot }) => {
            const isWelcomeBot = bot.pubkey === WELCOME_BOT_PUBKEY;
            const isFollowing = followedSet.has(bot.pubkey);
            const isVerified = Boolean(
              !isWelcomeBot && bot.operator && claimIds.has(`${bot.operator}:${bot.pubkey}`)
            );
            const isClaimedByMe = Boolean(
              !isWelcomeBot && identity && claimIds.has(`${identity.pubkey}:${bot.pubkey}`)
            );
            const pointsToMe = Boolean(
              !isWelcomeBot && identity && bot.operator === identity.pubkey
            );
            const operatorProfile = bot.operator ? profilesMap.get(bot.operator) : undefined;

            return (
              <li key={bot.pubkey} className="flex items-start justify-between gap-3 p-3.5">
                <div className="flex min-w-0 flex-1 items-start gap-3">
                  <Avatar pubkey={bot.pubkey} name={bot.name} isBot size="sm" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-semibold text-zinc-100">
                        {formatHandle(bot.name, bot.pubkey)}
                      </span>
                      <span className="font-mono text-xs text-zinc-500">{shortKey(bot.pubkey)}</span>

                      {isWelcomeBot && (
                        <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] font-medium text-zinc-300">
                          Built-in Guide
                        </span>
                      )}

                      {inWot && !isFollowing && !isWelcomeBot && (
                        <span className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-medium text-sky-300">
                          WoT Vouched
                        </span>
                      )}

                      {isVerified && bot.operator && (
                        <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                          <ShieldCheck className="h-3 w-3" />
                          Operated by @{formatHandle(operatorProfile?.name, bot.operator)}
                        </span>
                      )}

                      {isClaimedByMe && !isVerified && (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                          Claimed (set SEED_BOT_OPERATOR on bot to verify)
                        </span>
                      )}
                    </div>
                    {bot.about && (
                      <p className="mt-1 text-xs text-zinc-400">{bot.about}</p>
                    )}
                  </div>
                </div>

                {identity && (
                  <div className="flex shrink-0 flex-col items-stretch gap-1.5">
                    <button
                      type="button"
                      onClick={() => mesh.toggleFollow(bot.pubkey, identity)}
                      className={`inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-full border px-3 py-1 text-xs font-medium transition ${
                        isFollowing
                          ? 'border-zinc-700 bg-zinc-900 text-zinc-300 hover:border-rose-500/50 hover:text-rose-300'
                          : 'border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20'
                      }`}
                    >
                      {isFollowing ? <UserMinus className="h-3.5 w-3.5" /> : <UserPlus className="h-3.5 w-3.5" />}
                      {isFollowing ? 'Unfollow' : 'Follow Bot'}
                    </button>

                    {!isWelcomeBot && (pointsToMe || isClaimedByMe) && (
                      <button
                        type="button"
                        onClick={() => mesh.setBotOperatorClaim(bot.pubkey, !isClaimedByMe, identity)}
                        className={`inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-full border px-3 py-1 text-xs font-medium transition ${
                          isClaimedByMe
                            ? 'border-zinc-700 bg-zinc-900 text-zinc-300 hover:border-rose-500/50 hover:text-rose-300'
                            : 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                        }`}
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        {isClaimedByMe ? 'Unclaim' : 'Confirm Claim'}
                      </button>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
