import { useLiveQuery } from 'dexie-react-hooks';
import { ShieldCheck, UserMinus, UserPlus } from 'lucide-react';
import { Avatar } from './Avatar';
import { db } from '../lib/db';
import { formatHandle, shortKey } from '../lib/handles';
import type { ActiveIdentity } from '../lib/keystore';
import { mesh } from '../lib/mesh';
import type { ProfileMetadata } from '../types/nostr';

interface BotsTabProps {
  bots: ProfileMetadata[];
  followedSet: Set<string>;
  identity: ActiveIdentity | null;
  profilesMap: Map<string, ProfileMetadata>;
}

export function BotsTab({ bots, followedSet, identity, profilesMap }: BotsTabProps) {
  const operatorClaims = useLiveQuery(
    () => db.follows.where('marker').equals('operator-of').toArray(),
    [],
    []
  );
  const claimIds = new Set(operatorClaims.map((e) => `${e.follower}:${e.target}`));

  return (
    <div className="p-4">
      <div className="mb-4 rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5 text-xs text-zinc-400">
        <p className="font-medium text-zinc-200">Opt-In Bot &amp; Seed-Peer Directory</p>
        <p className="mt-1">
          Bots are hidden from your Home timeline by default. Follow a bot here to receive its
          posts—every followed headless bot also acts as a 24/7 mesh seed peer.
        </p>
      </div>

      {bots.length === 0 ? (
        <div className="py-10 text-center text-sm text-zinc-500">
          No bots discovered yet. Bots connected to your mesh shard or followed by your 1-hop
          peers will appear here automatically.
        </div>
      ) : (
        <ul className="divide-y divide-zinc-800/70 rounded-xl border border-zinc-800/80">
          {bots.map((bot) => {
            const isFollowing = followedSet.has(bot.pubkey);
            const isVerified = Boolean(
              bot.operator && claimIds.has(`${bot.operator}:${bot.pubkey}`)
            );
            const isClaimedByMe = Boolean(
              identity && claimIds.has(`${identity.pubkey}:${bot.pubkey}`)
            );
            const pointsToMe = Boolean(identity && bot.operator === identity.pubkey);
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
                  <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
                    <button
                      type="button"
                      onClick={() => mesh.toggleFollow(bot.pubkey, identity)}
                      className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-3 py-1 text-xs font-medium transition ${
                        isFollowing
                          ? 'border-zinc-700 bg-zinc-900 text-zinc-300 hover:border-rose-500/50 hover:text-rose-300'
                          : 'border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20'
                      }`}
                    >
                      {isFollowing ? <UserMinus className="h-3.5 w-3.5" /> : <UserPlus className="h-3.5 w-3.5" />}
                      {isFollowing ? 'Unfollow' : 'Follow Bot'}
                    </button>

                    <button
                      type="button"
                      onClick={() => mesh.setBotOperatorClaim(bot.pubkey, !isClaimedByMe, identity)}
                      className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-medium transition ${
                        isClaimedByMe
                          ? 'border-zinc-700 bg-zinc-900 text-zinc-300 hover:border-rose-500/50 hover:text-rose-300'
                          : pointsToMe
                            ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                            : 'border-zinc-700/80 bg-zinc-900/60 text-zinc-400 hover:border-zinc-600 hover:text-zinc-200'
                      }`}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {isClaimedByMe ? 'Unclaim' : pointsToMe ? 'Confirm Claim' : 'Claim Bot'}
                    </button>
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
