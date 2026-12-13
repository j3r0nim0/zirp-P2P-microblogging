import { UserMinus, UserPlus } from 'lucide-react';
import { Avatar } from './Avatar';
import { formatHandle, shortKey } from '../lib/handles';
import type { ActiveIdentity } from '../lib/keystore';
import { mesh } from '../lib/mesh';
import type { ProfileMetadata } from '../types/nostr';

interface BotsTabProps {
  bots: ProfileMetadata[];
  followedSet: Set<string>;
  identity: ActiveIdentity | null;
}

export function BotsTab({ bots, followedSet, identity }: BotsTabProps) {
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
                    </div>
                    {bot.about && (
                      <p className="mt-1 text-xs text-zinc-400">{bot.about}</p>
                    )}
                  </div>
                </div>

                {identity && (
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
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
