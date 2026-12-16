import { useEffect, useRef, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import {
  AlertTriangle,
  Ban,
  Bot,
  Flag,
  MessageSquare,
  Repeat2,
  ShieldCheck,
  UserMinus,
  UserPlus,
} from 'lucide-react';
import { db, getSettings } from '../lib/db';
import { Avatar } from './Avatar';
import { formatHandle, shortKey } from '../lib/handles';
import {
  assessEventQuarantine,
  assessPubkey,
  loadPrefetchedWotContext,
  passesWotHopFilter,
  type TrustAssessment,
} from '../lib/heuristics';
import type { ActiveIdentity } from '../lib/keystore';
import { mesh } from '../lib/mesh';
import { addToLocalBlacklist, isEventMuted, muteAllBotsByOperator } from '../lib/moderation';
import { countLeadingZeroBits } from '../lib/pow';
import { WELCOME_BOT_PUBKEY } from '../lib/welcomeBot';
import type { NostrEvent, ProfileMetadata, ReportCategory, StoredEvent } from '../types/nostr';

interface PostCardProps {
  post: StoredEvent;
  identity: ActiveIdentity | null;
  profile?: ProfileMetadata;
  isFollowing: boolean;
  followedSet?: Set<string>;
  profilesMap: Map<string, ProfileMetadata>;
}

function formatTime(unixSec: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
  return new Date(unixSec * 1000).toLocaleDateString();
}

export function PostCard({
  post,
  identity,
  profile,
  isFollowing,
  followedSet,
  profilesMap,
}: PostCardProps) {
  const isRepost = post.kind === 6;
  let embeddedRepost: StoredEvent | null = null;
  if (isRepost && post.content) {
    try {
      const parsed = JSON.parse(post.content) as NostrEvent;
      if (parsed && parsed.kind === 1 && typeof parsed.id === 'string' && typeof parsed.pubkey === 'string') {
        const embProf = profilesMap.get(parsed.pubkey);
        const embIsBot = Boolean(
          parsed.tags?.some((t) => t[0] === 'bot' && t[1] === 'true') || embProf?.bot
        );
        embeddedRepost = {
          ...parsed,
          received_at: post.received_at,
          is_bot: embIsBot,
          pow_bits: countLeadingZeroBits(parsed.id),
        };
      }
    } catch {
      embeddedRepost = null;
    }
  }
  const displayPost = embeddedRepost ?? post;
  const displayProfile = isRepost && embeddedRepost ? profilesMap.get(displayPost.pubkey) : profile;
  const displayIsFollowing =
    isRepost && embeddedRepost && followedSet ? followedSet.has(displayPost.pubkey) : isFollowing;
  const [showReplies, setShowReplies] = useState(false);
  const [replyDraft, setReplyDraft] = useState('');
  const [replying, setReplying] = useState(false);
  const [replyError, setReplyError] = useState<string | null>(null);
  const [showReportMenu, setShowReportMenu] = useState(false);
  const [reposted, setReposted] = useState(false);
  const [trust, setTrust] = useState<TrustAssessment | null>(null);
  const [expandedSuspect, setExpandedSuspect] = useState(false);
  const [flaggedHidden, setFlaggedHidden] = useState(false);
  const [mutedHidden, setMutedHidden] = useState(false);
  const reportMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!showReportMenu) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setShowReportMenu(false);
    }
    function onMouseDown(e: MouseEvent) {
      if (reportMenuRef.current && !reportMenuRef.current.contains(e.target as Node)) {
        setShowReportMenu(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('mousedown', onMouseDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('mousedown', onMouseDown);
    };
  }, [showReportMenu]);

  const isMe = identity?.pubkey === displayPost.pubkey;
  const isLocalGuide = displayPost.pubkey === WELCOME_BOT_PUBKEY;
  const existingSelfRepost = useLiveQuery(
    () =>
      identity && !isMe
        ? db.events
            .where('repost_of')
            .equals(displayPost.id)
            .filter((e) => e.kind === 6 && e.pubkey === identity.pubkey)
            .first()
        : undefined,
    [displayPost.id, identity?.pubkey, isMe],
    undefined
  );
  const hasReposted = reposted || Boolean(existingSelfRepost);

  const replies = useLiveQuery(
    async () => {
      const [rawReplies, settings, blacklist, myFollows, twoHop, prefetched] = await Promise.all([
        db.events.where('reply_to').equals(displayPost.id).sortBy('created_at'),
        getSettings(),
        db.blacklist.toArray(),
        identity?.pubkey ? db.follows.where('follower').equals(identity.pubkey).toArray() : [],
        db.follows.where('hop').equals(2).toArray(),
        loadPrefetchedWotContext(identity?.pubkey),
      ]);

      const oneHopSet = new Set(myFollows.map((f) => f.target));
      const twoHopSet = new Set(twoHop.map((f) => f.target));
      const visible: StoredEvent[] = [];

      for (const reply of rawReplies) {
        if (isEventMuted(reply, blacklist)) continue;
        const isSelf = reply.pubkey === identity?.pubkey;
        const isFollowed = isSelf || oneHopSet.has(reply.pubkey);
        if (!isFollowed && !twoHopSet.has(reply.pubkey)) continue;
        const assessment = await assessPubkey(reply.pubkey, identity?.pubkey, { prefetched });
        if (assessment.isQuarantined) continue;
        if (!passesWotHopFilter(assessment.hop, assessment.pathCount, settings.strictMultiPathWot)) {
          continue;
        }
        if ((reply.is_bot || assessment.reclassifiedAsBot) && settings.hideUnfollowedBots && !isFollowed) {
          continue;
        }
        if (await assessEventQuarantine(reply.id, identity?.pubkey, prefetched)) continue;
        visible.push(reply);
      }
      return visible;
    },
    [displayPost.id, identity?.pubkey],
    []
  );

  useEffect(() => {
    let active = true;
    assessPubkey(displayPost.pubkey, identity?.pubkey).then((res) => {
      if (active) setTrust(res);
    });
    return () => {
      active = false;
    };
  }, [displayPost.pubkey, identity?.pubkey]);

  if ((isRepost && !embeddedRepost) || trust?.isQuarantined) {
    return null;
  }

  const authorLabel = formatHandle(displayProfile?.name, displayPost.pubkey);
  const operatorProfile = trust?.verifiedOperator
    ? profilesMap.get(trust.verifiedOperator)
    : undefined;

  async function handleReply(e: React.FormEvent) {
    e.preventDefault();
    if (!identity || !replyDraft.trim() || replying) return;
    setReplyError(null);
    setReplying(true);
    try {
      await mesh.publishPost(replyDraft, identity, { id: displayPost.id, pubkey: displayPost.pubkey });
      setReplyDraft('');
      setShowReplies(true);
    } catch (err) {
      setReplyError(err instanceof Error ? err.message : 'Reply failed');
    } finally {
      setReplying(false);
    }
  }

  async function handleRepost() {
    if (!identity || isMe || hasReposted) return;
    await mesh.publishRepost(displayPost, identity);
    setReposted(true);
  }

  async function handleToggleFollow() {
    if (!identity || isMe) return;
    await mesh.toggleFollow(displayPost.pubkey, identity);
  }

  async function handleMuteAuthor() {
    if (!identity || isMe) return;
    await addToLocalBlacklist(displayPost.pubkey, 'pubkey');
    await mesh.syncMuteList(identity);
    setMutedHidden(true);
  }

  async function handleMuteOperatorBots() {
    if (!identity || !trust?.verifiedOperator) return;
    await muteAllBotsByOperator(trust.verifiedOperator);
    await mesh.syncMuteList(identity);
  }

  async function handleReport(category: ReportCategory) {
    if (!identity || isMe) return;
    await mesh.publishReport(displayPost.pubkey, category, identity, displayPost.id);
    await addToLocalBlacklist(displayPost.pubkey, 'pubkey');
    await mesh.syncMuteList(identity);
    setShowReportMenu(false);
    setFlaggedHidden(true);
  }

  if (flaggedHidden || mutedHidden) {
    return (
      <li className="px-4 py-3 text-xs text-zinc-500">
        {flaggedHidden
          ? 'Flagged & hidden. Posts from this account are now muted locally.'
          : 'Muted. Posts from this account are now hidden locally.'}
      </li>
    );
  }

  const isSuspected = Boolean(trust?.suspectedAutomated && !expandedSuspect);
  const isEffectiveBot = Boolean(
    displayPost.is_bot || displayProfile?.bot || trust?.reclassifiedAsBot
  );

  return (
    <li className="px-4 py-3.5 transition-colors hover:bg-zinc-900/40">
      {isRepost && (
        <div className="mb-1.5 flex items-center gap-1.5 pl-12 text-[11px] text-emerald-400/90">
          <Repeat2 className="h-3 w-3 shrink-0" />
          <span className="truncate">
            Reposted by @{formatHandle(profile?.name, post.pubkey)} · {formatTime(post.created_at)}
          </span>
        </div>
      )}
      <div className="flex items-start gap-3">
        <Avatar
          pubkey={displayPost.pubkey}
          name={displayProfile?.name}
          isBot={isEffectiveBot}
          size="md"
        />

        <div className="min-w-0 flex-1">
          {/* Header */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="max-w-[12rem] truncate font-semibold text-zinc-100">{authorLabel}</span>
          <span className="font-mono text-[11px] text-zinc-500">{shortKey(displayPost.pubkey)}</span>

          {isMe && (
            <span className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-medium text-sky-300">
              YOU
            </span>
          )}

          {isEffectiveBot && (
            <span className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
              <Bot className="h-3 w-3" />
              BOT
            </span>
          )}

          {trust?.verifiedOperator && (
            <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
              <ShieldCheck className="h-3 w-3" />
              Operated by @{formatHandle(operatorProfile?.name, trust.verifiedOperator)}
            </span>
          )}

          {displayPost.pow_bits >= 16 && (
            <span
              title="Spam-protection Proof of Work"
              className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400"
            >
              PoW {displayPost.pow_bits}b
            </span>
          )}

          <span>·</span>
          <time dateTime={new Date(displayPost.created_at * 1000).toISOString()}>
            {formatTime(displayPost.created_at)}
          </time>
        </div>

        {!isMe && identity && (
          <button
            type="button"
            onClick={handleToggleFollow}
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] transition ${
              displayIsFollowing
                ? 'border-zinc-700 bg-zinc-900 text-zinc-300 hover:border-rose-500/50 hover:text-rose-300'
                : 'border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20'
            }`}
          >
            {displayIsFollowing ? <UserMinus className="h-3 w-3" /> : <UserPlus className="h-3 w-3" />}
            {displayIsFollowing ? 'Following' : 'Follow'}
          </button>
        )}
      </div>

      {/* Body or Automated Heuristic Collapse */}
      {isSuspected ? (
        <div className="mt-2 flex items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-300">
          <span className="flex min-w-0 items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">Automated activity suspected ({trust?.automationReason})</span>
          </span>
          <button
            type="button"
            onClick={() => setExpandedSuspect(true)}
            className="shrink-0 underline hover:text-amber-200"
          >
            Show anyway
          </button>
        </div>
      ) : (
        <p className="mt-1 whitespace-pre-wrap break-words text-[15px] leading-[1.45] text-zinc-100">
          {displayPost.content}
        </p>
      )}

      {/* Action Bar */}
      {!isLocalGuide && (
        <div className="mt-2 -ml-1.5 flex flex-wrap items-center gap-2 text-xs text-zinc-500">
          <button
            type="button"
            onClick={() => setShowReplies((v) => !v)}
            aria-expanded={showReplies}
            aria-label={`Replies (${replies.length})`}
            className="flex items-center gap-1 rounded-md px-2 py-1.5 hover:text-sky-400"
          >
            <MessageSquare className="h-3.5 w-3.5" />
            <span>{replies.length}</span>
          </button>

          {!isMe && identity && (
            <button
              type="button"
              onClick={handleRepost}
              disabled={hasReposted}
              className={`flex items-center gap-1 rounded-md px-2 py-1.5 transition ${
                hasReposted ? 'text-emerald-400' : 'hover:text-emerald-400'
              }`}
            >
              <Repeat2 className="h-3.5 w-3.5" />
              <span>{hasReposted ? 'Reposted' : 'Repost'}</span>
            </button>
          )}

          {!isMe && identity && (
            <>
              <div className="relative" ref={reportMenuRef}>
                <button
                  type="button"
                  onClick={() => setShowReportMenu((v) => !v)}
                  aria-expanded={showReportMenu}
                  aria-haspopup="menu"
                  className="flex items-center gap-1 rounded-md px-2 py-1.5 hover:text-amber-400"
                >
                  <Flag className="h-3.5 w-3.5" />
                  <span>Flag</span>
                </button>
                {showReportMenu && (
                  <div
                    role="menu"
                    className="absolute left-0 top-8 z-30 w-44 rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 shadow-xl"
                  >
                    {(['unlabeled-bot', 'spam', 'impersonation', 'illegal'] as ReportCategory[]).map(
                      (cat) => (
                        <button
                          key={cat}
                          type="button"
                          role="menuitem"
                          onClick={() => handleReport(cat)}
                          className="block w-full rounded px-2 py-1.5 text-left text-xs text-zinc-300 hover:bg-zinc-800"
                        >
                          Flag as {cat}
                        </button>
                      )
                    )}
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={handleMuteAuthor}
                className="flex items-center gap-1 rounded-md px-2 py-1.5 hover:text-rose-400"
                title="Mute user locally and stop relaying their events"
              >
              <Ban className="h-3.5 w-3.5" />
              <span>Mute</span>
            </button>

            {displayProfile?.bot && trust?.verifiedOperator && (
              <button
                type="button"
                onClick={handleMuteOperatorBots}
                className="rounded-md px-2 py-1.5 text-[11px] text-zinc-500 hover:text-rose-400"
              >
                Mute operator&apos;s bots
              </button>
            )}
          </>
        )}
        </div>
      )}

      {/* Inline Thread & Reply Composer */}
      {showReplies && (
        <div className="mt-3 border-l-2 border-zinc-800 pl-3">
          {replies.length > 0 && (
            <ul className="mb-2.5 space-y-2">
              {replies.map((reply) => {
                const rProf = profilesMap.get(reply.pubkey);
                return (
                  <li key={reply.id} className="rounded-lg bg-zinc-900/60 px-3 py-2">
                    <div className="flex items-center gap-1.5 text-[11px] text-zinc-400">
                      <Avatar
                        pubkey={reply.pubkey}
                        name={rProf?.name}
                        isBot={Boolean(reply.is_bot || rProf?.bot)}
                        size="xs"
                      />
                      <span className="truncate font-medium text-zinc-200">
                        {formatHandle(rProf?.name, reply.pubkey)}
                      </span>
                      <span>·</span>
                      <span>{formatTime(reply.created_at)}</span>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap break-words text-sm text-zinc-200">
                      {reply.content}
                    </p>
                  </li>
                );
              })}
            </ul>
          )}

          {identity && (
            <form onSubmit={handleReply} className="flex gap-2">
              <input
                type="text"
                value={replyDraft}
                onChange={(e) => setReplyDraft(e.target.value)}
                placeholder="Write a plain-text reply (zero links)…"
                className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={replying || !replyDraft.trim()}
                className="shrink-0 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-medium text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
              >
                {replying ? '…' : 'Reply'}
              </button>
            </form>
          )}
          {replyError && <p className="mt-1 text-xs text-rose-400">{replyError}</p>}
        </div>
      )}
        </div>
      </div>
    </li>
  );
}
