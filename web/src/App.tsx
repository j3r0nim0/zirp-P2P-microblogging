import { useEffect, useMemo, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { nip19 } from 'nostr-tools';
import {
  Bot,
  Check,
  Copy,
  HelpCircle,
  KeyRound,
  Radio,
  Send,
  Shield,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react';
import { AboutFaqTab } from './components/AboutFaqTab';
import { BotsTab } from './components/BotsTab';
import { ModerationTab } from './components/ModerationTab';
import { PostCard } from './components/PostCard';
import { db, getSettings } from './lib/db';
import { formatHandle, shortKey } from './lib/handles';
import { assessPubkey } from './lib/heuristics';
import {
  exportLocalNsec,
  importLocalNsec,
  loadOrCreateIdentity,
  type ActiveIdentity,
} from './lib/keystore';
import { mesh } from './lib/mesh';
import { MAX_POST_CHARS, sanitizePostText } from './lib/sanitizer';
import { getAuthorShard } from './lib/shards';
import { seedWelcomeBotIfFirstRun, WELCOME_BOT_PUBKEY } from './lib/welcomeBot';
import { DEFAULT_SETTINGS, type MeshStatus, type ProfileMetadata } from './types/nostr';

type TabKey = 'home' | 'following' | 'bots' | 'moderation' | 'about';

function decodePubkeyInput(raw: string): string | null {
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

export default function App() {
  const [tab, setTab] = useState<TabKey>('home');
  const [identity, setIdentity] = useState<ActiveIdentity | null>(null);
  const [meshStatus, setMeshStatus] = useState<MeshStatus>(() => mesh.getStatus());
  const [draft, setDraft] = useState('');
  const [publishing, setPublishing] = useState(false);
  const [publishError, setPublishError] = useState<string | null>(null);

  // Explicit user confirmation for ?follow= share links (prevents CSRF forced-follow)
  const [pendingFollowPubkey, setPendingFollowPubkey] = useState<string | null>(null);

  // Modals & Inputs
  const [showKeyModal, setShowKeyModal] = useState(false);
  const [exportedNsec, setExportedNsec] = useState<string | null>(null);
  const [importNsecInput, setImportNsecInput] = useState('');
  const [importNsecError, setImportNsecError] = useState<string | null>(null);
  const [importNsecDone, setImportNsecDone] = useState(false);
  const [copied, setCopied] = useState(false);
  const [followInput, setFollowInput] = useState('');
  const [profileName, setProfileName] = useState('');
  const [profileAbout, setProfileAbout] = useState('');
  const [profileSaved, setProfileSaved] = useState(false);

  const settings = useLiveQuery(() => getSettings(), [], DEFAULT_SETTINGS);
  const allProfiles = useLiveQuery(() => db.profiles.toArray(), [], []);
  const myFollowEdges = useLiveQuery(
    () => (identity ? db.follows.where('follower').equals(identity.pubkey).toArray() : []),
    [identity?.pubkey],
    []
  );
  const modPacks = useLiveQuery(() => db.mod_packs.toArray(), [], []);
  const reportsCount = useLiveQuery(() => db.reports.count(), [], 0);

  const followedSet = useMemo(
    () => new Set(myFollowEdges.map((e) => e.target)),
    [myFollowEdges]
  );

  const profilesMap = useMemo(() => {
    const map = new Map<string, ProfileMetadata>();
    for (const p of allProfiles) map.set(p.pubkey, p);
    return map;
  }, [allProfiles]);

  const discoveredBots = useMemo(
    () => allProfiles.filter((p) => p.bot),
    [allProfiles]
  );

  // Offline-first reactive timeline with pre-mount quarantine filtering (no DOM flash)
  const posts = useLiveQuery(
    async () => {
      const [rows, twoHopEdges] = await Promise.all([
        db.events.orderBy('created_at').reverse().limit(250).toArray(),
        db.follows.where('hop').equals(2).toArray(),
      ]);
      const twoHopSet = new Set(twoHopEdges.map((e) => e.target));

      const candidates = rows.filter((r) => {
        if (r.kind !== 1 || r.reply_to) return false;
        const isFollowed = followedSet.has(r.pubkey) || r.pubkey === identity?.pubkey;
        const inWot = isFollowed || twoHopSet.has(r.pubkey);
        if (!inWot) return false;
        if (tab === 'following' && !isFollowed) return false;
        if (r.is_bot && settings.hideUnfollowedBots && !isFollowed) return false;
        return true;
      });

      const quarantineCache = new Map<string, boolean>();
      const visible = [];
      for (const ev of candidates) {
        let isQuarantined = quarantineCache.get(ev.pubkey);
        if (isQuarantined === undefined) {
          const assessment = await assessPubkey(ev.pubkey, identity?.pubkey);
          isQuarantined = assessment.isQuarantined;
          quarantineCache.set(ev.pubkey, isQuarantined);
        }
        if (!isQuarantined) {
          visible.push(ev);
        }
      }
      return visible;
    },
    [
      tab,
      settings.hideUnfollowedBots,
      myFollowEdges.length,
      modPacks.length,
      reportsCount,
      identity?.pubkey,
    ],
    []
  );

  useEffect(() => {
    loadOrCreateIdentity().then(async (id) => {
      await seedWelcomeBotIfFirstRun(id.pubkey);
      setIdentity(id);
      mesh.setMyPubkey(id.pubkey);

      // Parse shareable ?follow=<npub> link into a confirmation prompt (never auto-sign!)
      const params = new URLSearchParams(window.location.search);
      const followParam = params.get('follow');
      if (followParam) {
        const target = decodePubkeyInput(followParam);
        if (target && target !== id.pubkey) {
          setPendingFollowPubkey(target);
        }
        window.history.replaceState({}, '', window.location.pathname);
      }
    });
    mesh.start();
    return mesh.onStatus(setMeshStatus);
  }, []);

  // Join deterministic shards for followed authors (bounded to 4 shards max)
  useEffect(() => {
    for (const target of followedSet) {
      if (target !== WELCOME_BOT_PUBKEY) {
        mesh.joinShard(getAuthorShard(target));
      }
    }
  }, [followedSet]);

  useEffect(() => {
    if (showKeyModal && identity) {
      const mine = profilesMap.get(identity.pubkey);
      setProfileName(mine?.name ?? '');
      setProfileAbout(mine?.about ?? '');
    }
  }, [showKeyModal, identity, profilesMap]);

  // Auto-hide revealed nsec after 20s and immediately on tab switch / window blur
  useEffect(() => {
    if (!exportedNsec) return;
    const clear = () => setExportedNsec(null);
    const timer = window.setTimeout(clear, 20_000);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', clear);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', clear);
    };
  }, [exportedNsec]);

  const liveValidation = useMemo(() => {
    if (draft.trim().length === 0) return null;
    return sanitizePostText(draft);
  }, [draft]);

  const charCount = useMemo(() => Array.from(draft.normalize('NFKC').trim()).length, [draft]);

  async function handlePost(e: React.FormEvent) {
    e.preventDefault();
    if (!identity || publishing) return;
    setPublishError(null);
    setPublishing(true);
    try {
      await mesh.publishPost(draft, identity);
      setDraft('');
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Failed to publish post');
    } finally {
      setPublishing(false);
    }
  }

  async function handleFollowByKey(e: React.FormEvent) {
    e.preventDefault();
    if (!identity) return;
    const target = decodePubkeyInput(followInput);
    if (!target) {
      alert('Enter a valid npub or 64-char hex pubkey');
      return;
    }
    await mesh.followPubkey(target, identity);
    setFollowInput('');
  }

  async function handleConfirmPendingFollow() {
    if (!identity || !pendingFollowPubkey) return;
    await mesh.followPubkey(pendingFollowPubkey, identity);
    setPendingFollowPubkey(null);
  }

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    if (!identity) return;
    try {
      await mesh.publishProfile(profileName, profileAbout, identity);
      setProfileSaved(true);
      setTimeout(() => setProfileSaved(false), 1800);
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Invalid profile fields');
    }
  }

  async function handleConnectNip07() {
    try {
      const next = await loadOrCreateIdentity(true);
      setIdentity(next);
      mesh.setMyPubkey(next.pubkey);
      setExportedNsec(null);
    } catch (err) {
      alert(err instanceof Error ? err.message : 'NIP-07 extension unavailable');
    }
  }

  async function handleRevealNsec() {
    const nsec = await exportLocalNsec();
    setExportedNsec(nsec);
  }

  async function handleImportNsec(e: React.FormEvent) {
    e.preventDefault();
    setImportNsecError(null);
    setImportNsecDone(false);
    try {
      const restored = await importLocalNsec(importNsecInput);
      setIdentity(restored);
      mesh.setMyPubkey(restored.pubkey);
      setExportedNsec(null);
      setImportNsecInput('');
      setImportNsecDone(true);
      setTimeout(() => setImportNsecDone(false), 3000);
    } catch (err) {
      setImportNsecError(err instanceof Error ? err.message : 'Failed to import nsec');
    }
  }

  async function handleCopyFollowLink() {
    if (!identity) return;
    const url = `${window.location.origin}${window.location.pathname}?follow=${identity.npub}`;
    await navigator.clipboard.writeText(url);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-10 border-b border-zinc-800/80 bg-zinc-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-2xl items-center justify-between px-4 py-3">
          <div className="flex items-center gap-2.5">
            <Radio className="h-5 w-5 text-sky-400" />
            <span className="font-semibold tracking-tight">Tweeter P2P</span>
            <span className="rounded-full border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-xs text-zinc-400">
              {meshStatus.peerCount} {meshStatus.peerCount === 1 ? 'peer' : 'peers'}
              {meshStatus.isLeader ? ' · leader' : ' · synced'}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setShowKeyModal(true)}
            className="flex items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:border-zinc-700"
          >
            <KeyRound className="h-3.5 w-3.5 text-sky-400" />
            {identity
              ? formatHandle(profilesMap.get(identity.pubkey)?.name, identity.pubkey)
              : 'Loading…'}
          </button>
        </div>

        {/* Navigation Tabs */}
        <nav className="mx-auto flex max-w-2xl border-t border-zinc-900 text-xs font-medium">
          {(
            [
              { key: 'home', label: 'Home' },
              { key: 'following', label: `Following (${followedSet.size})`, icon: Users },
              { key: 'bots', label: `Bots (${discoveredBots.length})`, icon: Bot },
              { key: 'moderation', label: 'Moderation', icon: Shield },
              { key: 'about', label: 'About / FAQ', icon: HelpCircle },
            ] as const
          ).map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              className={`flex flex-1 items-center justify-center gap-1.5 border-b-2 py-2.5 transition ${
                tab === item.key
                  ? 'border-sky-400 text-zinc-100'
                  : 'border-transparent text-zinc-500 hover:text-zinc-300'
              }`}
            >
              {'icon' in item && <item.icon className="h-3.5 w-3.5" />}
              {item.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="mx-auto min-h-[calc(100vh-98px)] max-w-2xl border-x border-zinc-800/70">
        {/* Safe Follow Confirmation Banner */}
        {pendingFollowPubkey && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200">
            <span>
              Confirm adding{' '}
              <code className="font-mono text-sky-100">{shortKey(pendingFollowPubkey)}</code> to
              your 1-hop follow graph?
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleConfirmPendingFollow}
                className="rounded-full bg-sky-500 px-3 py-1 font-medium text-zinc-950 hover:bg-sky-400"
              >
                Confirm Follow
              </button>
              <button
                type="button"
                onClick={() => setPendingFollowPubkey(null)}
                className="rounded-full border border-zinc-700 px-2.5 py-1 text-zinc-300 hover:bg-zinc-800"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {(tab === 'home' || tab === 'following') && (
          <>
            {/* Composer */}
            <form onSubmit={handlePost} className="border-b border-zinc-800/80 p-4">
              <textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="Write a plain-text post (max 500 chars, zero links)…"
                rows={3}
                className="w-full resize-none bg-transparent text-base text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
              />

              {(publishError || (liveValidation && !liveValidation.ok)) && (
                <p className="mt-2 text-xs text-rose-400">
                  {publishError ?? liveValidation?.reason}
                </p>
              )}

              <div className="mt-3 flex items-center justify-between border-t border-zinc-900 pt-3">
                <div className="flex items-center gap-2 text-xs text-zinc-500">
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                  <span>
                    Signed in worker · Zero links
                    {settings.requirePowForUnknown ? ` · PoW ${settings.humanPowBits}b` : ''}
                  </span>
                </div>

                <div className="flex items-center gap-3">
                  <span
                    className={`text-xs tabular-nums ${
                      charCount > MAX_POST_CHARS ? 'text-rose-400' : 'text-zinc-500'
                    }`}
                  >
                    {charCount}/{MAX_POST_CHARS}
                  </span>
                  <button
                    type="submit"
                    disabled={
                      publishing ||
                      !identity ||
                      draft.trim().length === 0 ||
                      Boolean(liveValidation && !liveValidation.ok)
                    }
                    className="flex items-center gap-1.5 rounded-full bg-sky-500 px-4 py-1.5 text-sm font-medium text-zinc-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Send className="h-3.5 w-3.5" />
                    {publishing ? 'Signing…' : 'Post'}
                  </button>
                </div>
              </div>
            </form>

            {/* Quick Follow-by-Key Bar in Following Tab */}
            {tab === 'following' && (
              <form
                onSubmit={handleFollowByKey}
                className="flex gap-2 border-b border-zinc-800/80 bg-zinc-900/30 px-4 py-3"
              >
                <input
                  type="text"
                  value={followInput}
                  onChange={(e) => setFollowInput(e.target.value)}
                  placeholder="Paste npub1… or 64-char hex pubkey to follow"
                  className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-sky-500 focus:outline-none"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 rounded-lg bg-sky-500/20 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/30"
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  Follow
                </button>
              </form>
            )}

            {/* Chronological Feed */}
            <section aria-label="Timeline">
              {posts.length === 0 ? (
                <div className="p-10 text-center text-sm text-zinc-500">
                  {tab === 'following'
                    ? 'No posts from followed accounts yet. Follow someone via their npub or shareable link.'
                    : 'Your Web of Trust feed is empty. Follow a friend via their ?follow= link or npub to start syncing.'}
                </div>
              ) : (
                <ul className="divide-y divide-zinc-800/70">
                  {posts.map((post) => (
                    <PostCard
                      key={post.id}
                      post={post}
                      identity={identity}
                      profile={profilesMap.get(post.pubkey)}
                      isFollowing={followedSet.has(post.pubkey)}
                      profilesMap={profilesMap}
                    />
                  ))}
                </ul>
              )}
            </section>
          </>
        )}

        {tab === 'bots' && (
          <BotsTab bots={discoveredBots} followedSet={followedSet} identity={identity} />
        )}

        {tab === 'moderation' && <ModerationTab settings={settings} identity={identity} />}

        {tab === 'about' && <AboutFaqTab />}
      </main>

      {/* Identity & Profile Modal */}
      {showKeyModal && identity && (
        <div
          className="fixed inset-0 z-20 flex items-center justify-center bg-black/75 p-4"
          onClick={() => {
            setShowKeyModal(false);
            setExportedNsec(null);
          }}
        >
          <div
            className="max-h-[90vh] w-full max-w-md overflow-y-auto rounded-2xl border border-zinc-800 bg-zinc-900 p-5 shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <h2 className="text-base font-semibold">Identity &amp; Profile</h2>
            <p className="mt-1 text-xs text-zinc-400">
              Mode:{' '}
              <span className="text-zinc-200">
                {identity.mode === 'nip07'
                  ? 'NIP-07 Browser Extension'
                  : 'Web Crypto Encrypted IndexedDB'}
              </span>
            </p>

            {/* Profile Editor (kind: 0) */}
            <form onSubmit={handleSaveProfile} className="mt-4 space-y-2.5 border-b border-zinc-800 pb-4">
              <div>
                <label className="text-xs text-zinc-400">Display Name (kind: 0)</label>
                <input
                  type="text"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  placeholder="Your handle"
                  maxLength={64}
                  className="mt-1 w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="text-xs text-zinc-400">Text Bio (zero links)</label>
                <textarea
                  value={profileAbout}
                  onChange={(e) => setProfileAbout(e.target.value)}
                  placeholder="Short text-only bio…"
                  rows={2}
                  maxLength={240}
                  className="mt-1 w-full resize-none rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                className="w-full rounded-lg bg-sky-500 py-1.5 text-xs font-medium text-zinc-950 hover:bg-sky-400"
              >
                {profileSaved ? 'Profile Broadcasted!' : 'Save & Broadcast Profile'}
              </button>
            </form>

            {/* Shareable Follow Link */}
            <div className="mt-4">
              <label className="text-xs text-zinc-400">Public Key (npub) / Shareable Follow Link</label>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-200">
                <span className="truncate">{identity.npub}</span>
                <button
                  type="button"
                  onClick={handleCopyFollowLink}
                  className="shrink-0 text-zinc-400 hover:text-zinc-100"
                  title="Copy shareable follow link"
                >
                  {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {identity.mode === 'local-webcrypto' && (
              <div className="mt-4 space-y-3 border-t border-zinc-800 pt-4">
                {exportedNsec ? (
                  <div>
                    <label className="text-xs text-amber-400">Secret Key (nsec — keep private!)</label>
                    <div className="mt-1 break-all rounded-lg border border-amber-500/30 bg-zinc-950 p-2.5 font-mono text-xs text-amber-200">
                      {exportedNsec}
                    </div>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={handleRevealNsec}
                    className="w-full rounded-lg border border-zinc-700 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    Reveal Backup Secret Key (nsec)
                  </button>
                )}

                <form onSubmit={handleImportNsec} className="space-y-2">
                  <label className="block text-xs text-zinc-400">
                    Restore Account (Import nsec1… or 64-hex key)
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="password"
                      value={importNsecInput}
                      onChange={(e) => setImportNsecInput(e.target.value)}
                      placeholder="nsec1..."
                      autoComplete="off"
                      className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={!importNsecInput.trim()}
                      className="rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-40"
                    >
                      Restore
                    </button>
                  </div>
                  {importNsecError && <p className="text-xs text-rose-400">{importNsecError}</p>}
                  {importNsecDone && (
                    <p className="text-xs text-emerald-400">
                      Account restored! Your restored pubkey is now active.
                    </p>
                  )}
                </form>
              </div>
            )}

            {typeof window !== 'undefined' && window.nostr && identity.mode !== 'nip07' && (
              <button
                type="button"
                onClick={handleConnectNip07}
                className="mt-3 w-full rounded-lg bg-sky-500/15 px-3 py-2 text-xs font-medium text-sky-300 hover:bg-sky-500/25"
              >
                Switch to NIP-07 Extension (window.nostr)
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                setShowKeyModal(false);
                setExportedNsec(null);
              }}
              className="mt-4 w-full rounded-lg bg-zinc-800 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
