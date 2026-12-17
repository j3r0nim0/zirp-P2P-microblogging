import { useEffect, useMemo, useRef, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { QRCodeSVG } from 'qrcode.react';
import {
  AlertTriangle,
  Ban,
  Bot,
  Check,
  Copy,
  Download,
  HelpCircle,
  Home,
  KeyRound,
  Plus,
  QrCode,
  Radio,
  Send,
  Shield,
  ShieldCheck,
  Trash2,
  Upload,
  UserMinus,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { AboutFaqTab } from './components/AboutFaqTab';
import { Avatar } from './components/Avatar';
import { BotsTab } from './components/BotsTab';
import { ModerationTab } from './components/ModerationTab';
import { PostCard } from './components/PostCard';
import { db, getSettings, updateSettings } from './lib/db';
import {
  decodePubkeyInput,
  extractFollowParamFromLocation,
  formatHandle,
  getInviteTarget,
  shortKey,
} from './lib/handles';
import {
  assessEventQuarantine,
  assessPubkey,
  loadPrefetchedWotContext,
  passesWotHopFilter,
} from './lib/heuristics';
import {
  exportLocalMnemonic,
  exportLocalNsec,
  importLocalMnemonic,
  importLocalNsec,
  loadOrCreateIdentity,
  purgeLocalKeyAndData,
  type ActiveIdentity,
} from './lib/keystore';
import { mesh } from './lib/mesh';
import { isValidMnemonicPhrase } from './lib/mnemonic';
import { addToLocalBlacklist, isEventMuted, removeFromLocalBlacklist } from './lib/moderation';
import { MAX_POST_CHARS, sanitizePostText } from './lib/sanitizer';
import { exportEncryptedSessionBundle, importEncryptedSessionBundle } from './lib/sessionBundle';
import { seedWelcomeBotIfFirstRun, WELCOME_BOT_PUBKEY } from './lib/welcomeBot';
import {
  DEFAULT_SETTINGS,
  type MeshStatus,
  type NostrEvent,
  type ProfileMetadata,
} from './types/nostr';

type TabKey = 'home' | 'following' | 'bots' | 'moderation' | 'about';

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
  const [showComposeModal, setShowComposeModal] = useState(false);
  const [showKeyModal, setShowKeyModal] = useState(false);
  const [showQrModal, setShowQrModal] = useState(false);
  const [followingSubTab, setFollowingSubTab] = useState<'posts' | 'friends'>('posts');
  const [exportedNsec, setExportedNsec] = useState<string | null>(null);
  const [exportedMnemonic, setExportedMnemonic] = useState<string | null>(null);
  const [nsecCopied, setNsecCopied] = useState(false);
  const [mnemonicCopied, setMnemonicCopied] = useState(false);
  const [importNsecInput, setImportNsecInput] = useState('');
  const [confirmRestoreNsec, setConfirmRestoreNsec] = useState(false);
  const [purgeStep, setPurgeStep] = useState<0 | 1 | 2 | 3>(0);
  const [devicePurged, setDevicePurged] = useState(false);
  const [importNsecError, setImportNsecError] = useState<string | null>(null);
  const [importNsecDone, setImportNsecDone] = useState(false);
  const [bundleExportPassphrase, setBundleExportPassphrase] = useState('');
  const [bundleExporting, setBundleExporting] = useState(false);
  const [bundleExportError, setBundleExportError] = useState<string | null>(null);
  const [bundleCopied, setBundleCopied] = useState(false);
  const [bundleImportInput, setBundleImportInput] = useState('');
  const [bundleImportPassphrase, setBundleImportPassphrase] = useState('');
  const [confirmImportBundle, setConfirmImportBundle] = useState(false);
  const [bundleImporting, setBundleImporting] = useState(false);
  const [bundleImportError, setBundleImportError] = useState<string | null>(null);
  const [bundleImportDone, setBundleImportDone] = useState(false);
  const [copiedNpub, setCopiedNpub] = useState(false);
  const [copied, setCopied] = useState(false);
  const [followInput, setFollowInput] = useState('');
  const [followError, setFollowError] = useState<string | null>(null);
  const [profileName, setProfileName] = useState('');
  const [profileAbout, setProfileAbout] = useState('');
  const [profileSaved, setProfileSaved] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [nip07Error, setNip07Error] = useState<string | null>(null);
  const [onboardingDismissed, setOnboardingDismissed] = useState(false);
  const followInputRef = useRef<HTMLInputElement>(null);
  const composeTextareaRef = useRef<HTMLTextAreaElement>(null);
  const composeTriggerRef = useRef<HTMLButtonElement>(null);
  const profileTriggerRef = useRef<HTMLButtonElement>(null);
  const qrTriggerRef = useRef<HTMLButtonElement>(null);
  const clipboardTimerRef = useRef<number | null>(null);
  const secretCopiedInSessionRef = useRef(false);

  useEffect(() => {
    return () => {
      if (clipboardTimerRef.current !== null) {
        clearTimeout(clipboardTimerRef.current);
      }
    };
  }, []);

  const settings = useLiveQuery(() => getSettings(), [], DEFAULT_SETTINGS);
  const allProfiles = useLiveQuery(() => db.profiles.toArray(), [], []);
  const myFollowEdges = useLiveQuery(
    () => (identity ? db.follows.where('follower').equals(identity.pubkey).toArray() : []),
    [identity?.pubkey],
    []
  );
  const modPacks = useLiveQuery(() => db.mod_packs.toArray(), [], []);
  const reportsCount = useLiveQuery(() => db.reports.count(), [], 0);
  const blacklistEntries = useLiveQuery(() => db.blacklist.toArray(), [], []);
  const blacklistCount = blacklistEntries.length;

  const mutedPubkeys = useMemo(
    () => new Set(blacklistEntries.filter((b) => b.type === 'pubkey').map((b) => b.key)),
    [blacklistEntries]
  );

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
    () => allProfiles.filter((p) => p.bot && !mutedPubkeys.has(p.pubkey)),
    [allProfiles, mutedPubkeys]
  );

  // Offline-first reactive timeline with pre-mount quarantine, repost & strict WoT filtering
  const posts = useLiveQuery(
    async () => {
      const [rows, twoHopEdges, blacklist, prefetched] = await Promise.all([
        db.events.orderBy('created_at').reverse().limit(250).toArray(),
        db.follows.where('hop').equals(2).toArray(),
        db.blacklist.toArray(),
        loadPrefetchedWotContext(identity?.pubkey),
      ]);
      const twoHopSet = new Set(twoHopEdges.map((e) => e.target));

      const candidates = rows.filter((r) => {
        const isTopLevelPost = r.kind === 1 && !r.reply_to;
        const isRepost = r.kind === 6 && Boolean(r.content);
        if (!isTopLevelPost && !isRepost) return false;
        if (isEventMuted(r, blacklist)) return false;
        const isFollowed = followedSet.has(r.pubkey) || r.pubkey === identity?.pubkey;
        const inWot = isFollowed || twoHopSet.has(r.pubkey);
        if (!inWot) return false;
        if (tab === 'following' && !isFollowed) return false;
        if (r.is_bot && settings.hideUnfollowedBots && !isFollowed) return false;
        return true;
      });

      const assessmentCache = new Map<string, Awaited<ReturnType<typeof assessPubkey>>>();
      const getAssessment = async (pk: string) => {
        let cached = assessmentCache.get(pk);
        if (!cached) {
          cached = await assessPubkey(pk, identity?.pubkey, { prefetched });
          assessmentCache.set(pk, cached);
        }
        return cached;
      };

      const visible = [];
      for (const ev of candidates) {
        const isFollowed = followedSet.has(ev.pubkey) || ev.pubkey === identity?.pubkey;
        const assessment = await getAssessment(ev.pubkey);
        if (assessment.isQuarantined) continue;
        if (!passesWotHopFilter(assessment.hop, assessment.pathCount, settings.strictMultiPathWot)) {
          continue;
        }
        if ((ev.is_bot || assessment.reclassifiedAsBot) && settings.hideUnfollowedBots && !isFollowed) {
          continue;
        }
        if (await assessEventQuarantine(ev.id, identity?.pubkey, prefetched)) continue;

        if (ev.kind === 6) {
          let embedded: NostrEvent | null = null;
          try {
            const parsed = JSON.parse(ev.content) as NostrEvent;
            if (parsed && parsed.kind === 1 && typeof parsed.id === 'string' && typeof parsed.pubkey === 'string') {
              embedded = parsed;
            }
          } catch {
            embedded = null;
          }
          if (!embedded) continue;
          if (isEventMuted(embedded, blacklist)) continue;
          const embAssessment = await getAssessment(embedded.pubkey);
          if (embAssessment.isQuarantined) continue;
          if (await assessEventQuarantine(embedded.id, identity?.pubkey, prefetched)) continue;
        }

        visible.push(ev);
      }
      return visible;
    },
    [
      tab,
      settings.hideUnfollowedBots,
      settings.strictMultiPathWot,
      settings.wotReportThreshold1Hop,
      settings.wotReportThreshold2Hop,
      myFollowEdges.length,
      modPacks.length,
      reportsCount,
      blacklistCount,
      identity?.pubkey,
    ],
    []
  );

  useEffect(() => {
    loadOrCreateIdentity()
      .then(async (id) => {
        await seedWelcomeBotIfFirstRun(id.pubkey);
        setIdentity(id);
        mesh.setMyPubkey(id.pubkey);

        // Parse shareable ?follow=<npub> or #follow=<npub> link into a confirmation prompt (never auto-sign!)
        const followParam = extractFollowParamFromLocation(window.location);
        if (followParam) {
          const target = decodePubkeyInput(followParam);
          if (target && target !== id.pubkey) {
            setPendingFollowPubkey(target);
          }
          window.history.replaceState({}, '', window.location.pathname);
        }
      })
      .catch((err) => {
        console.error('Failed to initialize local identity:', err);
      });
    mesh.start();
    const unsubStatus = mesh.onStatus(setMeshStatus);
    const unsubPurged = mesh.onPurged(() => {
      setExportedNsec(null);
      setExportedMnemonic(null);
      setIdentity(null);
      setShowKeyModal(false);
      setPurgeStep(0);
      setDevicePurged(true);
    });
    return () => {
      unsubStatus();
      unsubPurged();
    };
  }, []);

  // Handle live #follow=<npub> hash navigations (e.g. IPFS gateways)
  useEffect(() => {
    const onHashChange = () => {
      if (!identity) return;
      const followParam = extractFollowParamFromLocation(window.location);
      if (followParam) {
        const target = decodePubkeyInput(followParam);
        if (target && target !== identity.pubkey) {
          setPendingFollowPubkey(target);
        }
        window.history.replaceState({}, '', window.location.pathname);
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [identity?.pubkey]);

  // Join prioritized deterministic shards for followed authors (capped by overlay)
  useEffect(() => {
    void mesh.joinWotShards();
  }, [followedSet]);

  useEffect(() => {
    if (showKeyModal && identity) {
      const mine = profilesMap.get(identity.pubkey);
      setProfileName(mine?.name ?? '');
      setProfileAbout(mine?.about ?? '');
    }
  }, [showKeyModal, identity, profilesMap]);

  function closeKeyModal() {
    if (secretCopiedInSessionRef.current) {
      if (clipboardTimerRef.current !== null) {
        clearTimeout(clipboardTimerRef.current);
        clipboardTimerRef.current = null;
      }
      secretCopiedInSessionRef.current = false;
      void navigator.clipboard.writeText('').catch(() => {});
    }
    setShowKeyModal(false);
    setExportedNsec(null);
    setExportedMnemonic(null);
    setImportNsecInput('');
    setConfirmRestoreNsec(false);
    setBundleExportPassphrase('');
    setBundleExportError(null);
    setBundleImportInput('');
    setBundleImportPassphrase('');
    setConfirmImportBundle(false);
    setBundleImportError(null);
    setPurgeStep(0);
    profileTriggerRef.current?.focus();
  }

  function closeComposeModal() {
    setShowComposeModal(false);
    composeTriggerRef.current?.focus();
  }

  function closeQrModal() {
    setShowQrModal(false);
    qrTriggerRef.current?.focus();
  }

  useEffect(() => {
    if (!showKeyModal) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') closeKeyModal();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showKeyModal]);

  useEffect(() => {
    if (!showComposeModal) return;
    composeTextareaRef.current?.focus();
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') closeComposeModal();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showComposeModal]);

  useEffect(() => {
    if (!showQrModal) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') closeQrModal();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showQrModal]);

  // Auto-hide revealed secret backups after 20s and immediately on tab switch / window blur
  useEffect(() => {
    if (!exportedNsec && !exportedMnemonic) return;
    const clear = () => {
      setExportedNsec(null);
      setExportedMnemonic(null);
    };
    const timer = window.setTimeout(clear, 20_000);
    window.addEventListener('blur', clear);
    document.addEventListener('visibilitychange', clear);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('blur', clear);
      document.removeEventListener('visibilitychange', clear);
    };
  }, [exportedNsec, exportedMnemonic]);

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
      setShowComposeModal(false);
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Failed to publish post');
    } finally {
      setPublishing(false);
    }
  }

  async function handleFollowByKey(e: React.FormEvent) {
    e.preventDefault();
    if (!identity) return;
    setFollowError(null);
    const target = decodePubkeyInput(followInput);
    if (!target) {
      setFollowError('Enter a valid npub1… or 64-char hex pubkey.');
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
    setProfileError(null);
    try {
      await mesh.publishProfile(profileName, profileAbout, identity);
      setProfileSaved(true);
      setTimeout(() => setProfileSaved(false), 1800);
    } catch (err) {
      setProfileError(err instanceof Error ? err.message : 'Invalid profile fields');
    }
  }

  async function handleConnectNip07() {
    setNip07Error(null);
    const prevPubkey = identity?.pubkey;
    try {
      const next = await loadOrCreateIdentity(true);
      setIdentity(next);
      await mesh.switchIdentitySession(next.pubkey, prevPubkey, next);
      setExportedNsec(null);
      setExportedMnemonic(null);
    } catch (err) {
      setNip07Error(err instanceof Error ? err.message : 'NIP-07 extension unavailable');
    }
  }

  async function handleRevealNsec() {
    const [nsec, phrase] = await Promise.all([exportLocalNsec(), exportLocalMnemonic()]);
    setExportedNsec(nsec);
    setExportedMnemonic(phrase);
    setNsecCopied(false);
    setMnemonicCopied(false);
  }

  async function safeCopy(text: string): Promise<boolean> {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }

  function scheduleClipboardWipe() {
    secretCopiedInSessionRef.current = true;
    if (clipboardTimerRef.current !== null) {
      clearTimeout(clipboardTimerRef.current);
    }
    clipboardTimerRef.current = window.setTimeout(() => {
      clipboardTimerRef.current = null;
      secretCopiedInSessionRef.current = false;
      void navigator.clipboard.writeText('').catch(() => {});
    }, 45_000);
  }

  async function handleCopyNsec() {
    if (!exportedNsec) return;
    if (await safeCopy(exportedNsec)) {
      setNsecCopied(true);
      setTimeout(() => setNsecCopied(false), 1500);
      scheduleClipboardWipe();
    }
  }

  async function handleCopyMnemonic() {
    if (!exportedMnemonic) return;
    if (await safeCopy(exportedMnemonic)) {
      setMnemonicCopied(true);
      setTimeout(() => setMnemonicCopied(false), 1500);
      scheduleClipboardWipe();
    }
  }

  async function handleCopyNpub() {
    if (!identity) return;
    if (await safeCopy(identity.npub)) {
      setCopiedNpub(true);
      setTimeout(() => setCopiedNpub(false), 1500);
    }
  }

  async function handleImportNsec(e: React.FormEvent) {
    e.preventDefault();
    setImportNsecError(null);
    setImportNsecDone(false);
    if (!confirmRestoreNsec) {
      setConfirmRestoreNsec(true);
      return;
    }
    try {
      const prevPubkey = identity?.pubkey;
      const trimmed = importNsecInput.trim();
      const words = trimmed.split(/\s+/);
      let restored: ActiveIdentity;
      if (words.length === 12 || isValidMnemonicPhrase(trimmed)) {
        restored = await importLocalMnemonic(trimmed);
      } else if (words.length > 1) {
        throw new Error('Expected a valid 12-word recovery phrase or nsec1… key');
      } else {
        restored = await importLocalNsec(trimmed);
      }
      setIdentity(restored);
      await mesh.switchIdentitySession(restored.pubkey, prevPubkey, restored);
      setExportedNsec(null);
      setExportedMnemonic(null);
      setImportNsecInput('');
      setConfirmRestoreNsec(false);
      setImportNsecDone(true);
      setTimeout(() => setImportNsecDone(false), 4000);
    } catch (err) {
      setImportNsecError(err instanceof Error ? err.message : 'Failed to restore account');
      setConfirmRestoreNsec(false);
    }
  }

  async function handleCopyEncryptedBundle() {
    if (!identity || bundleExporting) return;
    setBundleExportError(null);
    setBundleExporting(true);
    try {
      const bundle = await exportEncryptedSessionBundle(bundleExportPassphrase, identity);
      if (await safeCopy(bundle)) {
        setBundleCopied(true);
        setTimeout(() => setBundleCopied(false), 2000);
        scheduleClipboardWipe();
      } else {
        setBundleExportError('Clipboard write failed — use Download .zirp Backup instead.');
      }
    } catch (err) {
      setBundleExportError(err instanceof Error ? err.message : 'Failed to export session bundle');
    } finally {
      setBundleExporting(false);
    }
  }

  async function handleDownloadEncryptedBundle() {
    if (!identity || bundleExporting) return;
    setBundleExportError(null);
    setBundleExporting(true);
    try {
      const bundle = await exportEncryptedSessionBundle(bundleExportPassphrase, identity);
      const blob = new Blob([bundle], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `zirp-session-${identity.pubkey.slice(0, 8)}.zirp.txt`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setBundleExportError(err instanceof Error ? err.message : 'Failed to download session bundle');
    } finally {
      setBundleExporting(false);
    }
  }

  async function handleLoadBundleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 300_000) {
      setBundleImportError('Selected file is too large for a ZIRP session bundle.');
      return;
    }
    try {
      const text = await file.text();
      setBundleImportInput(text.trim());
      setBundleImportError(null);
      setConfirmImportBundle(false);
    } catch {
      setBundleImportError('Failed to read session backup file.');
    }
  }

  async function handleImportBundle(e: React.FormEvent) {
    e.preventDefault();
    setBundleImportError(null);
    setBundleImportDone(false);
    if (!confirmImportBundle) {
      setConfirmImportBundle(true);
      return;
    }
    setBundleImporting(true);
    try {
      const prevPubkey = identity?.pubkey;
      const restored = await importEncryptedSessionBundle(
        bundleImportInput,
        bundleImportPassphrase,
        identity
      );
      setIdentity(restored);
      await mesh.switchIdentitySession(restored.pubkey, prevPubkey, restored);
      await mesh.reloadRuntimeSettings();
      setExportedNsec(null);
      setExportedMnemonic(null);
      setBundleImportInput('');
      setBundleImportPassphrase('');
      setConfirmImportBundle(false);
      setBundleImportDone(true);
      setTimeout(() => setBundleImportDone(false), 4000);
    } catch (err) {
      setBundleImportError(err instanceof Error ? err.message : 'Failed to import session bundle');
      setConfirmImportBundle(false);
    } finally {
      setBundleImporting(false);
    }
  }

  async function handleCopyFollowLink() {
    if (!identity) return;
    const target = getInviteTarget(identity.npub);
    if (await safeCopy(target)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  }

  async function handleConfirmPurge() {
    if (clipboardTimerRef.current !== null) {
      clearTimeout(clipboardTimerRef.current);
      clipboardTimerRef.current = null;
    }
    secretCopiedInSessionRef.current = false;
    await mesh.shutdownForPurge();
    await purgeLocalKeyAndData();
    setExportedNsec(null);
    setExportedMnemonic(null);
    setIdentity(null);
    setShowKeyModal(false);
    setPurgeStep(0);
    setDevicePurged(true);
  }

  const isFramed = typeof window !== 'undefined' && window.top !== window.self;

  if (devicePurged) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-6 text-zinc-100">
        <div className="w-full max-w-md rounded-2xl border border-zinc-800 bg-zinc-900 p-6 text-center shadow-xl">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-rose-500/15 text-rose-400">
            <Trash2 className="h-6 w-6" />
          </div>
          <h1 className="mt-4 text-lg font-semibold text-zinc-100">Key &amp; Local Data Purged</h1>
          <p className="mt-2 text-sm text-zinc-400">
            Your secret key and all cached posts, follows, and mutes have been permanently erased
            from this device. You can safely close this tab.
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-5 w-full rounded-lg bg-zinc-800 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
          >
            Start Fresh Session
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-10 border-b border-zinc-800/80 bg-zinc-950/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-2xl items-center justify-between gap-2 px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <Radio className="h-5 w-5 shrink-0 text-sky-400" />
            <h1 className="truncate text-sm font-semibold tracking-tight sm:text-base">
              ZIRP P2P Microblogging Network
            </h1>
            <span
              title={
                meshStatus.isLeader
                  ? 'Active leader tab holding WebRTC connections'
                  : 'Synced secondary tab'
              }
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-0.5 text-xs text-zinc-300"
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${
                  meshStatus.peerCount > 0
                    ? 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.8)]'
                    : 'bg-zinc-500'
                }`}
              />
              {meshStatus.peerCount} {meshStatus.peerCount === 1 ? 'peer' : 'peers'}
            </span>
          </div>

          <button
            ref={profileTriggerRef}
            type="button"
            onClick={() => setShowKeyModal(true)}
            className="flex max-w-[11rem] shrink-0 items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-900 py-1 pl-1.5 pr-2.5 text-xs text-zinc-200 hover:border-zinc-700"
          >
            {identity ? (
              <Avatar
                pubkey={identity.pubkey}
                name={profilesMap.get(identity.pubkey)?.name}
                size="xs"
              />
            ) : (
              <KeyRound className="h-3.5 w-3.5 shrink-0 text-sky-400" />
            )}
            <span className="truncate">
              {identity
                ? formatHandle(profilesMap.get(identity.pubkey)?.name, identity.pubkey)
                : 'Loading…'}
            </span>
          </button>
        </div>
      </header>

      <main className="mx-auto min-h-[calc(100vh-52px)] max-w-2xl border-x border-zinc-800/70 pb-[calc(4.5rem+env(safe-area-inset-bottom))] scroll-pb-20">
        {/* First-Run WebRTC IP Privacy Notice */}
        {!settings.ipNoticeDismissed && (
          <div className="flex items-start justify-between gap-3 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span>
                <strong>P2P Privacy Note:</strong> Direct WebRTC connections expose your IP address
                to connected peers. Use a trusted VPN if you want to separate your IP from your
                account.
              </span>
            </div>
            <button
              type="button"
              onClick={() => updateSettings({ ipNoticeDismissed: true })}
              className="-mr-1.5 -mt-1 shrink-0 rounded p-1.5 text-amber-300/80 hover:text-amber-100"
              aria-label="Dismiss IP privacy notice"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Guided Day-1 Onboarding Card */}
        {identity &&
          !onboardingDismissed &&
          !profilesMap.get(identity.pubkey)?.name &&
          (tab === 'home' || tab === 'following') && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 bg-zinc-900/50 px-4 py-2.5 text-xs">
              <div className="text-zinc-300">
                <strong className="text-zinc-100">Getting started:</strong> Set a display name,
                back up your <span className="font-mono">nsec</span> key, and follow friends.
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowKeyModal(true)}
                  className="rounded-full bg-sky-500/20 px-3 py-1.5 font-medium text-sky-300 hover:bg-sky-500/30"
                >
                  Setup Profile &amp; Backup
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab('following');
                    setFollowingSubTab('friends');
                    setTimeout(() => followInputRef.current?.focus(), 50);
                  }}
                  className="rounded-full border border-zinc-700 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
                >
                  Follow Friends
                </button>
                <button
                  type="button"
                  onClick={() => setOnboardingDismissed(true)}
                  className="rounded p-1.5 text-zinc-400 hover:text-zinc-200"
                  aria-label="Dismiss onboarding card"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

        {/* Safe Follow Confirmation Banner (disabled inside frames) */}
        {!isFramed && pendingFollowPubkey && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200">
            <span>
              Confirm adding{' '}
              <code className="font-mono text-sky-100">{shortKey(pendingFollowPubkey)}</code> to
              your Following list?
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
            {/* Feed Scope / Following Segmented Sub-Header */}
            <div className="flex items-center justify-between gap-2 border-b border-zinc-800/70 bg-zinc-950 px-4 py-2 text-[11px] text-zinc-400">
              {tab === 'home' ? (
                <span>Web of Trust · People you follow &amp; friends-of-friends</span>
              ) : (
                <>
                  <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-900/70 p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setFollowingSubTab('posts')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        followingSubTab === 'posts'
                          ? 'bg-zinc-800 text-zinc-100'
                          : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      Posts
                    </button>
                    <button
                      type="button"
                      onClick={() => setFollowingSubTab('friends')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        followingSubTab === 'friends'
                          ? 'bg-zinc-800 text-zinc-100'
                          : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      Friends ({followedSet.size})
                    </button>
                  </div>
                  {followingSubTab === 'posts' && (
                    <button
                      type="button"
                      onClick={() => {
                        setFollowingSubTab('friends');
                        setTimeout(() => followInputRef.current?.focus(), 50);
                      }}
                      className="inline-flex items-center gap-1 rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-sky-400 hover:border-zinc-700"
                    >
                      <UserPlus className="h-3 w-3" />
                      Add / QR
                    </button>
                  )}
                </>
              )}
            </div>

            {/* Dedicated Friends View in Following Tab */}
            {tab === 'following' && followingSubTab === 'friends' ? (
              <div className="space-y-4 p-4">
                <div className="space-y-2 rounded-xl border border-zinc-800/80 bg-zinc-900/30 p-3">
                  <form onSubmit={handleFollowByKey} className="flex gap-2">
                    <input
                      ref={followInputRef}
                      type="text"
                      value={followInput}
                      onChange={(e) => setFollowInput(e.target.value)}
                      placeholder="Paste friend's npub1… or hex pubkey"
                      className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-sky-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-sky-500/20 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/30"
                    >
                      <UserPlus className="h-3.5 w-3.5" />
                      Follow
                    </button>
                  </form>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
                    <span>No central directory—share invite links or QR codes with friends.</span>
                    {identity && (
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={handleCopyFollowLink}
                          className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                        >
                          {copied ? (
                            <Check className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                          {copied ? 'Copied!' : 'Copy Invite Link'}
                        </button>
                        <button
                          ref={qrTriggerRef}
                          type="button"
                          onClick={() => setShowQrModal(true)}
                          className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                        >
                          <QrCode className="h-3.5 w-3.5" />
                          Invite QR
                        </button>
                      </div>
                    )}
                  </div>
                  {followError && <p className="text-xs text-rose-400">{followError}</p>}
                </div>

                <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/20 px-3">
                  {myFollowEdges.length === 0 ? (
                    <p className="py-6 text-center text-xs text-zinc-500">
                      You are not following anyone yet.
                    </p>
                  ) : (
                    <ul className="divide-y divide-zinc-800/70">
                      {myFollowEdges.map((edge) => {
                        const prof = profilesMap.get(edge.target);
                        const isMuted = mutedPubkeys.has(edge.target);
                        const isGuide = edge.target === WELCOME_BOT_PUBKEY;
                        return (
                          <li
                            key={edge.id}
                            className="flex items-center justify-between gap-2.5 py-3 text-xs"
                          >
                            <Avatar
                              pubkey={edge.target}
                              name={prof?.name}
                              isBot={Boolean(prof?.bot || isGuide)}
                              size="sm"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="truncate font-medium text-zinc-100">
                                  {formatHandle(prof?.name, edge.target)}
                                </span>
                                {isGuide && (
                                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400">
                                    Onboarding Guide
                                  </span>
                                )}
                                {!isGuide && prof?.bot && (
                                  <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                                    BOT
                                  </span>
                                )}
                                {isMuted && (
                                  <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-300">
                                    Muted
                                  </span>
                                )}
                              </div>
                              <span className="font-mono text-[11px] text-zinc-500">
                                {shortKey(edge.target)}
                              </span>
                            </div>

                            {identity && (
                              <div className="flex shrink-0 items-center gap-1.5">
                                {!isGuide && (
                                  <button
                                    type="button"
                                    onClick={async () => {
                                      if (isMuted) {
                                        await removeFromLocalBlacklist(edge.target);
                                      } else {
                                        await addToLocalBlacklist(edge.target, 'pubkey');
                                      }
                                      await mesh.syncMuteList(identity);
                                    }}
                                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] transition ${
                                      isMuted
                                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                                        : 'border-zinc-700 text-zinc-300 hover:border-rose-500/40 hover:text-rose-300'
                                    }`}
                                  >
                                    <Ban className="h-3 w-3" />
                                    {isMuted ? 'Unmute' : 'Mute'}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => mesh.toggleFollow(edge.target, identity)}
                                  className="inline-flex items-center gap-1 rounded-full border border-zinc-700 px-2.5 py-1 text-[11px] text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
                                >
                                  <UserMinus className="h-3 w-3" />
                                  Unfollow
                                </button>
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>
            ) : (
              /* Chronological Feed */
              <section aria-label="Timeline">
                {posts.length === 0 ? (
                  <div className="p-10 text-center text-sm text-zinc-500">
                    {tab === 'following'
                      ? 'No posts from followed accounts yet. Switch to Friends to add someone.'
                      : 'Your Web of Trust feed is empty. Follow a friend via their invite link or npub to start syncing.'}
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
                        followedSet={followedSet}
                        profilesMap={profilesMap}
                      />
                    ))}
                  </ul>
                )}
              </section>
            )}
          </>
        )}

        {tab === 'bots' && (
          <BotsTab
            bots={discoveredBots}
            followedSet={followedSet}
            mutedPubkeys={mutedPubkeys}
            identity={identity}
            profilesMap={profilesMap}
          />
        )}

        {tab === 'moderation' && <ModerationTab settings={settings} identity={identity} />}

        {tab === 'about' && <AboutFaqTab />}
      </main>

      {/* Floating + Compose Button (anchored to feed column) */}
      {(tab === 'home' || tab === 'following') && (
        <div className="pointer-events-none fixed inset-x-0 bottom-[calc(4.75rem+env(safe-area-inset-bottom))] z-20">
          <div className="mx-auto flex max-w-2xl justify-end px-4">
            <button
              ref={composeTriggerRef}
              type="button"
              onClick={() => setShowComposeModal(true)}
              aria-label="New post"
              title="New post"
              className="pointer-events-auto flex h-12 w-12 items-center justify-center rounded-full bg-sky-500 text-zinc-950 shadow-lg shadow-sky-500/25 transition hover:bg-sky-400 active:scale-95"
            >
              <Plus className="h-6 w-6" />
            </button>
          </div>
        </div>
      )}

      {/* Mobile-Centric Bottom Navigation Bar */}
      <nav
        aria-label="Primary"
        className="fixed inset-x-0 bottom-0 z-20 border-t border-zinc-800/80 bg-zinc-950/95 backdrop-blur pb-[env(safe-area-inset-bottom)]"
      >
        <div className="mx-auto flex max-w-2xl text-[11px] font-medium">
          {(
            [
              { key: 'home', label: 'Home', icon: Home },
              { key: 'following', label: 'Following', count: followedSet.size, icon: Users },
              { key: 'bots', label: 'Bots', count: discoveredBots.length, icon: Bot },
              { key: 'moderation', label: 'Safety', icon: Shield },
              { key: 'about', label: 'About', icon: HelpCircle },
            ] as const
          ).map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              aria-current={tab === item.key ? 'page' : undefined}
              className={`relative flex min-w-0 flex-1 flex-col items-center justify-center gap-0.5 border-t-2 px-1 py-2 transition ${
                tab === item.key
                  ? 'border-sky-400 text-sky-400'
                  : 'border-transparent text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <span className="relative">
                <item.icon className="h-4 w-4" />
                {'count' in item && item.count > 0 && (
                  <span className="absolute -right-2.5 -top-1.5 rounded-full bg-zinc-800 px-1 text-[9px] leading-tight text-zinc-200">
                    {item.count}
                  </span>
                )}
              </span>
              <span className="w-full truncate text-center">{item.label}</span>
            </button>
          ))}
        </div>
      </nav>

      {/* Compose Post Modal */}
      {showComposeModal && (
        <div
          className="fixed inset-0 z-40 flex items-end justify-center bg-black/75 p-0 sm:items-center sm:p-4"
          onClick={closeComposeModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="compose-modal-title"
            className="w-full max-w-lg rounded-t-2xl border border-zinc-800 bg-zinc-900 p-4 shadow-xl sm:rounded-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-zinc-700 sm:hidden" />
            <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
              <h2 id="compose-modal-title" className="text-sm font-semibold text-zinc-100">
                New Post
              </h2>
              <button
                type="button"
                onClick={closeComposeModal}
                aria-label="Close composer"
                className="rounded p-1.5 text-zinc-400 hover:text-zinc-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handlePost} className="mt-3">
              <textarea
                ref={composeTextareaRef}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="Write a plain-text post (max 500 chars, zero links)…"
                rows={4}
                className="w-full resize-none bg-transparent text-base text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
              />

              {(publishError || (liveValidation && !liveValidation.ok)) && (
                <p className="mt-2 text-xs text-rose-400">
                  {publishError ?? liveValidation?.reason}
                </p>
              )}

              <div className="mt-3 flex items-center justify-between border-t border-zinc-800 pt-3">
                <div className="flex items-center gap-1.5 text-xs text-zinc-400">
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                  <span>Text-only · Zero links</span>
                </div>

                <div className="flex items-center gap-3">
                  <span
                    className={`text-xs tabular-nums ${
                      charCount > MAX_POST_CHARS ? 'text-rose-400' : 'text-zinc-400'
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
          </div>
        </div>
      )}

      {/* Invite QR Code Modal */}
      {showQrModal && identity && (
        <div
          className="fixed inset-0 z-40 flex items-end justify-center bg-black/75 p-0 sm:items-center sm:p-4"
          onClick={closeQrModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="qr-modal-title"
            className="w-full max-w-sm rounded-t-2xl border border-zinc-800 bg-zinc-900 p-5 text-center shadow-xl sm:max-w-xs sm:rounded-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-zinc-700 sm:hidden" />
            <div className="flex items-center justify-between">
              <h2 id="qr-modal-title" className="text-sm font-semibold text-zinc-100">
                Scan to Follow Me
              </h2>
              <button
                type="button"
                onClick={closeQrModal}
                aria-label="Close QR modal"
                className="rounded p-1.5 text-zinc-400 hover:text-zinc-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4 inline-block rounded-xl bg-white p-3">
              <QRCodeSVG value={getInviteTarget(identity.npub)} size={196} />
            </div>
            <p className="mt-3 break-all font-mono text-[11px] text-zinc-400">{identity.npub}</p>
            <button
              type="button"
              onClick={handleCopyFollowLink}
              className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 py-2 text-xs font-medium text-zinc-950 hover:bg-sky-400"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copied
                ? getInviteTarget(identity.npub).startsWith('nostr:')
                  ? 'Copied Nostr URI!'
                  : 'Copied Invite Link!'
                : getInviteTarget(identity.npub).startsWith('nostr:')
                  ? 'Copy Nostr URI'
                  : 'Copy Invite Link'}
            </button>
          </div>
        </div>
      )}

      {/* Identity & Profile Modal (disabled inside frames) */}
      {!isFramed && showKeyModal && identity && (
        <div
          className="fixed inset-0 z-40 flex items-end justify-center bg-black/75 p-0 sm:items-center sm:p-4"
          onClick={closeKeyModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="identity-modal-title"
            className="max-h-[90vh] w-full max-w-md overflow-y-auto rounded-t-2xl border border-zinc-800 bg-zinc-900 p-5 shadow-xl sm:rounded-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-zinc-700 sm:hidden" />
            <div className="flex items-center justify-between">
              <h2 id="identity-modal-title" className="text-base font-semibold">
                Identity &amp; Profile
              </h2>
              <button
                type="button"
                onClick={closeKeyModal}
                aria-label="Close Identity & Profile"
                className="rounded p-1.5 text-zinc-400 hover:text-zinc-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-1 text-xs text-zinc-400">
              Mode:{' '}
              <span className="text-zinc-200">
                {identity.mode === 'nip07'
                  ? 'NIP-07 Browser Extension (cross-mirror)'
                  : 'Web Crypto Encrypted IndexedDB'}
              </span>
            </p>

            {typeof window !== 'undefined' && window.nostr && identity.mode !== 'nip07' && (
              <div className="mt-3 rounded-xl border border-sky-500/30 bg-sky-500/10 p-3">
                <p className="text-xs font-medium text-sky-200">
                  Browser Extension Detected (NIP-07)
                </p>
                <p className="mt-0.5 text-[11px] text-sky-200/80">
                  Use your extension so your identity works across every mirror without pasting
                  secret keys.
                </p>
                <button
                  type="button"
                  onClick={handleConnectNip07}
                  className="mt-2 w-full rounded-lg bg-sky-500/20 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/30"
                >
                  Connect NIP-07 Extension (window.nostr)
                </button>
                {nip07Error && <p className="mt-1 text-xs text-rose-400">{nip07Error}</p>}
              </div>
            )}

            {/* Profile Editor (kind: 0) */}
            <form onSubmit={handleSaveProfile} className="mt-4 space-y-2.5 border-b border-zinc-800 pb-4">
              <div>
                <label htmlFor="profile-name-input" className="text-xs text-zinc-400">
                  Display Name
                </label>
                <input
                  id="profile-name-input"
                  type="text"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  placeholder="Your handle"
                  maxLength={64}
                  className="mt-1 w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="profile-about-input" className="text-xs text-zinc-400">
                  Text Bio (zero links)
                </label>
                <textarea
                  id="profile-about-input"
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
              {profileError && <p className="text-xs text-rose-400">{profileError}</p>}
            </form>

            {/* Shareable Follow Link & Public ID */}
            <div className="mt-4 space-y-2">
              <label className="text-xs text-zinc-400">Public Key (npub)</label>
              <div className="flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-200">
                <span className="truncate">{identity.npub}</span>
                <button
                  type="button"
                  onClick={handleCopyNpub}
                  className="shrink-0 rounded p-1.5 text-zinc-400 hover:text-zinc-100"
                  aria-label="Copy npub"
                  title="Copy npub"
                >
                  {copiedNpub ? (
                    <Check className="h-4 w-4 text-emerald-400" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                </button>
              </div>
              <button
                type="button"
                onClick={handleCopyFollowLink}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-300 hover:border-zinc-700 hover:text-zinc-100"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied Invite Link!' : 'Copy Invite Link'}
              </button>
            </div>

            {identity.mode === 'local-webcrypto' && (
              <div className="mt-4 space-y-3 border-t border-zinc-800 pt-4">
                {exportedNsec ? (
                  <div className="space-y-3">
                    <div>
                      <div className="flex items-center justify-between">
                        <label className="text-xs text-amber-400">
                          Secret Key (nsec — keep private!)
                        </label>
                        <button
                          type="button"
                          onClick={handleCopyNsec}
                          className="inline-flex items-center gap-1 text-xs text-amber-300 hover:text-amber-100"
                        >
                          {nsecCopied ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copy nsec
                            </>
                          )}
                        </button>
                      </div>
                      <div className="mt-1 break-all rounded-lg border border-amber-500/30 bg-zinc-950 p-2.5 font-mono text-xs text-amber-200">
                        {exportedNsec}
                      </div>
                    </div>

                    {exportedMnemonic && (
                      <div>
                        <div className="flex items-center justify-between">
                          <label className="text-xs text-amber-400">
                            12-Word Recovery Phrase (BIP-39 — keep private!)
                          </label>
                          <button
                            type="button"
                            onClick={handleCopyMnemonic}
                            className="inline-flex items-center gap-1 text-xs text-amber-300 hover:text-amber-100"
                          >
                            {mnemonicCopied ? (
                              <>
                                <Check className="h-3.5 w-3.5 text-emerald-400" />
                                Copied
                              </>
                            ) : (
                              <>
                                <Copy className="h-3.5 w-3.5" />
                                Copy 12-Word Phrase
                              </>
                            )}
                          </button>
                        </div>
                        <div className="mt-1 rounded-lg border border-amber-500/30 bg-zinc-950 p-2.5 font-mono text-xs leading-relaxed text-amber-200">
                          {exportedMnemonic}
                        </div>
                        <p className="mt-1 text-[11px] text-zinc-500">
                          ZIRP P2P-specific recovery phrase (back up <span className="font-mono">nsec</span> separately for third-party Nostr apps).
                        </p>
                      </div>
                    )}
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={handleRevealNsec}
                    className="w-full rounded-lg border border-zinc-700 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
                  >
                    Reveal Backup Key &amp; 12-Word Phrase
                  </button>
                )}

                <form onSubmit={handleImportNsec} className="space-y-2">
                  <label htmlFor="import-nsec-input" className="block text-xs text-zinc-400">
                    Restore Account (nsec1…, 64-hex, or 12-word phrase)
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="import-nsec-input"
                      type="password"
                      value={importNsecInput}
                      onChange={(e) => {
                        setImportNsecInput(e.target.value);
                        setConfirmRestoreNsec(false);
                      }}
                      placeholder="Paste nsec1… or 12-word recovery phrase"
                      autoComplete="off"
                      className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={!importNsecInput.trim()}
                      className="shrink-0 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-40"
                    >
                      {confirmRestoreNsec ? 'Confirm Restore' : 'Restore'}
                    </button>
                  </div>
                  {confirmRestoreNsec && (
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
                      <span>Replaces your current browser key. Back up first!</span>
                      <button
                        type="button"
                        onClick={() => setConfirmRestoreNsec(false)}
                        className="shrink-0 underline hover:text-amber-100"
                      >
                        Cancel
                      </button>
                    </div>
                  )}
                  {importNsecError && <p className="text-xs text-rose-400">{importNsecError}</p>}
                  {importNsecDone && (
                    <p className="text-xs text-emerald-400">
                      Account restored! Your restored pubkey is now active.
                    </p>
                  )}
                </form>

                {/* Danger Zone: Triple Red Warning Key Purge */}
                <div className="border-t border-zinc-800 pt-3">
                  {purgeStep === 0 && (
                    <button
                      type="button"
                      onClick={() => setPurgeStep(1)}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/5 px-3 py-2 text-xs font-medium text-rose-300 hover:bg-rose-500/15"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Purge Key from Device…
                    </button>
                  )}

                  {purgeStep === 1 && (
                    <div className="space-y-2.5 rounded-xl border border-rose-500/40 bg-rose-950/40 p-3 text-xs text-rose-200">
                      <p className="font-semibold text-rose-300">Warning 1 of 3</p>
                      <p>
                        This will permanently erase your secret key (<span className="font-mono">nsec</span>) and
                        all cached posts, follows, and mutes from this browser.
                      </p>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() => setPurgeStep(2)}
                          className="flex-1 rounded-lg bg-rose-600/80 py-1.5 font-medium text-white hover:bg-rose-600"
                        >
                          Continue (1/3)
                        </button>
                        <button
                          type="button"
                          onClick={() => setPurgeStep(0)}
                          className="rounded-lg border border-zinc-700 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}

                  {purgeStep === 2 && (
                    <div className="space-y-2.5 rounded-xl border border-rose-500/70 bg-rose-950/60 p-3 text-xs text-rose-100">
                      <p className="font-semibold text-rose-300">Warning 2 of 3</p>
                      <p>
                        There is no central server and no account recovery. Without your{' '}
                        <span className="font-mono">nsec</span> backup, your identity is lost
                        forever.
                      </p>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() => setPurgeStep(3)}
                          className="flex-1 rounded-lg bg-rose-600 py-1.5 font-medium text-white hover:bg-rose-500"
                        >
                          I Backed Up My Key (2/3)
                        </button>
                        <button
                          type="button"
                          onClick={() => setPurgeStep(0)}
                          className="rounded-lg border border-zinc-700 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}

                  {purgeStep === 3 && (
                    <div className="space-y-2.5 rounded-xl border-2 border-red-500 bg-red-950/80 p-3 text-xs text-red-100">
                      <p className="font-bold uppercase tracking-wide text-red-300">
                        Final Warning 3 of 3
                      </p>
                      <p>
                        This action cannot be undone. Click below to permanently PURGE your key and
                        wipe all local data from this device now.
                      </p>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={handleConfirmPurge}
                          className="flex-1 rounded-lg bg-red-600 py-1.5 font-bold text-white hover:bg-red-500"
                        >
                          PERMANENTLY PURGE KEY (3/3)
                        </button>
                        <button
                          type="button"
                          onClick={() => setPurgeStep(0)}
                          className="rounded-lg border border-zinc-700 px-3 py-1.5 text-zinc-200 hover:bg-zinc-800"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Portable Session Bundle (1-Click Cross-Mirror Transfer) */}
            <div className="mt-4 space-y-2.5 border-t border-zinc-800 pt-4">
              <div>
                <p className="text-xs font-medium text-zinc-200">
                  Portable Session Bundle (Cross-Mirror Transfer)
                </p>
                <p className="mt-0.5 text-[11px] text-zinc-500">
                  Passphrase-encrypted export (key, follows, mutes, mod packs, settings) to move
                  between any mirror or <span className="font-mono">zirp.html</span>.
                </p>
              </div>
              <input
                type="password"
                value={bundleExportPassphrase}
                onChange={(e) => setBundleExportPassphrase(e.target.value)}
                placeholder="Passphrase (min 8 chars) to encrypt export"
                autoComplete="new-password"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={bundleExporting || bundleExportPassphrase.trim().length < 8}
                  onClick={handleCopyEncryptedBundle}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-40"
                >
                  {bundleCopied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {bundleCopied ? 'Copied Bundle!' : 'Copy Bundle'}
                </button>
                <button
                  type="button"
                  disabled={bundleExporting || bundleExportPassphrase.trim().length < 8}
                  onClick={handleDownloadEncryptedBundle}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-zinc-700 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
                >
                  <Download className="h-3.5 w-3.5" />
                  Download .zirp
                </button>
              </div>
              {bundleExportError && <p className="text-xs text-rose-400">{bundleExportError}</p>}

              <form onSubmit={handleImportBundle} className="space-y-2 pt-1">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="import-bundle-input" className="text-xs text-zinc-400">
                    Import Session Bundle
                  </label>
                  <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-sky-400 hover:text-sky-300">
                    <Upload className="h-3 w-3" />
                    Load .zirp file
                    <input
                      type="file"
                      accept=".zirp,.txt,text/plain"
                      onChange={handleLoadBundleFile}
                      className="hidden"
                    />
                  </label>
                </div>
                <input
                  id="import-bundle-input"
                  type="password"
                  value={bundleImportInput}
                  onChange={(e) => {
                    setBundleImportInput(e.target.value);
                    setConfirmImportBundle(false);
                  }}
                  placeholder="Paste zirp-session-v1:… bundle"
                  autoComplete="off"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                />
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={bundleImportPassphrase}
                    onChange={(e) => setBundleImportPassphrase(e.target.value)}
                    placeholder="Bundle passphrase"
                    autoComplete="off"
                    className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-sky-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={
                      bundleImporting ||
                      !bundleImportInput.trim() ||
                      bundleImportPassphrase.trim().length < 8
                    }
                    className="shrink-0 rounded-lg bg-sky-500/20 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/30 disabled:opacity-40"
                  >
                    {confirmImportBundle ? 'Confirm Import' : 'Import'}
                  </button>
                </div>
                {confirmImportBundle && (
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
                    <span>Replaces local key, mutes, and settings on this origin.</span>
                    <button
                      type="button"
                      onClick={() => setConfirmImportBundle(false)}
                      className="shrink-0 underline hover:text-amber-100"
                    >
                      Cancel
                    </button>
                  </div>
                )}
                {bundleImportError && <p className="text-xs text-rose-400">{bundleImportError}</p>}
                {bundleImportDone && (
                  <p className="text-xs text-emerald-400">
                    Session bundle imported! Key, follows, mutes, and settings restored.
                  </p>
                )}
              </form>
            </div>

            <button
              type="button"
              onClick={closeKeyModal}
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
