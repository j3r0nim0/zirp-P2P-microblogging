import { useEffect, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { Ban, Network, Shield, Sliders, Trash2, Users } from 'lucide-react';
import { db, updateSettings } from '../lib/db';
import { decodePubkeyInput } from '../lib/handles';
import type { ActiveIdentity } from '../lib/keystore';
import { mesh } from '../lib/mesh';
import {
  addToLocalBlacklist,
  removeFromLocalBlacklist,
  subscribeModPack,
  unsubscribeModPack,
} from '../lib/moderation';
import {
  APAC_BACKUP_ICE_SERVERS_TEXT,
  parseIceServersInput,
} from '../lib/shards';
import type { AppSettings } from '../types/nostr';

interface ModerationTabProps {
  settings: AppSettings;
  identity: ActiveIdentity | null;
}

export function ModerationTab({ settings, identity }: ModerationTabProps) {
  const [wordInput, setWordInput] = useState('');
  const [modPubkey, setModPubkey] = useState('');
  const [modName, setModName] = useState('');
  const [modError, setModError] = useState<string | null>(null);
  const [wsUrl, setWsUrl] = useState(settings.wsRelayFallbackUrl);
  const [wsSavedMsg, setWsSavedMsg] = useState<string | null>(null);
  const [iceInput, setIceInput] = useState(settings.customIceServers ?? '');
  const [iceSavedMsg, setIceSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    setWsUrl(settings.wsRelayFallbackUrl ?? '');
  }, [settings.wsRelayFallbackUrl]);

  useEffect(() => {
    setIceInput(settings.customIceServers ?? '');
  }, [settings.customIceServers]);

  const blacklist = useLiveQuery(() => db.blacklist.toArray(), [], []);
  const modPacks = useLiveQuery(() => db.mod_packs.toArray(), [], []);

  async function handleAddKeyword(e: React.FormEvent) {
    e.preventDefault();
    if (!wordInput.trim()) return;
    await addToLocalBlacklist(wordInput, 'word');
    if (identity) await mesh.syncMuteList(identity);
    setWordInput('');
  }

  async function handleAddModPack(e: React.FormEvent) {
    e.preventDefault();
    setModError(null);
    const decoded = decodePubkeyInput(modPubkey);
    if (!decoded) {
      setModError('Enter a valid npub1… or 64-char hex pubkey.');
      return;
    }
    await subscribeModPack(decoded, modName);
    setModPubkey('');
    setModName('');
  }

  async function handleRemoveBlacklist(key: string) {
    await removeFromLocalBlacklist(key);
    if (identity) await mesh.syncMuteList(identity);
  }

  return (
    <div className="space-y-6 p-4 text-sm">
      {/* Anti-Sybil & Bot Settings */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
        <h3 className="flex items-center gap-2 font-semibold text-zinc-100">
          <Sliders className="h-4 w-4 text-sky-400" />
          Anti-Sybil, PoW &amp; Bot Controls
        </h3>

        <div className="mt-3 space-y-3 text-xs">
          <label className="flex items-center justify-between gap-3">
            <span className="text-zinc-300">Hide unfollowed bots (Human-first default)</span>
            <input
              type="checkbox"
              checked={settings.hideUnfollowedBots}
              onChange={(e) => updateSettings({ hideUnfollowedBots: e.target.checked })}
              className="h-4 w-4 accent-sky-500"
            />
          </label>

          <label className="flex items-center justify-between gap-3">
            <span className="text-zinc-300">Allow unfollowed bot discovery over gossip</span>
            <input
              type="checkbox"
              checked={settings.enableBotDiscovery}
              onChange={(e) => updateSettings({ enableBotDiscovery: e.target.checked })}
              className="h-4 w-4 accent-sky-500"
            />
          </label>

          <label className="flex items-center justify-between gap-3">
            <span className="text-zinc-300">
              Require NIP-13 PoW for unknown keys ({settings.humanPowBits}b human / {settings.botPowBits}b bot)
            </span>
            <input
              type="checkbox"
              checked={settings.requirePowForUnknown}
              onChange={(e) => updateSettings({ requirePowForUnknown: e.target.checked })}
              className="h-4 w-4 accent-sky-500"
            />
          </label>
        </div>
      </section>

      {/* Personal Inbound Blacklist (kind: 10000) */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
        <h3 className="flex items-center gap-2 font-semibold text-zinc-100">
          <Ban className="h-4 w-4 text-rose-400" />
          Personal Inbound Blacklist (NIP-44 Encrypted)
        </h3>
        <p className="mt-1 text-xs text-zinc-400">
          Packets matching any muted pubkey, thread, or keyword are dropped in the worker—never stored or relayed.
        </p>

        <form onSubmit={handleAddKeyword} className="mt-3 flex gap-2">
          <input
            type="text"
            value={wordInput}
            onChange={(e) => setWordInput(e.target.value)}
            placeholder="Mute a keyword…"
            className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            className="rounded-lg bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/30"
          >
            Mute Word
          </button>
        </form>

        {blacklist.length > 0 && (
          <ul className="mt-3 divide-y divide-zinc-800/70">
            {blacklist.map((entry) => (
              <li key={entry.key} className="flex items-center justify-between gap-2 py-2 text-xs">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <span className="shrink-0 rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                    {entry.type}
                  </span>
                  <span className="truncate font-mono text-zinc-200">{entry.key}</span>
                </div>
                <button
                  type="button"
                  onClick={() => handleRemoveBlacklist(entry.key)}
                  className="shrink-0 rounded p-1.5 text-zinc-400 hover:text-rose-400"
                  aria-label={`Unmute ${entry.key}`}
                  title="Unmute"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Subscribable Community Mod Packs (NIP-32 kind: 1985) */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
        <h3 className="flex items-center gap-2 font-semibold text-zinc-100">
          <Shield className="h-4 w-4 text-emerald-400" />
          Community Mod Packs (NIP-32)
        </h3>
        <p className="mt-1 text-xs text-zinc-400">
          Subscribe to trusted moderator pubkeys to automatically quarantine labeled spam or disguised bots. Unsubscribing reverses their labels immediately.
        </p>

        <form onSubmit={handleAddModPack} className="mt-3 flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={modName}
            onChange={(e) => setModName(e.target.value)}
            placeholder="Label (e.g. Anti-Spam Pack)"
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-sky-500 focus:outline-none sm:w-40"
          />
          <input
            type="text"
            value={modPubkey}
            onChange={(e) => setModPubkey(e.target.value)}
            placeholder="Moderator npub1… or hex pubkey…"
            className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-200 focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            className="rounded-lg bg-emerald-500/20 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/30"
          >
            Subscribe
          </button>
        </form>
        {modError && <p className="mt-1.5 text-xs text-rose-400">{modError}</p>}

        {modPacks.length > 0 && (
          <ul className="mt-3 divide-y divide-zinc-800/70">
            {modPacks.map((pack) => (
              <li key={pack.pubkey} className="flex items-center justify-between gap-2 py-2 text-xs">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <Users className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span className="truncate font-medium text-zinc-200">{pack.name}</span>
                  <span className="truncate font-mono text-zinc-500">
                    {pack.pubkey.slice(0, 12)}…
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => unsubscribeModPack(pack.pubkey)}
                  className="shrink-0 rounded px-2 py-1 text-zinc-400 hover:text-rose-400"
                >
                  Unsubscribe
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Collapsible Advanced / Network Settings */}
      <details className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
        <summary className="flex cursor-pointer items-center gap-2 font-semibold text-zinc-100 select-none">
          <Network className="h-4 w-4 text-sky-400" />
          Advanced / Network (Signaling &amp; STUN / TURN)
        </summary>

        <div className="mt-3 space-y-4 text-xs">
          <div>
            <label className="flex items-center justify-between gap-3">
              <span className="text-zinc-300">
                Hybrid Nostr relay sync (mirror &amp; fetch followed posts via WebSocket relays)
              </span>
              <input
                type="checkbox"
                checked={Boolean(settings.enableHybridRelaySync)}
                onChange={(e) => {
                  const enabled = e.target.checked;
                  void updateSettings({ enableHybridRelaySync: enabled });
                  mesh.setHybridRelaySync(enabled);
                }}
                className="h-4 w-4 accent-sky-500"
              />
            </label>
            <p className="mt-1 text-[11px] text-zinc-500">
              Mirrors your public posts to active WebSocket relays and fetches missed posts from
              people you follow—helpful for offline delivery and large follower counts. Private mute
              lists (kind: 10000) are never sent.
            </p>
          </div>

          <div className="border-t border-zinc-800 pt-3">
            <label className="flex items-center justify-between gap-3">
              <span className="text-zinc-300">Use self-hosted WebSocket signaling fallback</span>
              <input
                type="checkbox"
                checked={settings.useWsRelayFallback}
                onChange={(e) => updateSettings({ useWsRelayFallback: e.target.checked })}
                className="h-4 w-4 accent-sky-500"
              />
            </label>
            <div className="mt-2 flex items-center gap-2">
              <input
                type="text"
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                placeholder="wss://relay.yourdomain.example"
                className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  void updateSettings({ wsRelayFallbackUrl: wsUrl });
                  setWsSavedMsg('Saved! Reload tab to apply.');
                }}
                className="shrink-0 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-700"
              >
                Save URL
              </button>
            </div>
            {wsSavedMsg && (
              <p role="status" aria-live="polite" className="mt-1 text-[11px] text-sky-400">
                {wsSavedMsg}
              </p>
            )}
          </div>

          <div className="border-t border-zinc-800 pt-3">
            <label className="flex items-center justify-between gap-3">
              <span className="text-zinc-300">Use custom STUN / TURN (ICE) servers</span>
              <input
                type="checkbox"
                checked={Boolean(settings.useCustomIceServers)}
                onChange={(e) => {
                  void updateSettings({ useCustomIceServers: e.target.checked });
                  setIceSavedMsg('Reload tab to apply ICE server changes.');
                }}
                className="h-4 w-4 accent-sky-500"
              />
            </label>
            <p className="mt-1 text-[11px] font-medium text-sky-400">
              {settings.useCustomIceServers
                ? `Active: Custom list (${parseIceServersInput(settings.customIceServers ?? '').length} server(s))${settings.forceTurnRelay ? ' (TURN relay-only)' : ''}`
                : 'Active: Default STUN (Cloudflare, Nextcloud, Google) — custom list below is inactive.'}
            </p>
            <p className="mt-1 text-[11px] text-zinc-500">
              ICE pings are sent to every configured STUN/TURN provider (including the default
              Cloudflare, Nextcloud, and Google STUN servers), exposing your public IP to them. Add
              one entry per line (optionally{' '}
              <span className="font-mono">turns:host:443 | user | pass</span> for CGNAT/TCP fallback).
            </p>
            <label className="mt-2 flex cursor-pointer items-center justify-between gap-3 py-1">
              <span className="text-zinc-300">
                Force TURN relay only (hide local/public IP from peers)
              </span>
              <input
                type="checkbox"
                disabled={!settings.useCustomIceServers}
                checked={Boolean(settings.forceTurnRelay)}
                onChange={(e) => {
                  void updateSettings({ forceTurnRelay: e.target.checked });
                  setIceSavedMsg('Reload tab to apply ICE transport policy.');
                }}
                className="h-4 w-4 accent-sky-500 disabled:opacity-40"
              />
            </label>
            <textarea
              rows={3}
              disabled={!settings.useCustomIceServers}
              value={iceInput}
              onChange={(e) => setIceInput(e.target.value)}
              placeholder={'stun:stun.cloudflare.com:3478\nturns:turn.yourdomain.example:443 | user | pass'}
              className="mt-2 w-full rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 focus:border-sky-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
            />
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!settings.useCustomIceServers}
                onClick={() => {
                  const parsed = parseIceServersInput(iceInput);
                  void updateSettings({ customIceServers: iceInput });
                  setIceSavedMsg(
                    iceInput.trim()
                      ? `Saved ${parsed.length} ICE server(s). Reload tab to apply.`
                      : 'Cleared custom list (using default STUN servers).'
                  );
                }}
                className="rounded-lg bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Save ICE Servers
              </button>
              <button
                type="button"
                onClick={() => {
                  setIceInput(APAC_BACKUP_ICE_SERVERS_TEXT);
                  void updateSettings({
                    customIceServers: APAC_BACKUP_ICE_SERVERS_TEXT,
                    useCustomIceServers: true,
                  });
                  setIceSavedMsg('Loaded APAC / China backup STUN preset. Reload tab to apply.');
                }}
                className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-300 hover:border-zinc-700 hover:text-zinc-100"
              >
                Load APAC / China Backup
              </button>
              <button
                type="button"
                onClick={() => {
                  setIceInput('');
                  void updateSettings({ customIceServers: '', useCustomIceServers: false });
                  setIceSavedMsg('Reset to default multi-region STUN servers.');
                }}
                className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 hover:text-zinc-200"
              >
                Reset Defaults
              </button>
              {iceSavedMsg && (
                <span role="status" aria-live="polite" className="text-[11px] text-sky-400">
                  {iceSavedMsg}
                </span>
              )}
            </div>
          </div>
        </div>
      </details>
    </div>
  );
}
