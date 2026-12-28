#!/usr/bin/env node
import { createHash } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const APP_ID = 'zirp-p2p-v1';
export const TRYSTERO_LIB_NAME = 'Trystero';
export const VALID_SHARD_COUNTS = [16, 64, 128, 256];
export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.primal.net',
  'wss://relay.damus.io',
  'wss://relay.snort.social',
  'wss://yabu.me',
  'wss://nostr.bitcoiner.social',
];

const CONNECT_TIMEOUT_MS = 6_000;
const MAX_FRAME_BYTES = 65_536;
const SIGNAL_LOOKBACK_SEC = 60;

/**
 * Exact Trystero 0.27.0 topic derivation:
 * sha256(JSON.stringify(['Trystero', appId, roomId])) encoded as unpadded base64url.
 */
export function deriveTrysteroTopic(appId, roomId) {
  const plaintext = JSON.stringify([TRYSTERO_LIB_NAME, appId, roomId]);
  return createHash('sha256').update(plaintext, 'utf8').digest('base64url');
}

/**
 * Exact @trystero-p2p/nostr FNV-1a mapping from hashed topic string to ephemeral kind (20000..29999).
 */
export function topicToKind(topic) {
  let h = 2166136261;
  for (let i = 0; i < topic.length; i++) {
    h = Math.imul(h ^ topic.charCodeAt(i), 16777619);
  }
  return ((h >>> 0) % 10_000) + 20_000;
}

export function buildShardTopics(shardCount = 16, appId = APP_ID) {
  const shards = [];
  const topicToShard = new Map();
  const kindSet = new Set();

  for (let i = 0; i < shardCount; i++) {
    const shardId = `zirp-shard-${i}`;
    const topic = deriveTrysteroTopic(appId, shardId);
    const kind = topicToKind(topic);
    shards.push({ shardId, topic, kind });
    topicToShard.set(topic, shardId);
    kindSet.add(kind);
  }

  return {
    shards,
    topicToShard,
    topics: shards.map((s) => s.topic),
    kinds: Array.from(kindSet),
  };
}

function clampInt(raw, fallback, min, max) {
  const n = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function isValidWssRelay(raw) {
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === 'wss:' && !parsed.username && !parsed.password && !parsed.hash;
  } catch {
    return false;
  }
}

function validateSeedUrl(raw, allowRemote) {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Seed URL is empty');
  const parsed = new URL(trimmed);
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('Seed URL must not include credentials, query strings, or hash fragments');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (isLocal) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Local seed URL must use http:// or https://');
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  if (!allowRemote || parsed.protocol !== 'https:') {
    throw new Error(
      'Remote seed URL requires --allow-remote-seed and https:// (localhost allowed by default)'
    );
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

export function parseArgs(argv, env = process.env) {
  const opts = {
    listenSec: 15,
    hours: 24,
    shards: 16,
    relays: [...DEFAULT_NOSTR_RELAYS],
    seedUrl: null,
    allowRemoteSeed: false,
    json: false,
    help: false,
  };

  let seedUrlExplicit = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--allow-remote-seed') {
      opts.allowRemoteSeed = true;
    } else if (arg === '--listen' && argv[i + 1] !== undefined) {
      opts.listenSec = clampInt(argv[++i], 15, 3, 300);
    } else if (arg === '--hours' && argv[i + 1] !== undefined) {
      opts.hours = clampInt(argv[++i], 24, 1, 720);
    } else if (arg === '--shards' && argv[i + 1] !== undefined) {
      const n = Number.parseInt(argv[++i], 10);
      if (VALID_SHARD_COUNTS.includes(n)) {
        opts.shards = n;
      } else {
        throw new Error(`--shards must be one of: ${VALID_SHARD_COUNTS.join(', ')}`);
      }
    } else if (arg === '--relays' && argv[i + 1] !== undefined) {
      const parsed = argv[++i]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const valid = parsed.filter(isValidWssRelay);
      if (valid.length === 0) {
        throw new Error('--relays must contain at least one valid wss:// URL');
      }
      opts.relays = Array.from(new Set(valid));
    } else if (arg === '--seed-url' && argv[i + 1] !== undefined) {
      opts.seedUrl = argv[++i].trim();
      seedUrlExplicit = true;
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown or incomplete flag: ${arg}`);
    }
  }

  if (!seedUrlExplicit && env.SEED_URL && env.SEED_API_TOKEN) {
    opts.seedUrl = env.SEED_URL.trim();
  }

  return opts;
}

export function formatUsage() {
  return `ZIRP P2P Passive Network Stats Observer (read-only)

Usage:
  node scripts/network-stats.mjs [options]

Options:
  --listen <sec>        Live signaling listen window in seconds (default: 15, range: 3..300)
                        Tip: use --listen 65 to span a full 60s Trystero announce cycle.
  --hours <h>           Lookback window for #t:['zirp-bot'] posts (default: 24, range: 1..720)
  --shards <n>          Shard count to observe: 16 | 64 | 128 | 256 (default: 16)
  --relays <csv>        Comma-separated wss:// relays (default: DEFAULT_NOSTR_RELAYS)
  --seed-url <url>      Optional local zirp-seed-node URL (uses SEED_API_TOKEN from env)
  --allow-remote-seed   Allow remote https:// --seed-url
  --json                Output structured JSON report
  -h, --help            Show this help message
`;
}

function observeRelay(relayUrl, { listenSec, hours, shardConfig, nowSec }) {
  return new Promise((resolve) => {
    const startMs = Date.now();
    const result = {
      relay: relayUrl,
      status: 'error',
      latencyMs: null,
      eoseProfiles: false,
      eosePosts: false,
      eoseSignal: false,
      notices: [],
      profiles: [],
      posts: [],
      signals: [],
      error: null,
    };

    let ws;
    let settled = false;
    let connectTimer = null;
    let listenTimer = null;

    const finish = (statusOverride) => {
      if (settled) return;
      settled = true;
      if (connectTimer) clearTimeout(connectTimer);
      if (listenTimer) clearTimeout(listenTimer);
      if (statusOverride) result.status = statusOverride;
      try {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify(['CLOSE', 'bots-profiles']));
          ws.send(JSON.stringify(['CLOSE', 'bots-posts']));
          ws.send(JSON.stringify(['CLOSE', 'mesh-signal']));
          ws.close();
        }
      } catch {
        // Ignore socket teardown errors
      }
      resolve(result);
    };

    connectTimer = setTimeout(() => {
      if (result.latencyMs === null) {
        result.error = `connect timeout (${CONNECT_TIMEOUT_MS}ms)`;
        finish('timeout');
      }
    }, CONNECT_TIMEOUT_MS);

    try {
      ws = new WebSocket(relayUrl);
    } catch (err) {
      result.error = err instanceof Error ? err.message : 'failed to open WebSocket';
      finish('error');
      return;
    }

    ws.addEventListener('open', () => {
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }
      result.latencyMs = Date.now() - startMs;
      result.status = 'ok';

      try {
        ws.send(
          JSON.stringify([
            'REQ',
            'bots-profiles',
            { kinds: [0], '#t': ['zirp-bot'], limit: 200 },
          ])
        );
        ws.send(
          JSON.stringify([
            'REQ',
            'bots-posts',
            {
              kinds: [1],
              '#t': ['zirp-bot'],
              since: Math.max(0, nowSec - hours * 3600),
              limit: 500,
            },
          ])
        );
        ws.send(
          JSON.stringify([
            'REQ',
            'mesh-signal',
            {
              kinds: shardConfig.kinds,
              since: Math.max(0, nowSec - SIGNAL_LOOKBACK_SEC),
              '#x': shardConfig.topics,
            },
          ])
        );
      } catch (err) {
        result.error = err instanceof Error ? err.message : 'failed to send REQ';
        finish('error');
        return;
      }

      listenTimer = setTimeout(() => finish('ok'), listenSec * 1000);
    });

    ws.addEventListener('message', (msgEvent) => {
      const raw = typeof msgEvent.data === 'string' ? msgEvent.data : '';
      if (!raw || Buffer.byteLength(raw, 'utf8') > MAX_FRAME_BYTES) return;

      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return;
      }
      if (!Array.isArray(parsed)) return;

      const [type, subId, payload] = parsed;
      if (type === 'EOSE') {
        if (subId === 'bots-profiles') {
          result.eoseProfiles = true;
          try {
            ws.send(JSON.stringify(['CLOSE', 'bots-profiles']));
          } catch {}
        } else if (subId === 'bots-posts') {
          result.eosePosts = true;
          try {
            ws.send(JSON.stringify(['CLOSE', 'bots-posts']));
          } catch {}
        } else if (subId === 'mesh-signal') {
          result.eoseSignal = true;
        }
        return;
      }

      if (type === 'NOTICE' && typeof subId === 'string') {
        if (result.notices.length < 5) result.notices.push(`NOTICE: ${subId.slice(0, 140)}`);
        return;
      }

      if (type === 'CLOSED' && typeof subId === 'string') {
        const reason = typeof payload === 'string' ? payload : 'closed';
        if (result.notices.length < 5) result.notices.push(`CLOSED(${subId}): ${reason.slice(0, 140)}`);
        return;
      }

      if (type === 'EVENT' && payload && typeof payload === 'object') {
        if (subId === 'bots-profiles' && payload.kind === 0 && result.profiles.length < 500) {
          result.profiles.push(payload);
        } else if (subId === 'bots-posts' && payload.kind === 1 && result.posts.length < 1000) {
          result.posts.push(payload);
        } else if (subId === 'mesh-signal' && result.signals.length < 5000) {
          result.signals.push(payload);
        }
      }
    });

    ws.addEventListener('error', () => {
      if (result.latencyMs === null) {
        result.error = 'connection error';
        finish('error');
      } else if (!result.error) {
        result.error = 'socket error during listen';
      }
    });

    ws.addEventListener('close', () => {
      if (!settled) {
        if (result.latencyMs === null) {
          result.error = result.error ?? 'closed before open';
          finish('error');
        } else {
          finish('ok');
        }
      }
    });
  });
}

export function aggregateStats(relayResults, { listenSec, hours, shardConfig, nowSec }) {
  const profilesByPubkey = new Map();
  const postsById = new Map();
  const signalPeers = new Set();
  const signalEventsSeen = new Set();
  const shardPeers = new Map();
  const oneHourCutoff = nowSec - 3600;
  const windowCutoff = nowSec - hours * 3600;

  let totalSignalFrames = 0;

  for (const res of relayResults) {
    for (const ev of res.profiles ?? []) {
      if (!ev || typeof ev.pubkey !== 'string' || typeof ev.created_at !== 'number') continue;
      const prev = profilesByPubkey.get(ev.pubkey);
      if (!prev || ev.created_at > prev.created_at) {
        let name = '';
        let isBot = false;
        let hasOperator = false;
        try {
          const meta = JSON.parse(ev.content || '{}');
          if (meta && typeof meta === 'object') {
            if (typeof meta.name === 'string') name = meta.name.trim().slice(0, 64);
            isBot = Boolean(meta.bot);
            hasOperator = typeof meta.operator === 'string' && /^[0-9a-f]{64}$/i.test(meta.operator);
          }
        } catch {
          // Ignore malformed kind: 0 JSON
        }
        profilesByPubkey.set(ev.pubkey, {
          pubkey: ev.pubkey,
          created_at: ev.created_at,
          name,
          isBot,
          hasOperator,
        });
      }
    }

    for (const ev of res.posts ?? []) {
      if (
        !ev ||
        typeof ev.id !== 'string' ||
        typeof ev.pubkey !== 'string' ||
        typeof ev.created_at !== 'number'
      ) {
        continue;
      }
      if (ev.created_at < windowCutoff) continue;
      if (!postsById.has(ev.id)) {
        postsById.set(ev.id, {
          id: ev.id,
          pubkey: ev.pubkey,
          created_at: ev.created_at,
        });
      }
    }

    for (const ev of res.signals ?? []) {
      if (!ev || typeof ev !== 'object') continue;
      totalSignalFrames += 1;
      if (typeof ev.id === 'string') signalEventsSeen.add(ev.id);

      const xTag = Array.isArray(ev.tags)
        ? ev.tags.find((t) => Array.isArray(t) && t[0] === 'x' && typeof t[1] === 'string')
        : null;
      const shardId = xTag ? shardConfig.topicToShard.get(xTag[1]) ?? null : null;
      if (!shardId) continue;

      let peerKey = typeof ev.pubkey === 'string' ? `pk:${ev.pubkey}` : null;
      if (typeof ev.content === 'string') {
        try {
          const body = JSON.parse(ev.content);
          if (body && typeof body.peerId === 'string' && body.peerId.length > 0) {
            peerKey = body.peerId;
          }
        } catch {
          // Fallback to ev.pubkey when content isn't plain JSON (e.g. encrypted SDP)
        }
      }
      if (!peerKey) continue;

      signalPeers.add(peerKey);
      let set = shardPeers.get(shardId);
      if (!set) {
        set = new Set();
        shardPeers.set(shardId, set);
      }
      set.add(peerKey);
    }
  }

  let postsLastHour = 0;
  let latestPostTs = 0;
  const postCountByPubkey = new Map();
  for (const post of postsById.values()) {
    if (post.created_at >= oneHourCutoff) postsLastHour += 1;
    if (post.created_at > latestPostTs) latestPostTs = post.created_at;
    postCountByPubkey.set(post.pubkey, (postCountByPubkey.get(post.pubkey) ?? 0) + 1);
  }

  const operatorClaimedBots = Array.from(profilesByPubkey.values()).filter(
    (p) => p.hasOperator
  ).length;

  const topPosters = Array.from(postCountByPubkey.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([pubkey, count]) => {
      const profile = profilesByPubkey.get(pubkey);
      return {
        pubkey,
        shortPubkey: `${pubkey.slice(0, 8)}…${pubkey.slice(-6)}`,
        name: profile?.name || '(unnamed)',
        posts: count,
      };
    });

  const activeShards = Array.from(shardPeers.entries())
    .map(([shardId, set]) => ({ shardId, peers: set.size }))
    .sort((a, b) => b.peers - a.peers || a.shardId.localeCompare(b.shardId));

  return {
    observedAt: new Date(nowSec * 1000).toISOString(),
    listenSec,
    hours,
    shardCount: shardConfig.shards.length,
    relays: relayResults.map((r) => ({
      relay: r.relay,
      status: r.status,
      latencyMs: r.latencyMs,
      eoseProfiles: r.eoseProfiles,
      eosePosts: r.eosePosts,
      eoseSignal: r.eoseSignal,
      profilesSeen: r.profiles.length,
      postsSeen: r.posts.length,
      signalsSeen: r.signals.length,
      notices: r.notices,
      error: r.error,
    })),
    bots: {
      uniqueProfiles: profilesByPubkey.size,
      operatorClaimedProfiles: operatorClaimedBots,
      postsInWindow: postsById.size,
      postsLastHour,
      uniquePostingBots: postCountByPubkey.size,
      latestPostAt: latestPostTs > 0 ? new Date(latestPostTs * 1000).toISOString() : null,
      topPosters,
    },
    signaling: {
      uniqueOnlinePeers: signalPeers.size,
      uniqueSignalEvents: signalEventsSeen.size,
      totalSignalFrames,
      activeShardCount: activeShards.length,
      activeShards,
    },
  };
}

async function fetchSeedNodeInfo(seedUrl, apiToken, allowRemote) {
  if (!seedUrl) return null;
  let validatedUrl;
  try {
    validatedUrl = validateSeedUrl(seedUrl, allowRemote);
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'invalid seed URL' };
  }
  if (!apiToken) {
    return { error: 'SEED_API_TOKEN env var is required to query /info' };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5_000);
    const res = await fetch(`${validatedUrl}/info`, {
      headers: { Authorization: `Bearer ${apiToken}` },
      redirect: 'error',
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));

    if (!res.ok) {
      return { error: `HTTP ${res.status} from /info` };
    }
    const data = await res.json();
    return {
      url: validatedUrl,
      cached_events: data.cached_events,
      follows_count: data.follows_count,
      connected_peer_seeds: data.connected_peer_seeds,
      connected_relays: data.connected_relays,
      active_ws_subscribers: data.active_ws_subscribers,
      peer_events_accepted: data.peer_events_accepted,
      peer_events_rejected_invalid: data.peer_events_rejected_invalid,
      peer_events_dropped_rate_or_pow: data.peer_events_dropped_rate_or_pow,
      db_used_bytes: data.db_used_bytes,
    };
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'failed to fetch /info' };
  }
}

export function formatHumanReport(report) {
  const lines = [];
  lines.push(`ZIRP P2P Passive Network Stats (${report.observedAt})`);
  lines.push(
    `Window: ${report.hours}h bot history | ${report.listenSec}s live signaling | ${report.shardCount} shards`
  );
  lines.push('');

  lines.push('Relays:');
  for (const r of report.relays) {
    const latency = r.latencyMs !== null ? `${r.latencyMs}ms` : '-';
    const eose = `${r.eoseProfiles ? 'P' : '-'}${r.eosePosts ? 'M' : '-'}${r.eoseSignal ? 'S' : '-'}`;
    const errPart = r.error ? ` | error: ${r.error}` : '';
    const noticePart = r.notices.length > 0 ? ` | ${r.notices.join('; ')}` : '';
    lines.push(
      `  [${r.status.toUpperCase()}] ${r.relay} (${latency}, eose:${eose}) — profiles:${r.profilesSeen} posts:${r.postsSeen} signals:${r.signalsSeen}${errPart}${noticePart}`
    );
  }
  lines.push('');

  lines.push('Bot Activity (#t: zirp-bot):');
  lines.push(
    `  Unique bot profiles: ${report.bots.uniqueProfiles} (${report.bots.operatorClaimedProfiles} with operator claim)`
  );
  lines.push(
    `  Posts in last ${report.hours}h: ${report.bots.postsInWindow} (${report.bots.postsLastHour} in last 1h) from ${report.bots.uniquePostingBots} bot(s)`
  );
  lines.push(`  Latest bot post: ${report.bots.latestPostAt ?? 'none seen'}`);
  if (report.bots.topPosters.length > 0) {
    lines.push('  Top posting bots:');
    for (const p of report.bots.topPosters) {
      lines.push(`    - ${p.name} (${p.shortPubkey}): ${p.posts}`);
    }
  }
  lines.push('');

  lines.push(`Live WebRTC Signaling (${APP_ID}, ${report.shardCount} shards):`);
  lines.push(
    `  Unique online peers seen: ${report.signaling.uniqueOnlinePeers} (${report.signaling.uniqueSignalEvents} unique signal events)`
  );
  lines.push(
    `  Active shards: ${report.signaling.activeShardCount} / ${report.shardCount}`
  );
  if (report.signaling.activeShards.length > 0) {
    for (const s of report.signaling.activeShards) {
      lines.push(`    - ${s.shardId}: ${s.peers} peer(s)`);
    }
  }

  if (report.seedNode) {
    lines.push('');
    lines.push('Local Seed Node (/info):');
    if (report.seedNode.error) {
      lines.push(`  [ERROR] ${report.seedNode.error}`);
    } else {
      lines.push(
        `  cached_events:${report.seedNode.cached_events} follows:${report.seedNode.follows_count} peer_seeds:${report.seedNode.connected_peer_seeds} relays:${report.seedNode.connected_relays} ws_subs:${report.seedNode.active_ws_subscribers}`
      );
      lines.push(
        `  peer_events accepted:${report.seedNode.peer_events_accepted} rejected:${report.seedNode.peer_events_rejected_invalid} rate_dropped:${report.seedNode.peer_events_dropped_rate_or_pow} db_bytes:${report.seedNode.db_used_bytes}`
      );
    }
  }

  lines.push('');
  lines.push(
    'Note: Passive observer only sees the listed relays and default shard rooms (not private WebRTC posts or custom ws-fallback relays). Use --listen 65 for a full 60s Trystero announce cycle.'
  );
  return lines.join('\n');
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    console.error('Run with --help for usage.');
    process.exit(1);
  }

  if (opts.help) {
    console.log(formatUsage());
    return;
  }

  if (typeof WebSocket !== 'function') {
    console.error('Error: Node.js 22+ built-in WebSocket is required.');
    process.exit(1);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const shardConfig = buildShardTopics(opts.shards, APP_ID);

  const [relayResults, seedNode] = await Promise.all([
    Promise.all(
      opts.relays.map((relay) =>
        observeRelay(relay, {
          listenSec: opts.listenSec,
          hours: opts.hours,
          shardConfig,
          nowSec,
        })
      )
    ),
    fetchSeedNodeInfo(opts.seedUrl, process.env.SEED_API_TOKEN, opts.allowRemoteSeed),
  ]);

  const stats = aggregateStats(relayResults, {
    listenSec: opts.listenSec,
    hours: opts.hours,
    shardConfig,
    nowSec,
  });
  const report = seedNode ? { ...stats, seedNode } : stats;

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatHumanReport(report));
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  void main();
}
