import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { hashTopic } from '../web/node_modules/@trystero-p2p/core/dist/crypto.mjs';
import { topicToKind as trysteroTopicToKind } from '../web/node_modules/@trystero-p2p/nostr/dist/protocol.mjs';
import {
  APP_ID,
  DEFAULT_NOSTR_RELAYS,
  aggregateStats,
  buildShardTopics,
  deriveTrysteroTopic,
  formatHumanReport,
  parseArgs,
  topicToKind,
} from './network-stats.mjs';

describe('network-stats: Trystero 0.27.0 signaling parity', () => {
  it('matches @trystero-p2p/core hashTopic and @trystero-p2p/nostr topicToKind exactly', async () => {
    for (const roomId of ['zirp-shard-0', 'zirp-shard-7', 'zirp-shard-15']) {
      const expectedTopic = await hashTopic(JSON.stringify(['Trystero', APP_ID, roomId]));
      const actualTopic = deriveTrysteroTopic(APP_ID, roomId);
      assert.equal(actualTopic, expectedTopic);

      const expectedKind = trysteroTopicToKind(expectedTopic);
      const actualKind = topicToKind(actualTopic);
      assert.equal(actualKind, expectedKind);
    }
  });
});

describe('network-stats: parseArgs', () => {
  it('uses sensible defaults and clamps numeric flags', () => {
    const defaults = parseArgs([], {});
    assert.equal(defaults.listenSec, 15);
    assert.equal(defaults.hours, 24);
    assert.equal(defaults.shards, 16);
    assert.deepEqual(defaults.relays, DEFAULT_NOSTR_RELAYS);
    assert.equal(defaults.seedUrl, null);
    assert.equal(defaults.json, false);

    const custom = parseArgs(
      [
        '--listen',
        '999',
        '--hours',
        '0',
        '--shards',
        '64',
        '--relays',
        'wss://relay.one,http://insecure.bad,wss://relay.two',
        '--json',
      ],
      {}
    );
    assert.equal(custom.listenSec, 300);
    assert.equal(custom.hours, 1);
    assert.equal(custom.shards, 64);
    assert.deepEqual(custom.relays, ['wss://relay.one', 'wss://relay.two']);
    assert.equal(custom.json, true);

    assert.throws(() => parseArgs(['--shards', '99'], {}), /--shards/);
    assert.throws(() => parseArgs(['--relays', 'http://bad.example'], {}), /wss:\/\//);
  });

  it('picks up SEED_URL only when SEED_API_TOKEN is also present', () => {
    assert.equal(
      parseArgs([], { SEED_URL: 'http://127.0.0.1:8787' }).seedUrl,
      null
    );
    assert.equal(
      parseArgs([], { SEED_URL: 'http://127.0.0.1:8787', SEED_API_TOKEN: 'tok-1234567890123456' })
        .seedUrl,
      'http://127.0.0.1:8787'
    );
  });
});

describe('network-stats: aggregateStats', () => {
  it('deduplicates bot profiles, posts, and live signaling peers across relays', () => {
    const nowSec = 1_700_000_000;
    const shardConfig = buildShardTopics(16, APP_ID);
    const shard0 = shardConfig.shards[0];
    const shard3 = shardConfig.shards[3];
    const botA = 'a'.repeat(64);
    const botB = 'b'.repeat(64);
    const opHex = 'c'.repeat(64);

    const relayResults = [
      {
        relay: 'wss://relay.one',
        status: 'ok',
        latencyMs: 120,
        eoseProfiles: true,
        eosePosts: true,
        eoseSignal: true,
        notices: [],
        error: null,
        profiles: [
          {
            pubkey: botA,
            created_at: nowSec - 500,
            content: JSON.stringify({ name: 'OldName', bot: true }),
          },
          {
            pubkey: botB,
            created_at: nowSec - 100,
            content: JSON.stringify({ name: 'BotB', bot: true, operator: opHex }),
          },
        ],
        posts: [
          { id: '1'.repeat(64), pubkey: botA, created_at: nowSec - 300 },
          { id: '2'.repeat(64), pubkey: botB, created_at: nowSec - 7200 },
          { id: '3'.repeat(64), pubkey: botA, created_at: nowSec - 100_000 }, // outside 24h
        ],
        signals: [
          {
            id: 's1',
            pubkey: '1'.repeat(64),
            tags: [['x', shard0.topic]],
            content: JSON.stringify({ peerId: 'peer-alpha', nonce: '1' }),
          },
          {
            id: 's2',
            pubkey: '2'.repeat(64),
            tags: [['x', shard3.topic]],
            content: JSON.stringify({ peerId: 'peer-alpha', nonce: '2' }),
          },
        ],
      },
      {
        relay: 'wss://relay.two',
        status: 'ok',
        latencyMs: 240,
        eoseProfiles: true,
        eosePosts: true,
        eoseSignal: true,
        notices: [],
        error: null,
        profiles: [
          {
            pubkey: botA,
            created_at: nowSec - 10,
            content: JSON.stringify({ name: 'NewBotA', bot: true }),
          },
        ],
        posts: [
          // Duplicate post ID seen on second relay
          { id: '1'.repeat(64), pubkey: botA, created_at: nowSec - 300 },
          { id: '4'.repeat(64), pubkey: botA, created_at: nowSec - 120 },
        ],
        signals: [
          // Duplicate peer-alpha on shard0 + new peer-beta on shard0
          {
            id: 's1',
            pubkey: '1'.repeat(64),
            tags: [['x', shard0.topic]],
            content: JSON.stringify({ peerId: 'peer-alpha', nonce: '1' }),
          },
          {
            id: 's3',
            pubkey: '3'.repeat(64),
            tags: [['x', shard0.topic]],
            content: JSON.stringify({ peerId: 'peer-beta', nonce: '3' }),
          },
        ],
      },
    ];

    const report = aggregateStats(relayResults, {
      listenSec: 15,
      hours: 24,
      shardConfig,
      nowSec,
    });

    assert.equal(report.bots.uniqueProfiles, 2);
    assert.equal(report.bots.operatorClaimedProfiles, 1);
    assert.equal(report.bots.postsInWindow, 3);
    assert.equal(report.bots.postsLastHour, 2);
    assert.equal(report.bots.uniquePostingBots, 2);
    assert.equal(report.bots.topPosters[0].name, 'NewBotA');
    assert.equal(report.bots.topPosters[0].posts, 2);

    assert.equal(report.signaling.uniqueOnlinePeers, 2);
    assert.equal(report.signaling.uniqueSignalEvents, 3);
    assert.equal(report.signaling.activeShardCount, 2);
    assert.deepEqual(report.signaling.activeShards, [
      { shardId: 'zirp-shard-0', peers: 2 },
      { shardId: 'zirp-shard-3', peers: 1 },
    ]);

    const formatted = formatHumanReport(report);
    assert.match(formatted, /NewBotA/);
    assert.match(formatted, /Unique online peers seen: 2/);
  });
});
