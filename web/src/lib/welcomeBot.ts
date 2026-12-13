import { db, getSettings, updateSettings } from './db';

/**
 * Deterministic 64-char hex pubkey for the local-only Tweeter Guide bot.
 * Never gossiped over WebRTC; unfollowing it hides all onboarding posts.
 */
export const WELCOME_BOT_PUBKEY =
  '0000000000000000000000000000000000000000000000000000000000000001';

const WELCOME_MESSAGES = [
  'Welcome to Tweeter P2P! There is no central server or global firehose here—your feed is 100% Web of Trust (people you follow and friends-of-friends). Unfollow me anytime once you have added your friends.',
  'Your account lives in this browser. Open your key button in the top-right to set a display name, copy your ?follow= invite link, or back up your secret key (nsec) so you can restore your account on any mirror.',
  'Privacy note: Peer-to-peer WebRTC connections reveal your IP address to connected peers. If you want to separate your IP from your account, use a trusted VPN before connecting.',
  'All posts are plain text with zero links. You can mute keywords or accounts privately, flag spam in the Moderation tab, and follow automated feeds in the Bots tab.',
];

/**
 * Seeds the local Tweeter Guide bot once on first launch (when the user has
 * no follows yet) so Day-1 timelines are helpful instead of blank.
 */
export async function seedWelcomeBotIfFirstRun(myPubkey: string): Promise<void> {
  const settings = await getSettings();
  if (settings.welcomeBotSeeded) return;

  const existingFollows = await db.follows.where('follower').equals(myPubkey).count();
  if (existingFollows > 0) {
    await updateSettings({ welcomeBotSeeded: true });
    return;
  }

  const now = Math.floor(Date.now() / 1000);

  await db.profiles.put({
    pubkey: WELCOME_BOT_PUBKEY,
    name: 'Tweeter Guide',
    about: 'Built-in onboarding guide. Unfollow anytime.',
    bot: true,
    updated_at: now,
  });

  await db.follows.put({
    id: `${myPubkey}:${WELCOME_BOT_PUBKEY}`,
    follower: myPubkey,
    target: WELCOME_BOT_PUBKEY,
    hop: 1,
    added_at: now,
  });

  // Insert in reverse chronological order so Post 1 appears at the top
  for (let i = 0; i < WELCOME_MESSAGES.length; i++) {
    const idHex = (i + 1).toString(16).padStart(64, '0');
    const ts = now - i * 5;
    await db.events.put({
      id: idHex,
      pubkey: WELCOME_BOT_PUBKEY,
      created_at: ts,
      received_at: ts,
      kind: 1,
      tags: [['bot', 'true']],
      content: WELCOME_MESSAGES[i],
      sig: '0'.repeat(128),
      pow_bits: 0,
      is_bot: true,
    });
  }

  await updateSettings({ welcomeBotSeeded: true });
}
