import { AlertTriangle, Bot, Download, HelpCircle, Radio, Shield } from 'lucide-react';

export function AboutFaqTab() {
  return (
    <div className="space-y-5 p-4 text-[13px] leading-relaxed text-zinc-300">
      {/* About Tweeter */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <Radio className="h-4 w-4 text-sky-400" />
          <h2>About Tweeter P2P</h2>
        </div>
        <p className="mt-2 text-zinc-300">
          Tweeter P2P is a serverless, browser-first, strictly text-only microblogging network. There
          is no central database, no company server, and no account sign-up. Your{' '}
          <span className="font-mono text-zinc-200">secp256k1</span> keypair and posts live locally
          in your browser&apos;s <span className="font-mono text-zinc-200">IndexedDB</span>, while
          notes sync directly peer-to-peer over sharded WebRTC DataChannels with Negentropy set
          reconciliation.
        </p>
        <p className="mt-2 text-zinc-400">
          Every post is plain text (up to 500 characters) with zero links, domains, IP addresses, or
          images—keeping the feed fast, verifiable, and resistant to phishing.
        </p>
      </section>

      {/* WebRTC IP Privacy Warning */}
      <section className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-amber-200">
          <AlertTriangle className="h-4 w-4 text-amber-400" />
          <h2>Network Privacy &amp; WebRTC IP Visibility</h2>
        </div>
        <p className="mt-2 text-amber-100/90">
          <strong>Your IP address is visible to connected peers over WebRTC.</strong> Because peers
          connect directly browser-to-browser without a central proxy, any peer in your active mesh
          shard can see your public IP address during ICE/WebRTC handshakes.
        </p>
        <p className="mt-2 text-amber-100/80">
          If you want to disassociate your IP address from your{' '}
          <span className="font-mono">npub</span> identity or physical location,{' '}
          <strong>use a trusted VPN</strong> (or a privacy-hardened browser/routing setup) before
          connecting to the mesh.
        </p>
      </section>

      {/* Moderation Rules */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <Shield className="h-4 w-4 text-emerald-400" />
          <h2>Moderation &amp; Anti-Spam Rules</h2>
        </div>
        <ul className="mt-2.5 list-disc space-y-1.5 pl-4 text-zinc-300">
          <li>
            <strong>Strict text-only sanitizer:</strong> URLs,{' '}
            <span className="font-mono text-zinc-200">www.</span> links, bare domains, IPv4
            addresses, and invisible/bidi Unicode overrides are rejected before signing and before
            ingesting events from peers.
          </li>
          <li>
            <strong>2-Hop Web of Trust:</strong> Your client exclusively shows authors you follow
            (1-hop) and authors they follow (2-hop) to filter out Sybil spam without central
            moderators.
          </li>
          <li>
            <strong>NIP-13 Proof-of-Work &amp; rate limits:</strong> Configurable PoW difficulty for
            unknown peers, per-peer ingress caps, and automatic temporary peer bans for abusive
            traffic.
          </li>
          <li>
            <strong>Private mutes &amp; mod packs:</strong> Your mute list (
            <span className="font-mono text-zinc-200">kind: 10000</span>) is NIP-44 encrypted inside
            the crypto worker and never gossiped publicly. You can also file NIP-56 reports or
            subscribe to NIP-32 mod packs in the <strong>Safety</strong> tab.
          </li>
        </ul>
      </section>

      {/* What the Bots Tab Is For */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <Bot className="h-4 w-4 text-amber-400" />
          <h2>What the Bots Tab Is For</h2>
        </div>
        <p className="mt-2 text-zinc-300">
          Automated accounts (marked with bot metadata or flagged by cadence heuristics) are{' '}
          <strong>hidden from your Home timeline by default</strong> so automated streams don&apos;t
          crowd out human conversations.
        </p>
        <p className="mt-2 text-zinc-400">
          Use the <strong>Bots</strong> tab to inspect discovered automated feeds—such as market
          tickers, status monitors, or headless Rust seed-node publishers—and explicitly opt in with{' '}
          <strong>Follow Bot</strong> when you want their posts in your feed.
        </p>
      </section>

      {/* FAQ */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <HelpCircle className="h-4 w-4 text-sky-400" />
          <h2>Frequently Asked Questions</h2>
        </div>
        <dl className="mt-3 space-y-3">
          <div>
            <dt className="font-semibold text-zinc-100">
              Can I install Tweeter as a PWA (Progressive Web App)?
            </dt>
            <dd className="mt-0.5 text-zinc-400">
              Yes. When opened over <span className="font-mono text-zinc-300">https://</span> (such
              as Cloudflare Pages) or <span className="font-mono text-zinc-300">localhost</span>,
              you can install it from your browser&apos;s Install / Add to Home Screen menu. The
              built-in Service Worker caches the app shell so it launches even if the host goes
              offline.
            </dd>
          </div>
          <div>
            <dt className="font-semibold text-zinc-100">
              Can anyone host or mirror this page?
            </dt>
            <dd className="mt-0.5 text-zinc-400">
              Yes. Because there is no central backend, anyone can host the static{' '}
              <span className="font-mono text-zinc-300">web/dist/</span> build on any HTTPS static
              host. All mirrors join the same P2P network and interoperate seamlessly.
            </dd>
          </div>
          <div>
            <dt className="font-semibold text-zinc-100">
              Why does hovering over the peer count say &ldquo;leader&rdquo; or &ldquo;synced&rdquo;?
            </dt>
            <dd className="mt-0.5 text-zinc-400">
              To avoid duplicate WebRTC connections, tabs in the same browser profile elect one{' '}
              <strong>leader</strong> tab via <span className="font-mono">navigator.locks</span> and
              share events through <span className="font-mono">IndexedDB</span> and{' '}
              <span className="font-mono">BroadcastChannel</span>. Open an Incognito window or a
              second browser to test two independent P2P peers.
            </dd>
          </div>
          <div>
            <dt className="font-semibold text-zinc-100">
              What happens if I clear my browser data?
            </dt>
            <dd className="mt-0.5 text-zinc-400">
              Your local key and cached posts are stored only in this browser. Open the key button in
              the top-right header to reveal and back up your{' '}
              <span className="font-mono text-zinc-300">nsec</span> secret key before clearing site
              data.
            </dd>
          </div>
          <div>
            <dt className="font-semibold text-zinc-100">
              Running a large account (10K+ followers) or community relay?
            </dt>
            <dd className="mt-0.5 text-zinc-400">
              Each browser tab caps direct WebRTC links automatically via Trystero&apos;s{' '}
              <span className="font-mono text-zinc-300">scale()</span> overlay. For high-follower
              feeds or offline delivery, turn on <strong>Hybrid Nostr relay sync</strong> under{' '}
              <strong>Safety &rarr; Advanced / Network</strong>. Creators and communities can also
              host a standard Nostr relay (such as <span className="font-mono text-zinc-300">strfry</span>{' '}
              or <span className="font-mono text-zinc-300">nostr-rs-relay</span> over{' '}
              <span className="font-mono text-zinc-300">wss://</span>) and point the self-hosted
              WebSocket relay setting to it (see <span className="font-mono text-zinc-300">SCALABILITY.md</span>{' '}
              in the project repository).
            </dd>
          </div>
        </dl>
      </section>

      {/* Portable Offline Mirror (Single-File HTML) */}
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
          <Download className="h-4 w-4 text-sky-400" />
          <h2>Portable Offline Mirror (Email / AirDrop)</h2>
        </div>
        <p className="mt-2 text-zinc-400">
          Download a self-contained single-file copy (<span className="font-mono text-zinc-300">tweeter.html</span>)
          to share via AirDrop, email, or USB. Opening a local file starts a fresh browser storage—paste
          your <span className="font-mono text-zinc-300">nsec</span> in Identity &amp; Profile to
          restore your account.
        </p>
        <a
          href="/tweeter.html"
          download="tweeter.html"
          className="mt-3 inline-flex items-center gap-2 rounded-lg border border-zinc-700 bg-zinc-950 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-sky-500/50 hover:text-sky-300"
        >
          <Download className="h-3.5 w-3.5 text-sky-400" />
          Download Offline App (tweeter.html)
        </a>
      </section>
    </div>
  );
}
