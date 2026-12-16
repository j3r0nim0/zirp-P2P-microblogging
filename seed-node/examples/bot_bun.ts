/**
 * Zero-dependency Bun / Node 22+ TypeScript starter bot for the ZIRP Seed Node.
 *
 * Usage:
 *   export SEED_URL="http://127.0.0.1:8787"
 *   export SEED_API_TOKEN="your-local-token"
 *
 *   # Bun:
 *   bun run seed-node/examples/bot_bun.ts --info
 *   bun run seed-node/examples/bot_bun.ts --events
 *   bun run seed-node/examples/bot_bun.ts --post "Pure text market pulse: calm session."
 *   bun run seed-node/examples/bot_bun.ts --follow npub1...
 *
 *   # Node 22+:
 *   node --experimental-strip-types seed-node/examples/bot_bun.ts --info
 */

interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

interface InfoResponse {
  pubkey_hex: string;
  npub: string;
  cached_events: number;
  follows_count: number;
  invite_url: string;
}

interface BotPostResponse {
  accepted: boolean;
  event: NostrEvent;
  cached_events: number;
}

const DEFAULT_SEED_URL = "http://127.0.0.1:8787";
const MAX_POST_CHARS = 500;

function printUsage(): void {
  const usage = [
    "Usage: bot_bun.ts [--info | --events | --post \"<msg>\" | --follow <npub|hex>]",
    "",
    "Environment:",
    "  SEED_API_TOKEN   Required Bearer token for the Seed Node API",
    `  SEED_URL         Seed Node base URL (default: ${DEFAULT_SEED_URL})`,
    "",
    "Flags:",
    "  --info                  Fetch bot pubkey, npub, cache stats, and invite URL (GET /info)",
    "  --events                Fetch recent cached NIP-01 events (GET /events)",
    "  --post \"<msg>\"          Publish a plain-text kind:1 note (<= 500 chars, no links) (POST /post)",
    "  --follow <npub|hex>     Follow an npub or 64-char hex pubkey (POST /follow)",
    "  -h, --help              Show this help message",
  ].join("\n");
  console.log(usage);
}

function isPrivateOrReservedHost(rawHost: string): boolean {
  const host = rawHost.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (
    !host ||
    host.includes("%") ||
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "::" ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }
  if (
    /^0\./.test(host) ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)
  ) {
    return true;
  }
  const m172 = /^172\.(\d{1,3})\./.exec(host);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (
    host.startsWith("::") ||
    /^(?:fc|fd)[0-9a-f]{2}:/i.test(host) ||
    /^fe80:/i.test(host) ||
    /^64:ff9b:/i.test(host) ||
    /^2002:/i.test(host) ||
    /^2001:(?:0{0,4}|db8):/i.test(host) ||
    /^(?:0{1,4}:){5}ffff:/i.test(host) ||
    /^(?:0{1,4}:){6}[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(host)
  ) {
    return true;
  }
  return false;
}

function sanitizeLogText(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").trim().slice(0, 300);
}

function normalizeSeedUrl(raw: string | undefined): string {
  const candidate = (raw ?? DEFAULT_SEED_URL).trim();
  if (!candidate) {
    console.error("Error: SEED_URL cannot be empty.");
    process.exit(2);
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    console.error(`Error: invalid SEED_URL "${sanitizeLogText(candidate)}".`);
    process.exit(2);
  }
  if (parsed.username || parsed.password) {
    console.error("Error: SEED_URL must not contain embedded credentials.");
    process.exit(2);
  }
  if (parsed.search || parsed.hash) {
    console.error("Error: SEED_URL must not contain query parameters or hash fragments.");
    process.exit(2);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  const isLocal = (parsed.protocol === "http:" || parsed.protocol === "https:") && isLoopback;
  const allowRemote = process.env.ALLOW_REMOTE_SEED_URL === "true";
  const isAllowedRemote =
    allowRemote && parsed.protocol === "https:" && !isPrivateOrReservedHost(parsed.hostname);
  if (!isLocal && !isAllowedRemote) {
    console.error(
      "Error: SEED_URL must use http(s)://127.0.0.1 or localhost (set ALLOW_REMOTE_SEED_URL=true for public remote https://).",
    );
    process.exit(2);
  }
  return parsed.toString().replace(/\/+$/, "");
}

async function apiRequest<T>(
  baseUrl: string,
  path: string,
  token: string,
  body?: Record<string, unknown>,
): Promise<T> {
  const url = `${baseUrl}${path}`;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
  };
  const init: RequestInit = {
    method: body ? "POST" : "GET",
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  };
  if (body) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(url, init);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    console.error(`Connection failed (${url}): ${detail}`);
    process.exit(1);
  }

  const text = await response.text();
  if (!response.ok) {
    console.error(`HTTP ${response.status} ${response.statusText}: ${sanitizeLogText(text)}`);
    process.exit(1);
  }

  try {
    return JSON.parse(text) as T;
  } catch {
    console.error(`Invalid JSON response from ${url}: ${sanitizeLogText(text)}`);
    process.exit(1);
  }
}

function takeFlagValue(args: string[], index: number, flag: string): string {
  const value = args[index + 1];
  if (value === undefined || value.startsWith("--")) {
    console.error(`Error: ${flag} requires a value.`);
    process.exit(2);
  }
  return value;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printUsage();
    process.exit(args.length === 0 ? 2 : 0);
  }

  let showInfo = false;
  let showEvents = false;
  let postMessage: string | null = null;
  let followTarget: string | null = null;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--info") {
      showInfo = true;
    } else if (arg === "--events") {
      showEvents = true;
    } else if (arg === "--post") {
      postMessage = takeFlagValue(args, i, "--post");
      i++;
    } else if (arg === "--follow") {
      followTarget = takeFlagValue(args, i, "--follow");
      i++;
    } else {
      console.error(`Error: unknown argument "${arg}".`);
      printUsage();
      process.exit(2);
    }
  }

  const actionCount =
    Number(showInfo) +
    Number(showEvents) +
    Number(postMessage !== null) +
    Number(followTarget !== null);

  if (actionCount !== 1) {
    console.error("Error: specify exactly one of --info, --events, --post, or --follow.");
    process.exit(2);
  }

  const token = (process.env.SEED_API_TOKEN ?? "").trim();
  if (!token) {
    console.error("Error: SEED_API_TOKEN environment variable is required.");
    process.exit(2);
  }

  const seedUrl = normalizeSeedUrl(process.env.SEED_URL);

  if (showInfo) {
    const info = await apiRequest<InfoResponse>(seedUrl, "/info", token);
    console.log(JSON.stringify(info, null, 2));
    return;
  }

  if (showEvents) {
    const events = await apiRequest<NostrEvent[]>(seedUrl, "/events", token);
    console.log(JSON.stringify(events, null, 2));
    return;
  }

  if (postMessage !== null) {
    const content = postMessage.trim();
    if (!content) {
      console.error("Error: --post message cannot be empty.");
      process.exit(2);
    }
    if ([...content].length > MAX_POST_CHARS) {
      console.error(`Error: message exceeds ${MAX_POST_CHARS} character limit.`);
      process.exit(2);
    }
    const res = await apiRequest<BotPostResponse>(seedUrl, "/post", token, { content });
    console.log(`Published NIP-01 kind:1 event ${res.event.id}`);
    console.log(`Pubkey:        ${res.event.pubkey}`);
    console.log(`Cached events: ${res.cached_events}`);
    return;
  }

  if (followTarget !== null) {
    const targetPubkey = followTarget.trim();
    if (!targetPubkey) {
      console.error("Error: --follow target cannot be empty.");
      process.exit(2);
    }
    const res = await apiRequest<BotPostResponse>(seedUrl, "/follow", token, {
      target_pubkey: targetPubkey,
      action: "follow",
    });
    console.log(`Published NIP-02 kind:3 follow list event ${res.event.id}`);
    console.log(`Target:        ${targetPubkey}`);
    console.log(`Cached events: ${res.cached_events}`);
  }
}

void main();
