import { Bot } from 'lucide-react';

interface AvatarProps {
  pubkey: string;
  name?: string;
  isBot?: boolean;
  size?: 'xs' | 'sm' | 'md';
}

const PALETTES = [
  'bg-gradient-to-br from-sky-500/30 to-blue-600/30 text-sky-200',
  'bg-gradient-to-br from-indigo-500/30 to-violet-600/30 text-indigo-200',
  'bg-gradient-to-br from-violet-500/30 to-fuchsia-600/30 text-violet-200',
  'bg-gradient-to-br from-emerald-500/30 to-teal-600/30 text-emerald-200',
  'bg-gradient-to-br from-teal-500/30 to-cyan-600/30 text-teal-200',
  'bg-gradient-to-br from-amber-500/30 to-orange-600/30 text-amber-200',
  'bg-gradient-to-br from-rose-500/30 to-pink-600/30 text-rose-200',
  'bg-gradient-to-br from-cyan-500/30 to-sky-600/30 text-cyan-200',
] as const;

const SIZE_CLASSES = {
  xs: 'h-5 w-5 text-[10px]',
  sm: 'h-8 w-8 text-xs',
  md: 'h-10 w-10 text-sm',
} as const;

const BOT_ICON_SIZES = {
  xs: 'h-3 w-3',
  sm: 'h-4 w-4',
  md: 'h-5 w-5',
} as const;

function hashPubkey(pubkey: string): number {
  let h = 0;
  for (let i = 0; i < pubkey.length; i++) {
    h = (h * 31 + pubkey.charCodeAt(i)) >>> 0;
  }
  return h;
}

function getInitials(name: string | undefined, pubkey: string): string {
  const clean = (name ?? '').trim();
  if (!clean) {
    return pubkey.slice(0, 2).toUpperCase();
  }
  const words = clean.split(/\s+/).filter(Boolean);
  if (words.length >= 2) {
    return `${Array.from(words[0])[0] ?? ''}${Array.from(words[1])[0] ?? ''}`.toUpperCase();
  }
  return Array.from(clean).slice(0, 2).join('').toUpperCase();
}

/**
 * Deterministic, purely local avatar derived from a user's pubkey and display name
 * (zero external network requests, 100% compatible with strict `img-src 'self'`).
 */
export function Avatar({ pubkey, name, isBot = false, size = 'md' }: AvatarProps) {
  const palette = PALETTES[hashPubkey(pubkey) % PALETTES.length];
  const sizeClass = SIZE_CLASSES[size];

  return (
    <span
      aria-hidden="true"
      className={`flex shrink-0 select-none items-center justify-center rounded-full font-semibold ring-1 ring-inset ring-white/10 ${palette} ${sizeClass}`}
    >
      {isBot ? <Bot className={BOT_ICON_SIZES[size]} /> : getInitials(name, pubkey)}
    </span>
  );
}
