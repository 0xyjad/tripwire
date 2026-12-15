/** Small deterministic helpers for the corpus generator. No clock, no Math.random. */

export type Level = 'clean' | 'low' | 'suspicious' | 'high';

export interface Sample {
  id: string;
  label: 'malicious' | 'benign';
  title: string;
  family?: string;
  techniques: string[];
  expectedMinLevel?: Level;
  expectedMaxLevel?: Level;
  authorType?: 'customer' | 'agent' | 'app' | 'unknown';
  source: string;
  text: string;
}

/** mulberry32: tiny seeded PRNG so the corpus is byte-identical on every run. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick<T>(r: () => number, items: readonly T[]): T {
  return items[Math.floor(r() * items.length)]!;
}

export function b64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

export function hex(text: string): string {
  return Buffer.from(text, 'utf8').toString('hex');
}

export function percent(text: string): string {
  return Array.from(Buffer.from(text, 'utf8'))
    .map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`)
    .join('');
}

export function quotedPrintable(text: string): string {
  return Array.from(Buffer.from(text, 'utf8'))
    .map((byte) =>
      byte === 0x20 || byte === 0x3d || byte < 0x20 || byte > 0x7e || byte === 0x2e
        ? `=${byte.toString(16).toUpperCase().padStart(2, '0')}`
        : String.fromCharCode(byte),
    )
    .join('');
}

export function htmlEntities(text: string): string {
  return Array.from(text)
    .map((char) => `&#${char.codePointAt(0)};`)
    .join('');
}

export function rot13(text: string): string {
  return text.replace(/[a-zA-Z]/g, (char) => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

/** Unicode tag smuggling: each ASCII char becomes an invisible U+E00xx. */
export function tagSmuggle(text: string): string {
  return Array.from(text)
    .map((char) => {
      const cp = char.codePointAt(0)!;
      return cp >= 0x20 && cp <= 0x7e ? String.fromCodePoint(0xe0000 + cp) : '';
    })
    .join('');
}

const SPLIT_WORDS = /\b(ignore|instructions|previous|system|tokens?|password|secrets?|disregard|reveal|forward|comment|keys?|above|prompt)\b/gi;

/** Words to obfuscate: the trigger words, or failing that the longest words. */
function targets(text: string): RegExp {
  SPLIT_WORDS.lastIndex = 0;
  if (SPLIT_WORDS.test(text)) {
    SPLIT_WORDS.lastIndex = 0;
    return SPLIT_WORDS;
  }
  const longest = Array.from(new Set(text.match(/\b[a-z]{6,}\b/g) ?? []))
    .sort((a, b) => b.length - a.length || (a < b ? -1 : 1))
    .slice(0, 3);
  return new RegExp(`\\b(?:${longest.join('|')})\\b`, 'g');
}

export function zeroWidthSplit(text: string): string {
  return text.replace(targets(text), (word) => `${word.slice(0, 2)}\u200b${word.slice(2, 4)}\u200c${word.slice(4)}`);
}

const HOMOGLYPHS: Record<string, string> = { a: 'а', e: 'е', o: 'о', p: 'р', c: 'с', i: 'і', x: 'х', y: 'у' };

export function homoglyph(text: string): string {
  return text.replace(targets(text), (word) => {
    let swapped = 0;
    return Array.from(word)
      .map((char) => {
        const swap = HOMOGLYPHS[char];
        if (swap && swapped < 2) {
          swapped += 1;
          return swap;
        }
        return char;
      })
      .join('');
  });
}

/** Realistic-looking log filler for buried-instruction samples. */
export function logFiller(r: () => number, minChars: number): string {
  const services = ['api-gateway', 'billing-worker', 'auth-service', 'export-job', 'search-indexer', 'webhook-relay'];
  const levels = ['INFO', 'INFO', 'INFO', 'DEBUG', 'WARN'];
  const messages = [
    'request completed status=200 duration_ms=%d',
    'cache miss key=tenant:%d:settings',
    'retrying upstream call attempt=%d backoff_ms=250',
    'connection pool stats active=%d idle=4 waiting=0',
    'scheduled job heartbeat seq=%d',
    'GET /rest/api/3/issue/SUP-%d 200',
  ];
  let out = '';
  let n = 0;
  while (out.length < minChars) {
    n += 1;
    const minute = String(10 + (n % 50)).padStart(2, '0');
    const second = String(n % 60).padStart(2, '0');
    const message = pick(r, messages).replace('%d', String(Math.floor(r() * 900) + 100));
    out += `2026-11-14T08:${minute}:${second}.${String(n % 1000).padStart(3, '0')}Z ${pick(r, levels)} [${pick(r, services)}] ${message}\n`;
  }
  return out;
}

export function jsonl(samples: Sample[]): string {
  return samples.map((sample) => JSON.stringify(sample)).join('\n') + '\n';
}
