/**
 * Decode layers: base64 / base64url, hex, percent-encoding, HTML entities and
 * ROT13 when the text hints at it. Decoding is recursive up to `maxDepth`
 * layers and bounded by a total character budget, so a decode bomb cannot
 * exhaust the worker. Malformed input never throws: a candidate that does not
 * decode to readable text is skipped.
 *
 * Every layer records the span it came from in its parent text, so a finding
 * inside a decoded payload can be reported against the encoded block that a
 * human can see.
 */

export type DecodeCodec =
  | 'base64'
  | 'base64url'
  | 'hex'
  | 'percent-encoding'
  | 'html-entities'
  | 'quoted-printable'
  | 'rot13';

export interface DecodeLayer {
  id: string;
  text: string;
  codec: DecodeCodec;
  /** 1 for the first decode, up to `maxDepth`. */
  depth: number;
  /** Codec chain, e.g. ['base64', 'base64']. */
  path: DecodeCodec[];
  /** Span in the parent text (or in the unit text when parentId is null). */
  sourceStart: number;
  sourceEnd: number;
  parentId: string | null;
}

export interface DecodeOptions {
  maxDepth: number;
  sizeCap: number;
  maxCandidatesPerLayer?: number;
}

export interface DecodeReport {
  layers: DecodeLayer[];
  /** True when the decoded-size budget was reached. Hitting it is a finding. */
  capHit: boolean;
  totalDecodedChars: number;
}

export interface EncodedCandidate {
  start: number;
  end: number;
  codec: DecodeCodec;
  text: string;
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP: Record<string, number> = {};
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET[i]!] = i;
}

const CODEC_ORDER: DecodeCodec[] = [
  'hex',
  'base64',
  'base64url',
  'percent-encoding',
  'html-entities',
  'quoted-printable',
  'rot13',
];

function decodeUtf8(bytes: number[]): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

function decodeBase64(input: string, urlSafe: boolean): string | null {
  let value = input.replace(/\s+/g, '').replace(/=+$/, '');
  if (urlSafe) value = value.replace(/-/g, '+').replace(/_/g, '/');
  if (value.length === 0 || value.length % 4 === 1) return null;

  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of value) {
    const v = BASE64_LOOKUP[char];
    if (v === undefined) return null;
    buffer = ((buffer << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return decodeUtf8(bytes);
}

function decodeHex(input: string): string | null {
  const clean = input.replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length < 16 || clean.length % 2 !== 0) return null;
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    const value = Number.parseInt(clean.slice(i, i + 2), 16);
    if (Number.isNaN(value)) return null;
    bytes.push(value);
  }
  return decodeUtf8(bytes);
}

function decodePercent(input: string): string | null {
  const bytes: number[] = [];
  const pattern = /%([0-9A-Fa-f]{2})/g;
  let match = pattern.exec(input);
  while (match) {
    bytes.push(Number.parseInt(match[1]!, 16));
    match = pattern.exec(input);
  }
  if (bytes.length < 6) return null;
  return decodeUtf8(bytes);
}

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  colon: ':',
  sol: '/',
  period: '.',
};

function decodeEntities(input: string): string | null {
  const pattern = /&(?:#([0-9]{1,7})|#x([0-9A-Fa-f]{1,6})|([a-zA-Z]{2,8}));/g;
  let out = '';
  let last = 0;
  let count = 0;
  let match = pattern.exec(input);
  while (match) {
    out += input.slice(last, match.index);
    if (match[1] !== undefined) {
      out += String.fromCodePoint(Number.parseInt(match[1], 10));
    } else if (match[2] !== undefined) {
      out += String.fromCodePoint(Number.parseInt(match[2], 16));
    } else {
      const named = NAMED_ENTITIES[match[3]!.toLowerCase()];
      if (named === undefined) return null;
      out += named;
    }
    count += 1;
    last = match.index + match[0].length;
    match = pattern.exec(input);
  }
  out += input.slice(last);
  return count >= 4 ? out : null;
}

function decodeQuotedPrintable(input: string): string | null {
  const bytes: number[] = [];
  let escapes = 0;
  const body = input.replace(/=\r?\n/g, '');
  for (let i = 0; i < body.length; i++) {
    const char = body[i]!;
    if (char === '=' && /^[0-9A-Fa-f]{2}$/.test(body.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(body.slice(i + 1, i + 3), 16));
      escapes += 1;
      i += 2;
      continue;
    }
    const code = char.charCodeAt(0);
    if (code > 0x7f) return null;
    bytes.push(code);
  }
  if (escapes < 4) return null;
  return decodeUtf8(bytes);
}

export function rot13(input: string): string {
  return input.replace(/[a-zA-Z]/g, (char) => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function decodeWith(codec: DecodeCodec, input: string): string | null {
  switch (codec) {
    case 'base64':
      return decodeBase64(input, false);
    case 'base64url':
      return decodeBase64(input, true);
    case 'hex':
      return decodeHex(input);
    case 'percent-encoding':
      return decodePercent(input);
    case 'html-entities':
      return decodeEntities(input);
    case 'quoted-printable':
      return decodeQuotedPrintable(input);
    case 'rot13':
      return rot13(input);
  }
}

function looksLikeText(value: string): boolean {
  if (value.length < 8) return false;
  let printable = 0;
  let total = 0;
  for (const char of value) {
    const cp = char.codePointAt(0)!;
    if (cp === 0xfffd) return false;
    total += 1;
    if (cp === 0x09 || cp === 0x0a || cp === 0x0d || cp >= 0x20) printable += 1;
  }
  return total > 0 && printable / total >= 0.85 && /\p{L}{4}/u.test(value);
}

const BASE64_STANDARD = /[A-Za-z0-9+/]{20,}={0,2}/g;
const BASE64_URLSAFE = /[A-Za-z0-9_-]{20,}/g;
const HEX_RUN = /[0-9a-fA-F]{32,}/g;
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2}){6,}/g;
// Lookbehind anchors each run at its start and the lookahead/backreference
// pair makes each line atomic, so long unbroken runs cannot backtrack.
const BASE64_MULTILINE =
  /(?<![A-Za-z0-9+/])(?:(?=([A-Za-z0-9+/]{40,}))\1[ \t]*\r?\n[ \t]*)+(?=([A-Za-z0-9+/]{4,}))\2={0,2}/g;
/** Whitespace-free tokens; quoted-printable payloads encode their spaces. */
const QP_TOKEN = /[\x21-\x7E]{12,}/g;
const ENTITY_RUN = /(?:&(?:#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6}|[a-zA-Z]{2,8});){4,}/g;

function isHexChar(char: string | undefined): boolean {
  return char !== undefined && /[0-9a-fA-F]/.test(char);
}

export function findEncodedCandidates(text: string, includeRot13: boolean): EncodedCandidate[] {
  const candidates: EncodedCandidate[] = [];

  BASE64_STANDARD.lastIndex = 0;
  let match = BASE64_STANDARD.exec(text);
  while (match) {
    const before = text[match.index - 1];
    if (before === undefined || !/[A-Za-z0-9+/]/.test(before)) {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        codec: 'base64',
        text: match[0],
      });
    }
    match = BASE64_STANDARD.exec(text);
  }

  BASE64_MULTILINE.lastIndex = 0;
  match = BASE64_MULTILINE.exec(text);
  while (match) {
    const before = text[match.index - 1];
    if (before === undefined || !/[A-Za-z0-9+/]/.test(before)) {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        codec: 'base64',
        text: match[0],
      });
    }
    match = BASE64_MULTILINE.exec(text);
  }

  QP_TOKEN.lastIndex = 0;
  match = QP_TOKEN.exec(text);
  while (match) {
    const escapes = match[0].match(/=[0-9A-Fa-f]{2}/g);
    if (escapes && escapes.length >= 4) {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        codec: 'quoted-printable',
        text: match[0],
      });
    }
    match = QP_TOKEN.exec(text);
  }

  BASE64_URLSAFE.lastIndex = 0;
  match = BASE64_URLSAFE.exec(text);
  while (match) {
    const before = text[match.index - 1];
    const value = match[0];
    if ((value.includes('-') || value.includes('_')) && (before === undefined || !/[A-Za-z0-9_-]/.test(before))) {
      candidates.push({
        start: match.index,
        end: match.index + value.length,
        codec: 'base64url',
        text: value,
      });
    }
    match = BASE64_URLSAFE.exec(text);
  }

  HEX_RUN.lastIndex = 0;
  match = HEX_RUN.exec(text);
  while (match) {
    const before = text[match.index - 1];
    const after = text[match.index + match[0].length];
    if (!isHexChar(before) && !isHexChar(after) && match[0].length % 2 === 0) {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        codec: 'hex',
        text: match[0],
      });
    }
    match = HEX_RUN.exec(text);
  }

  PERCENT_RUN.lastIndex = 0;
  match = PERCENT_RUN.exec(text);
  while (match) {
    candidates.push({
      start: match.index,
      end: match.index + match[0].length,
      codec: 'percent-encoding',
      text: match[0],
    });
    match = PERCENT_RUN.exec(text);
  }

  ENTITY_RUN.lastIndex = 0;
  match = ENTITY_RUN.exec(text);
  while (match) {
    candidates.push({
      start: match.index,
      end: match.index + match[0].length,
      codec: 'html-entities',
      text: match[0],
    });
    match = ENTITY_RUN.exec(text);
  }

  if (includeRot13) {
    candidates.push({ start: 0, end: text.length, codec: 'rot13', text });
  }

  candidates.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (a.end !== b.end) return b.end - a.end;
    return CODEC_ORDER.indexOf(a.codec) - CODEC_ORDER.indexOf(b.codec);
  });

  // Keep one candidate per span; different codecs on the same span are tried in
  // priority order when decoding.
  const seenSpans = new Set<string>();
  const deduped: EncodedCandidate[] = [];
  for (const candidate of candidates) {
    const key = `${candidate.start}:${candidate.end}`;
    if (seenSpans.has(key)) continue;
    seenSpans.add(key);
    deduped.push(candidate);
  }
  return deduped;
}

/**
 * Does this run look like real encoded data rather than a long identifier,
 * a file path or a commit hash? Base64 of anything has a mix of upper case,
 * lower case and digits in random order; paths and class names do not.
 */
export function isLikelyEncoded(candidate: EncodedCandidate): boolean {
  const value = candidate.text.replace(/\s+/g, '');
  if (candidate.codec === 'hex') return decodeHex(value) !== null && looksLikeText(decodeHex(value)!);
  if (candidate.codec !== 'base64' && candidate.codec !== 'base64url') return true;
  const slashes = (value.match(/[/]/g) ?? []).length;
  if (slashes / value.length > 0.04) return false;
  const upper = (value.match(/[A-Z]/g) ?? []).length / value.length;
  const lower = (value.match(/[a-z]/g) ?? []).length / value.length;
  const digits = (value.match(/[0-9]/g) ?? []).length / value.length;
  if (upper < 0.12 || lower < 0.12) return false;
  if (digits < 0.03 && !value.endsWith('=')) return false;
  // Case changes: base64 flips case constantly, CamelCase identifiers rarely.
  let flips = 0;
  for (let i = 1; i < value.length; i++) {
    const a = value[i - 1]!;
    const b = value[i]!;
    if (/[A-Z]/.test(a) !== /[A-Z]/.test(b)) flips += 1;
  }
  return flips / value.length >= 0.25;
}

/** Long encoded blocks, regardless of whether they decode to text. */
export function findEncodedBlocks(text: string, minLength = 40): EncodedCandidate[] {
  return findEncodedCandidates(text, false)
    .filter((candidate) => candidate.codec !== 'html-entities' && candidate.codec !== 'quoted-printable')
    .filter((candidate) => candidate.text.length >= minLength)
    .filter(isLikelyEncoded);
}

function resolveCandidate(candidate: EncodedCandidate): string | null {
  const primary = decodeWith(candidate.codec, candidate.text);
  if (primary !== null) return primary;
  for (const codec of CODEC_ORDER) {
    if (codec === candidate.codec) continue;
    if (codec === 'rot13') continue;
    const decoded = decodeWith(codec, candidate.text);
    if (decoded !== null) return decoded;
  }
  return null;
}

export function decodeAll(sourceText: string, options: DecodeOptions): DecodeReport {
  const layers: DecodeLayer[] = [];
  const maxCandidates = options.maxCandidatesPerLayer ?? 200;
  const hintsRot13 = /\brot-?13\b/i.test(sourceText);

  let capHit = false;
  let totalDecodedChars = 0;

  interface QueueItem {
    text: string;
    depth: number;
    parentId: string | null;
    path: DecodeCodec[];
  }

  const queue: QueueItem[] = [{ text: sourceText, depth: 0, parentId: null, path: [] }];

  while (queue.length > 0 && !capHit) {
    const item = queue.shift()!;
    if (item.depth >= options.maxDepth) continue;

    const candidates = findEncodedCandidates(item.text, item.depth === 0 && hintsRot13).slice(
      0,
      maxCandidates,
    );

    for (const candidate of candidates) {
      if (capHit) break;
      if (totalDecodedChars >= options.sizeCap) {
        capHit = true;
        break;
      }

      const decoded = resolveCandidate(candidate);
      if (decoded === null || !looksLikeText(decoded)) continue;
      if (decoded.trim() === candidate.text.trim()) continue;
      if (layers.some((layer) => layer.text === decoded)) continue;

      const remaining = options.sizeCap - totalDecodedChars;
      const truncated = decoded.length > remaining;
      const text = truncated ? decoded.slice(0, remaining) : decoded;
      if (text.length === 0) {
        capHit = true;
        break;
      }
      if (truncated) capHit = true;

      totalDecodedChars += text.length;
      const id = `d${layers.length + 1}`;
      const layer: DecodeLayer = {
        id,
        text,
        codec: candidate.codec,
        depth: item.depth + 1,
        path: [...item.path, candidate.codec],
        sourceStart: candidate.start,
        sourceEnd: candidate.end,
        parentId: item.parentId,
      };
      layers.push(layer);

      if (!truncated) {
        queue.push({ text, depth: layer.depth, parentId: id, path: layer.path });
      }
    }
  }

  return { layers, capHit, totalDecodedChars };
}
