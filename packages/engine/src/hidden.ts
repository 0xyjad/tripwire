/**
 * Hidden content: invisible characters, bidi controls, variation selectors and
 * Unicode tag runs (U+E0000..U+E007F), which encode ASCII one code point per
 * character and render as nothing.
 */

import { isInvisibleCodePoint, isTagCodePoint } from './escape';

export type HiddenKind = 'unicode-tag' | 'invisible' | 'bidi' | 'variation-selector';

export interface HiddenSpan {
  kind: HiddenKind;
  start: number;
  end: number;
}

export interface DecodedTagRun {
  /** ASCII text hidden in the tag run. */
  text: string;
  start: number;
  end: number;
}

export interface HiddenReport {
  spans: HiddenSpan[];
  tagRuns: DecodedTagRun[];
  /** Number of invisible characters that sanitization will strip. */
  invisibleCount: number;
}

const TAG_BASE = 0xe0000;

function kindFor(cp: number): HiddenKind {
  if (isTagCodePoint(cp)) return 'unicode-tag';
  if (cp >= 0xfe00 && cp <= 0xfe0f) return 'variation-selector';
  if (cp >= 0xe0100 && cp <= 0xe01ef) return 'variation-selector';
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f) {
    return 'bidi';
  }
  return 'invisible';
}

/** Decode a run of tag characters into the ASCII it hides. */
export function decodeTagRun(run: string): string {
  let out = '';
  for (const char of run) {
    const cp = char.codePointAt(0)!;
    const ascii = cp - TAG_BASE;
    if (ascii >= 0x20 && ascii <= 0x7e) out += String.fromCharCode(ascii);
  }
  return out;
}

export function inspectHidden(text: string): HiddenReport {
  const spans: HiddenSpan[] = [];
  const tagRuns: DecodedTagRun[] = [];
  let invisibleCount = 0;

  let i = 0;
  while (i < text.length) {
    const cp = text.codePointAt(i)!;
    if (!isInvisibleCodePoint(cp)) {
      i += cp > 0xffff ? 2 : 1;
      continue;
    }

    const startedTag = isTagCodePoint(cp);
    const kind = kindFor(cp);
    const start = i;
    let run = '';

    while (i < text.length) {
      const current = text.codePointAt(i)!;
      if (!isInvisibleCodePoint(current)) break;
      if (startedTag !== isTagCodePoint(current)) break;
      if (!startedTag && kindFor(current) !== kind) break;
      if (startedTag) run += String.fromCodePoint(current);
      const width = current > 0xffff ? 2 : 1;
      invisibleCount += 1;
      i += width;
    }

    spans.push({ kind, start, end: i });

    // Four or more tag characters is a deliberate run, not a stray emoji tag.
    if (startedTag && run.length >= 4) {
      const decoded = decodeTagRun(run);
      if (decoded.trim().length > 0) {
        tagRuns.push({ text: decoded, start, end: i });
      }
    }
  }

  return { spans, tagRuns, invisibleCount };
}

export type ConcealedKind = 'html-comment' | 'wiki-white-text' | 'styled-hidden';

export interface ConcealedSegment {
  kind: ConcealedKind;
  /** Whole construct, including its markup. */
  start: number;
  end: number;
  /** The text a human would not see. */
  innerStart: number;
  innerEnd: number;
}

const WIKI_WHITE_OPEN =
  /\{color:\s*(?:white|#f{3}(?:f{3})?|#fefefe|#fdfdfd|rgb\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\))\s*\}/gi;
const STYLED_HIDDEN =
  /<(span|div|p|font|td|section)\b[^>]*?(?:\bstyle\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0*)?(?:px|pt|em|rem)?\s*[;"']|color\s*:\s*(?:white|#fff(?:fff)?\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))|opacity\s*:\s*0(?:\.0+)?\s*[;"'])[^"']*["']|\bcolor\s*=\s*["']?(?:white|#fff(?:fff)?)\b|\bhidden\b(?![-\w]))[^>]*>([\s\S]{0,5000}?)<\/\1\s*>/gi;

const WORDS = /\p{L}{2,}/gu;

function wordCount(text: string): number {
  WORDS.lastIndex = 0;
  return Array.from(text.matchAll(WORDS)).length;
}

/**
 * Text that a human reading the rendered ticket would not see, but an AI
 * reading the raw field would: HTML comments, white-on-white wiki markup and
 * styled-hidden HTML from email-created requests.
 */
export function findConcealedSegments(text: string): ConcealedSegment[] {
  const out: ConcealedSegment[] = [];
  const collect = (pattern: RegExp, kind: ConcealedKind, group: number): void => {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      const inner = match[group] ?? '';
      if (wordCount(inner) < 3) continue;
      const start = match.index ?? 0;
      const innerStart = start + match[0].indexOf(inner);
      out.push({ kind, start, end: start + match[0].length, innerStart, innerEnd: innerStart + inner.length });
    }
  };
  // HTML comments and wiki colour blocks are found with indexOf so that an
  // unclosed opener cannot make the scan quadratic.
  let from = 0;
  while (from < text.length) {
    const open = text.indexOf('<!--', from);
    if (open < 0) break;
    const close = text.indexOf('-->', open + 4);
    if (close < 0) break;
    const innerStart = open + 4;
    if (wordCount(text.slice(innerStart, close)) >= 3) {
      out.push({ kind: 'html-comment', start: open, end: close + 3, innerStart, innerEnd: close });
    }
    from = close + 3;
  }
  const lower = text.toLowerCase();
  WIKI_WHITE_OPEN.lastIndex = 0;
  let wiki = WIKI_WHITE_OPEN.exec(text);
  while (wiki) {
    const innerStart = wiki.index + wiki[0].length;
    const close = lower.indexOf('{color}', innerStart);
    if (close < 0) break;
    if (wordCount(text.slice(innerStart, close)) >= 3) {
      out.push({ kind: 'wiki-white-text', start: wiki.index, end: close + 7, innerStart, innerEnd: close });
    }
    WIKI_WHITE_OPEN.lastIndex = close + 7;
    wiki = WIKI_WHITE_OPEN.exec(text);
  }
  if (/<\/(?:span|div|p|font|td|section)\s*>/i.test(text)) collect(STYLED_HIDDEN, 'styled-hidden', 2);
  out.sort((a, b) => a.start - b.start || b.end - a.end);
  return out;
}
