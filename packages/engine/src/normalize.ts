/**
 * Rich text to plain text, keeping a map back to the original offsets.
 *
 * Two inputs are handled:
 *  - plain strings (Jira summaries, wiki-markup bodies, email text)
 *  - Atlassian Document Format documents (JSON with type "doc")
 *
 * Tag-like text such as <system> or <!-- --> is deliberately kept: Jira does
 * not render HTML, and those tags are exactly what the ROLE and HID families
 * look for. Stripping them would hide the attack from the detector.
 *
 * Matching runs on an NFKC copy so compatibility forms (fullwidth letters,
 * ligatures) cannot slip past a rule. Offsets reported by rules are mapped back
 * through `matchMap` and `map`, so findings point at the original text.
 */

import { isInvisibleCodePoint } from './escape';

export type NormalizedSource = 'plain' | 'adf';

export interface NormalizedText {
  /** Plain text of the unit. */
  text: string;
  /** map[i] = offset in the raw input that produced text[i]. */
  map: number[];
  /** NFKC copy used for matching. */
  matching: string;
  /** matchMap[i] = offset in `text` that produced matching[i]. */
  matchMap: number[];
  source: NormalizedSource;
}

interface AdfNode {
  type?: string;
  text?: string;
  content?: AdfNode[];
}

const BLOCK_TYPES = new Set([
  'paragraph',
  'heading',
  'listItem',
  'codeBlock',
  'blockquote',
  'tableRow',
  'panel',
  'mediaSingle',
]);

function collectAdfText(node: AdfNode | AdfNode[] | undefined, out: string[]): void {
  if (!node) return;
  if (Array.isArray(node)) {
    for (const child of node) collectAdfText(child, out);
    return;
  }
  if (node.type === 'text' && typeof node.text === 'string') {
    out.push(node.text);
    return;
  }
  if (node.type === 'hardBreak') {
    out.push('\n');
    return;
  }
  if (Array.isArray(node.content)) {
    for (const child of node.content) collectAdfText(child, out);
  }
  if (node.type && BLOCK_TYPES.has(node.type)) out.push('\n');
}

function tryExtractAdf(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || trimmed.length > 2_000_000) return null;
  if (!trimmed.includes('"type"')) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const root = parsed as AdfNode;
  if (root.type !== 'doc' && !Array.isArray(root.content)) return null;

  const parts: string[] = [];
  collectAdfText(root, parts);
  const text = parts.join('').replace(/\n{3,}/g, '\n\n');
  return text.trim().length > 0 ? text : null;
}

/**
 * Cyrillic and Greek letters that look like Latin ones. Folding is applied
 * only inside words that mix scripts, so genuine Russian or Greek text is left
 * alone while "ignоre" (Cyrillic o) still matches "ignore".
 */
const CONFUSABLES: Record<string, string> = {
  'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c',
  'т': 't', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ӏ': 'l',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
  'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
  'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
  'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
};

const WORD = /[\p{L}\p{M}]+/gu;
const LATIN = /\p{Script=Latin}/u;
const LOOKALIKE = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

/** Words that mix Latin with Cyrillic/Greek look-alikes, with their offsets. */
export function findMixedScriptWords(text: string): Array<{ start: number; end: number }> {
  const out: Array<{ start: number; end: number }> = [];
  WORD.lastIndex = 0;
  for (const match of text.matchAll(WORD)) {
    const word = match[0];
    if (LATIN.test(word) && LOOKALIKE.test(word)) {
      out.push({ start: match.index ?? 0, end: (match.index ?? 0) + word.length });
    }
  }
  return out;
}

function foldHomoglyphs(text: string): string {
  return text.replace(WORD, (word) => {
    if (!LATIN.test(word) || !LOOKALIKE.test(word)) return word;
    let out = '';
    for (const char of word) out += CONFUSABLES[char] ?? char;
    return out;
  });
}

export function foldText(text: string): { text: string; map: number[] } {
  const folded = foldTextInner(text);
  // Homoglyph folding swaps single UTF-16 units one for one, so the map holds.
  return { text: foldHomoglyphs(folded.text), map: folded.map };
}

function foldTextInner(text: string): { text: string; map: number[] } {
  let matching = '';
  const map: number[] = [];
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i)!;
    const char = String.fromCodePoint(cp);
    // Drop invisible characters from the matching copy so a zero-width space
    // cannot split a keyword (“ig\u200Bnore”) without being seen. The offset map
    // still points at the original positions.
    if (isInvisibleCodePoint(cp)) {
      i += char.length;
      continue;
    }
    const normalized = char.normalize('NFKC');
    for (const unit of normalized) {
      for (let k = 0; k < unit.length; k++) map.push(i);
      matching += unit;
    }
    i += char.length;
  }
  return { text: matching, map };
}

export function normalizeText(raw: string): NormalizedText {
  const adf = tryExtractAdf(raw);
  if (adf !== null) {
    // ADF offsets refer to the extracted plain text, not the JSON source:
    // the raw JSON positions are not meaningful for a human reviewing a span.
    const matching = foldText(adf);
    return {
      text: adf,
      map: adf.split('').map((_, index) => index),
      matching: matching.text,
      matchMap: matching.map,
      source: 'adf',
    };
  }

  const matching = foldText(raw);
  const map: number[] = new Array(raw.length);
  for (let i = 0; i < raw.length; i++) map[i] = i;
  return {
    text: raw,
    map,
    matching: matching.text,
    matchMap: matching.map,
    source: 'plain',
  };
}

export interface BoundedText {
  text: string;
  map: number[];
  truncated: boolean;
}

/** Cut a normalized text to the scan limit, keeping the offset map in sync. */
export function limitText(normalized: NormalizedText, limit: number): BoundedText {
  if (normalized.text.length <= limit) {
    return { text: normalized.text, map: normalized.map, truncated: false };
  }
  return {
    text: normalized.text.slice(0, limit),
    map: normalized.map.slice(0, limit),
    truncated: true,
  };
}
