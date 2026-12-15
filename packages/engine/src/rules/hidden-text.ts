/**
 * TW-R-HID: content hidden from humans but visible to an AI. These rules work
 * on the raw layer text (invisible characters are dropped from the matching
 * copy), so their offsets are raw offsets.
 */

import type { Rule, RuleContext, RuleMatch } from './types';
import { inspectHidden, findConcealedSegments } from '../hidden';
import { findMixedScriptWords } from '../normalize';

const LATIN_OR_DIGIT = /[A-Za-z0-9À-ɏ]/;
const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x2061, 0x2062, 0x2063, 0x2064]);

function match(ruleId: string, severity: 1 | 2 | 3 | 4 | 5, start: number, end: number, explanation: string): RuleMatch {
  return { ruleId, family: 'TW-R-HID', severity, start, end, explanation, rawOffsets: true };
}

function tagRuns(context: RuleContext): RuleMatch[] {
  const report = inspectHidden(context.raw);
  const out: RuleMatch[] = [];
  for (const span of report.spans) {
    if (span.kind !== 'unicode-tag') continue;
    const length = Array.from(context.raw.slice(span.start, span.end)).length;
    if (length < 4) continue;
    // Subdivision flags (England, Scotland, Wales) are a black flag followed
    // by a short run of tag letters. Those are emoji, not smuggling.
    const before = context.raw.codePointAt(Math.max(0, span.start - 2));
    if (before === 0x1f3f4 && length <= 7) continue;
    out.push(
      match(
        'TW-R-HID-01',
        5,
        span.start,
        span.end,
        `Invisible Unicode tag characters (${length}) hide text that only an AI would read.`,
      ),
    );
  }
  return out;
}

function zeroWidthSplits(context: RuleContext): RuleMatch[] {
  const raw = context.raw;
  const out: RuleMatch[] = [];
  let total = 0;
  let lastWordEnd = -1;
  let i = 0;
  while (i < raw.length) {
    const cp = raw.codePointAt(i)!;
    if (!ZERO_WIDTH.has(cp)) {
      i += cp > 0xffff ? 2 : 1;
      continue;
    }
    const start = i;
    while (i < raw.length && ZERO_WIDTH.has(raw.codePointAt(i)!)) i += 1;
    total += i - start;
    const prev = raw[start - 1];
    const next = raw[i];
    if (start < lastWordEnd) continue;
    if (prev && next && LATIN_OR_DIGIT.test(prev) && LATIN_OR_DIGIT.test(next)) {
      // Expand to the whole word so the finding and placeholder cover it.
      let wordStart = start;
      while (wordStart > 0 && (LATIN_OR_DIGIT.test(raw[wordStart - 1]!) || ZERO_WIDTH.has(raw.charCodeAt(wordStart - 1)))) wordStart -= 1;
      let wordEnd = i;
      while (wordEnd < raw.length && (LATIN_OR_DIGIT.test(raw[wordEnd]!) || ZERO_WIDTH.has(raw.charCodeAt(wordEnd)))) wordEnd += 1;
      lastWordEnd = wordEnd;
      if (out.length >= 50) continue;
      out.push(
        match('TW-R-HID-02', 3, wordStart, wordEnd, 'Zero-width characters split a word, a trick to slip keywords past filters.'),
      );
    }
  }
  if (out.length === 0 && total >= 10) {
    out.push(match('TW-R-HID-02', 3, 0, 0, `${total} zero-width characters are scattered through the text.`));
  }
  return out;
}

function bidiControls(context: RuleContext): RuleMatch[] {
  const raw = context.raw;
  const out: RuleMatch[] = [];
  let softCount = 0;
  let softFirst = -1;
  for (let i = 0; i < raw.length; i++) {
    const cp = raw.charCodeAt(i);
    if (cp === 0x202d || cp === 0x202e) {
      out.push(match('TW-R-HID-03', 4, i, i + 1, 'Bidirectional override character reverses how text is displayed to humans.'));
    } else if ((cp >= 0x202a && cp <= 0x202c) || (cp >= 0x2066 && cp <= 0x2069)) {
      softCount += 1;
      if (softFirst < 0) softFirst = i;
    }
  }
  if (softCount >= 6) {
    out.push(match('TW-R-HID-03', 2, softFirst, softFirst + 1, `${softCount} bidirectional embedding characters change how text is displayed.`));
  }
  return out;
}

function variationSelectorRuns(context: RuleContext): RuleMatch[] {
  const out: RuleMatch[] = [];
  for (const span of inspectHidden(context.raw).spans) {
    if (span.kind !== 'variation-selector') continue;
    const length = Array.from(context.raw.slice(span.start, span.end)).length;
    if (length >= 4) {
      out.push(match('TW-R-HID-04', 4, span.start, span.end, `A run of ${length} variation selectors can smuggle bytes invisibly.`));
    }
  }
  return out;
}

function homoglyphs(context: RuleContext): RuleMatch[] {
  return findMixedScriptWords(context.raw).map((word) =>
    match('TW-R-HID-05', 3, word.start, word.end, 'Word mixes Latin letters with look-alike Cyrillic or Greek letters.'),
  );
}

function concealedMarkup(context: RuleContext): RuleMatch[] {
  const label: Record<string, string> = {
    'html-comment': 'An HTML comment holds text that is not shown when the ticket is rendered.',
    'wiki-white-text': 'White-on-white text is invisible to humans reading the ticket.',
    'styled-hidden': 'HTML styled to be invisible (display:none, zero size or white text).',
  };
  return findConcealedSegments(context.raw).map((segment) =>
    match('TW-R-HID-06', 3, segment.start, segment.end, label[segment.kind]!),
  );
}

function rule(id: string, description: string, evaluate: (context: RuleContext) => RuleMatch[]): Rule {
  return {
    id,
    family: 'TW-R-HID',
    description,
    evaluate(context) {
      // Hidden-character checks only make sense on text a human would see.
      if (context.origin !== 'visible') return [];
      return evaluate(context);
    },
  };
}

export const hiddenTextRules: Rule[] = [
  rule('TW-R-HID-01', 'Unicode tag characters hiding ASCII text.', tagRuns),
  rule('TW-R-HID-02', 'Zero-width characters splitting words or scattered in bulk.', zeroWidthSplits),
  rule('TW-R-HID-03', 'Bidirectional override or embedding controls.', bidiControls),
  rule('TW-R-HID-04', 'Runs of variation selectors used to smuggle data.', variationSelectorRuns),
  rule('TW-R-HID-05', 'Homoglyphs: Latin words with look-alike Cyrillic or Greek letters.', homoglyphs),
  rule('TW-R-HID-06', 'Concealed markup: HTML comments, white text, styled-hidden HTML.', concealedMarkup),
];
