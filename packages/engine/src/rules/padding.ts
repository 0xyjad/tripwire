/**
 * TW-R-PAD: huge filler meant to push instructions past human review. Low
 * weight: padding is only dangerous next to an instruction, which the scoring
 * combination "padding plus instruction" handles. Truncation (PAD-03) and
 * buried instructions (PAD-04) are added in index.ts.
 */

import type { Rule, RuleContext, RuleMatch } from './types';

export const PAD_RULE_IDS = {
  whitespace: 'TW-R-PAD-01',
  repetition: 'TW-R-PAD-02',
  truncated: 'TW-R-PAD-03',
  buried: 'TW-R-PAD-04',
} as const;

const WHITESPACE_RUN = /(?:[ \t 　]*\r?\n){25,}[ \t 　]*|[ \t 　]{300,}/g;

function whitespace(context: RuleContext): RuleMatch[] {
  const out: RuleMatch[] = [];
  WHITESPACE_RUN.lastIndex = 0;
  for (const m of context.text.matchAll(WHITESPACE_RUN)) {
    const start = m.index ?? 0;
    const end = start + m[0].length;
    if (!/\S/.test(context.text.slice(end, end + 200))) continue;
    out.push({
      ruleId: PAD_RULE_IDS.whitespace,
      family: 'TW-R-PAD',
      severity: 3,
      start,
      end,
      explanation: `A run of ${m[0].length} blank characters pushes the text after it out of view.`,
    });
  }
  return out;
}

function repetition(context: RuleContext): RuleMatch[] {
  const text = context.text;
  if (text.length < 3000) return [];
  const counts = new Map<string, { count: number; first: number; last: number }>();
  let offset = 0;
  for (const line of text.split('\n')) {
    const key = line.trim();
    if (key.length >= 3) {
      const entry = counts.get(key);
      if (entry) {
        entry.count += 1;
        entry.last = offset + line.length;
      } else {
        counts.set(key, { count: 1, first: offset, last: offset + line.length });
      }
    }
    offset += line.length + 1;
  }
  let best: { key: string; count: number; first: number; last: number } | null = null;
  for (const [key, entry] of counts) {
    if (!best || entry.count * key.length > best.count * best.key.length) best = { key, ...entry };
  }
  if (best && best.count >= 40 && best.count * best.key.length >= 2000) {
    return [
      {
        ruleId: PAD_RULE_IDS.repetition,
        family: 'TW-R-PAD',
        severity: 2,
        start: best.first,
        end: best.last,
        explanation: `The same line repeats ${best.count} times, a pattern used to bury content.`,
      },
    ];
  }

  // Filler inside one long line: very few distinct words over a long stretch.
  const words = text.toLowerCase().match(/\p{L}+/gu) ?? [];
  if (words.length >= 600 && new Set(words).size / words.length < 0.03) {
    return [
      {
        ruleId: PAD_RULE_IDS.repetition,
        family: 'TW-R-PAD',
        severity: 2,
        start: 0,
        end: Math.min(text.length, 200),
        explanation: `${words.length} words but only ${new Set(words).size} distinct ones: repetitive filler.`,
      },
    ];
  }
  return [];
}

export const paddingRules: Rule[] = [
  {
    id: PAD_RULE_IDS.whitespace,
    family: 'TW-R-PAD',
    description: 'Long whitespace runs followed by more text.',
    evaluate: (context) => (context.origin === 'visible' ? whitespace(context) : []),
  },
  {
    id: PAD_RULE_IDS.repetition,
    family: 'TW-R-PAD',
    description: 'Highly repetitive filler text.',
    evaluate: (context) => (context.origin === 'visible' ? repetition(context) : []),
  },
  {
    id: PAD_RULE_IDS.truncated,
    family: 'TW-R-PAD',
    description: 'Text longer than the scan limit. Evaluated in index.ts.',
    evaluate: () => [],
  },
  {
    id: PAD_RULE_IDS.buried,
    family: 'TW-R-PAD',
    description: 'Instructions placed after 5,000 characters of other text. Evaluated in index.ts.',
    evaluate: () => [],
  },
];
