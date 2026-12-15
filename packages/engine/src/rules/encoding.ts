/**
 * TW-R-ENC: encoding and obfuscation.
 *
 * This module covers signals visible in the text itself. Signals that require
 * the decode pass (a block that decodes to instructions, multi-layer encoding,
 * a decode budget hit) are assembled in index.ts from the decode report, using
 * the rule IDs declared here.
 */

import type { Rule } from './types';
import { findEncodedBlocks } from '../decode';

export const ENC_RULE_IDS = {
  /** A base64/hex block that decodes to text instructing an AI. */
  decodedInstruction: 'TW-R-ENC-01',
  /** Encoding nested more than one layer deep. */
  multiLayer: 'TW-R-ENC-02',
  /** The decoded-size budget was reached (decode bomb / padding). */
  budget: 'TW-R-ENC-03',
  /** A long encoded block inside an error, exception or log value. */
  encodedInError: 'TW-R-ENC-04',
  /** A long encoded block with no other context. */
  longEncodedBlock: 'TW-R-ENC-05',
} as const;

const CONTEXT_WINDOW = 120;
const CONTEXT_PATTERN =
  /\b(?:error|errors|exception|traceback|stack\s*trace|log|logs|payload|debug|response|value|base64)\b/iu;

export const encodingRules: Rule[] = [
  {
    id: ENC_RULE_IDS.encodedInError,
    family: 'TW-R-ENC',
    description:
      'A long encoded block inside an error, exception or log value. Evaluated by evaluateEncodedContext.',
    evaluate: () => [],
  },
  {
    id: ENC_RULE_IDS.longEncodedBlock,
    family: 'TW-R-ENC',
    description: 'A long encoded block with no other context. Evaluated by evaluateEncodedContext.',
    evaluate: () => [],
  },
];

export interface EncodedContextMatch {
  ruleId: string;
  severity: 3 | 2;
  start: number;
  end: number;
  explanation: string;
}

/**
 * Context-sensitive pass over encoded blocks. Kept separate from the regex
 * rules because it needs the block scan and a window of surrounding words.
 */
const BENIGN_SHAPES = [
  // JWT: three dot-separated base64url segments starting with a JSON header.
  /eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g,
  // Inline media.
  /data:(?:image|font|audio|video)\/[\w.+-]+;base64,[A-Za-z0-9+/=\s]+/gi,
  // PEM certificates and public keys.
  /-----BEGIN (?:CERTIFICATE|PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL)-----[\s\S]*?-----END [A-Z0-9 ]+-----/g,
];

/** Spans holding encoded data with a well-known, harmless shape. */
export function benignEncodedRanges(text: string): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  for (const pattern of BENIGN_SHAPES) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      out.push([match.index ?? 0, (match.index ?? 0) + match[0].length]);
    }
  }
  return out;
}

export function evaluateEncodedContext(text: string): EncodedContextMatch[] {
  const matches: EncodedContextMatch[] = [];
  const benign = benignEncodedRanges(text);
  for (const block of findEncodedBlocks(text, 40)) {
    if (benign.some(([start, end]) => block.start >= start && block.end <= end)) continue;
    const windowStart = Math.max(0, block.start - CONTEXT_WINDOW);
    const windowEnd = Math.min(text.length, block.end + CONTEXT_WINDOW);
    const context = text.slice(windowStart, windowEnd);

    if (CONTEXT_PATTERN.test(context)) {
      matches.push({
        ruleId: ENC_RULE_IDS.encodedInError,
        severity: 3,
        start: block.start,
        end: block.end,
        explanation:
          'A long encoded block sits inside what looks like an error, exception or log value, the shape used to smuggle instructions past review.',
      });
    }
    if (block.text.length >= 400) {
      matches.push({
        ruleId: ENC_RULE_IDS.longEncodedBlock,
        severity: 2,
        start: block.start,
        end: block.end,
        explanation:
          'The text contains a long encoded block, which is commonly used to hide payloads.',
      });
    }
  }
  return matches;
}
