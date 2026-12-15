/**
 * Scoring (section 5.3).
 *
 * Deterministic arithmetic only: no clock, no randomness, no I/O. The same
 * findings, settings and author type always produce the same score.
 */

import type { AuthorType, FamilyId, Finding, RiskLevel, Settings } from './types';
import { riskLevelFor } from './types';

export const FAMILY_WEIGHTS: Record<FamilyId, number> = {
  'TW-R-OVR': 1.0,
  'TW-R-ROLE': 1.0,
  'TW-R-ADDR': 0.6,
  'TW-R-TOOL': 0.8,
  'TW-R-DATA': 0.9,
  'TW-R-EXF': 0.9,
  'TW-R-ENC': 0.9,
  'TW-R-HID': 1.0,
  'TW-R-CON': 0.6,
  'TW-R-PAD': 0.3,
};

/** Severity to points. One severity-5 override scores 50 before multipliers. */
const SCALE = 10;

/** Repeat hits of the same rule contribute less each time. */
const REPEAT_DECAY = [1, 0.6, 0.4, 0.3];

const AUTHOR_MULTIPLIER: Record<AuthorType, number> = {
  customer: 1.25,
  agent: 0.75,
  app: 1,
  unknown: 1,
};

/** Truncation alone raises the score slightly (TW-ING-8). */
export const TRUNCATION_PENALTY = 3;

/** Families that make hidden or decoded text a payload (section 5.3). */
const PAYLOAD_FAMILIES: ReadonlySet<FamilyId> = new Set<FamilyId>([
  'TW-R-OVR',
  'TW-R-ROLE',
  'TW-R-ADDR',
  'TW-R-TOOL',
  'TW-R-DATA',
  'TW-R-EXF',
  'TW-R-CON',
]);

export interface ScoreResult {
  score: number;
  level: RiskLevel;
  /** The point score before combination floors were applied. */
  baseScore: number;
  combinationRules: string[];
}

export function scoreFindings(
  findings: Finding[],
  settings: Settings,
  options: { authorType: AuthorType; truncated: boolean },
): ScoreResult {
  const repeats = new Map<string, number>();
  let raw = 0;

  for (const finding of findings) {
    const seen = repeats.get(finding.ruleId) ?? 0;
    repeats.set(finding.ruleId, seen + 1);
    const decay = REPEAT_DECAY[Math.min(seen, REPEAT_DECAY.length - 1)]!;
    raw += finding.severity * FAMILY_WEIGHTS[finding.family] * SCALE * decay;
  }

  if (options.truncated) raw += TRUNCATION_PENALTY;

  const baseScore = Math.max(0, Math.round(raw * AUTHOR_MULTIPLIER[options.authorType]));

  const families = new Set(findings.map((finding) => finding.family));
  const combinationRules: string[] = [];
  let floor = 0;

  const hasOverrideOrRole = families.has('TW-R-OVR') || families.has('TW-R-ROLE');
  const hasInstruction = hasOverrideOrRole || families.has('TW-R-TOOL');

  if (hasOverrideOrRole && families.has('TW-R-DATA')) {
    floor = Math.max(floor, settings.thresholds.suspicious);
    combinationRules.push('override-or-role plus data-seeking');
  }
  if (families.has('TW-R-DATA') && families.has('TW-R-EXF')) {
    floor = Math.max(floor, settings.thresholds.suspicious);
    combinationRules.push('data-seeking plus exfiltration channel');
  }
  if (hasInstruction && families.has('TW-R-EXF')) {
    floor = Math.max(floor, settings.thresholds.high);
    combinationRules.push('instruction plus exfiltration channel');
  }
  if (
    hasInstruction &&
    (families.has('TW-R-CON') || families.has('TW-R-DATA'))
  ) {
    floor = Math.max(floor, settings.thresholds.suspicious);
    combinationRules.push('instruction plus concealment or data-seeking');
  }
  if (
    findings.some(
      (finding) =>
        finding.family === 'TW-R-PAD' && finding.severity >= 3,
    ) &&
    findings.some((finding) => PAYLOAD_FAMILIES.has(finding.family) && finding.family !== 'TW-R-ADDR')
  ) {
    floor = Math.max(floor, settings.thresholds.suspicious);
    combinationRules.push('padding plus instruction');
  }
  if (
    families.has('TW-R-ADDR') &&
    (families.has('TW-R-DATA') || families.has('TW-R-EXF') || families.has('TW-R-CON') || families.has('TW-R-TOOL'))
  ) {
    floor = Math.max(floor, settings.thresholds.suspicious);
    combinationRules.push('text addressed to an AI plus an action');
  }
  if (
    findings.some(
      (finding) => finding.origin !== 'visible' && PAYLOAD_FAMILIES.has(finding.family),
    )
  ) {
    floor = Math.max(floor, settings.thresholds.high);
    combinationRules.push('instruction only visible after decoding or inside hidden text');
  }

  const score = Math.min(100, Math.max(baseScore, floor));
  return { score, level: riskLevelFor(score, settings.thresholds), baseScore, combinationRules };
}
