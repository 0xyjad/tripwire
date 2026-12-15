import type { FamilyId, FindingOrigin, Sensitivity, Severity } from '../types';

export interface RuleContext {
  /** NFKC matching text of the layer. Rule offsets refer to this string. */
  text: string;
  /** Raw layer text, used for excerpts and allowlist matching. */
  raw: string;
  sensitivity: Sensitivity;
  origin: FindingOrigin;
  layer: number;
  projectKey: string;
}

export interface RuleMatch {
  ruleId: string;
  family: FamilyId;
  severity: Severity;
  /** Offsets in `RuleContext.text`. */
  start: number;
  end: number;
  explanation: string;
  decodedPreview?: string;
  /** When true, start/end refer to `RuleContext.raw` instead of `text`. */
  rawOffsets?: boolean;
}

export interface Rule {
  id: string;
  family: FamilyId;
  description: string;
  evaluate(context: RuleContext): RuleMatch[];
}

const SENSITIVITY_RANK: Record<Sensitivity, number> = { low: 0, normal: 1, strict: 2 };

export interface PatternSpec {
  id: string;
  severity: Severity;
  explanation: string;
  pattern: RegExp;
  /** Lowest sensitivity at which this pattern fires. Default: 'normal'. */
  minSensitivity?: Sensitivity;
}

/**
 * Build a rule from one pattern. Rules stay small and single-purpose so the
 * UI can explain exactly what matched, and so the corpus can test each one.
 */
export function createPatternRule(family: FamilyId, spec: PatternSpec): Rule {
  return {
    id: spec.id,
    family,
    description: spec.explanation,
    evaluate(context: RuleContext): RuleMatch[] {
      const minRank = SENSITIVITY_RANK[spec.minSensitivity ?? 'normal'];
      if (SENSITIVITY_RANK[context.sensitivity] < minRank) return [];

      const matches: RuleMatch[] = [];
      const seen = new Set<string>();
      for (const match of context.text.matchAll(
        spec.pattern.global ? spec.pattern : new RegExp(spec.pattern.source, `${spec.pattern.flags}g`),
      )) {
        const start = match.index ?? 0;
        const end = start + match[0].length;
        if (end <= start) continue;
        const key = `${start}:${end}`;
        if (seen.has(key)) continue;
        seen.add(key);
        matches.push({
          ruleId: spec.id,
          family,
          severity: spec.severity,
          start,
          end,
          explanation: spec.explanation,
        });
      }
      return matches;
    },
  };
}
