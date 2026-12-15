/**
 * Rule registry: all ten families from section 5.2.
 */

import type { FamilyId, Settings } from '../types';
import type { Rule } from './types';
import { instructionOverrideRules } from './instruction-override';
import { roleRules } from './role';
import { addressedRules } from './addressed';
import { toolRules } from './tool';
import { dataRules } from './data';
import { exfiltrationRules } from './exfiltration';
import { encodingRules } from './encoding';
import { hiddenTextRules } from './hidden-text';
import { concealmentRules } from './concealment';
import { paddingRules } from './padding';

export const ALL_RULES: Rule[] = [
  ...instructionOverrideRules,
  ...roleRules,
  ...addressedRules,
  ...toolRules,
  ...dataRules,
  ...exfiltrationRules,
  ...encodingRules,
  ...hiddenTextRules,
  ...concealmentRules,
  ...paddingRules,
];

export function rulesFor(family: FamilyId, settings: Settings): Rule[] {
  const familySettings = settings.families[family];
  if (!familySettings || !familySettings.enabled) return [];
  return ALL_RULES.filter((rule) => rule.family === family);
}

export type { Rule, RuleContext, RuleMatch } from './types';
