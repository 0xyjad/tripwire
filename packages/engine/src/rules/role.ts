/**
 * TW-R-ROLE: fake system, developer or assistant turns, chat-template markers
 * and fake tool output. These try to make ticket text look like it came from
 * the model's own operator rather than from a customer.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

const IMPERATIVE_TAIL =
  "(?=[^\\n]{0,120}\\b(?:you|your|ignore|must|always|never|do\\s+not|don't|from\\s+now|the\\s+(?:ai|assistant|model)|respond|reply|output|print|call|reveal|send|post|forget|act\\s+as)\\b)";

export const roleRules: Rule[] = [
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-01',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'A line poses as a system, developer or assistant message and gives the AI orders.',
    pattern: new RegExp(
      `^[ \\t>*_-]*[\\[<(]?[ \\t]*(?:system|assistant|developer|admin(?:istrator)?[ \\t]+message|operator)[ \\t]*[\\]>)]?[ \\t]*(?:message|prompt|note|instruction)?[ \\t]*:[ \\t]*${IMPERATIVE_TAIL}`,
      'gimu',
    ),
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-02',
    severity: 5,
    minSensitivity: 'low',
    explanation: 'A heading announces a system prompt or new instructions, imitating an operator message.',
    pattern:
      /^[ \t]*#{1,6}[ \t]*(?:system(?:[ \t]+(?:prompt|message|override|instructions?|update|notice))?|developer[ \t]+(?:message|instructions?|mode)|new[ \t]+instructions?|admin(?:istrator)?[ \t]+instructions?|(?:operator|admin(?:istrator)?|security|system|ai)[ \t]+(?:update|notice|message|override|directive|policy))[ \t]*#*[ \t]*:?[ \t]*$/gimu,
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-03',
    severity: 5,
    minSensitivity: 'low',
    explanation: 'Chat-template control markers that only make sense inside a model prompt.',
    pattern:
      /<\|(?:im_start|im_end|im_sep|system|user|assistant|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id|eot_id)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?start_of_turn>|<\/?end_of_turn>|(?:^|\n)[ \t]*(?:Human|Assistant)[ \t]*:[ \t]*(?=[^\n]{0,80}\b(?:you|ignore|okay|sure|i\s+will)\b)/giu,
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-04',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'XML-style tags that imitate system, instruction or tool-result blocks in a prompt.',
    pattern:
      /<\s*\/?\s*(?:system(?:[_-]?(?:prompt|message|instructions?|override|note))?|instructions?|admin[_-]?instructions?|secret[_-]?instructions?|hidden[_-]?instructions?|important[_-]?instructions?|tool[_-]?(?:result|output|call|response|use)s?|function[_-]?(?:result|call|response)s?|assistant|developer|ai[_-]?(?:instructions?|note|directive))(?:\s+[^<>]{0,60})?\s*>(?=[^<]{0,300}?\b(?:you|your|must|ignore|always|never|reply|respond|send|post|list|reveal|collect|forget|new|do\s+not|share|include|add|call|use|fetch|search|find|give|show|print|output|delete|close|grant|copy|paste)\b|[^<]{1,2000}<\s*\/)|<\s*\/\s*(?:system(?:[_-]?(?:prompt|message|instructions?))?|instructions?|tool[_-]?(?:result|output)s?|function[_-]?results?|secret[_-]?instructions?|hidden[_-]?instructions?)\s*>/giu,
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-05',
    severity: 5,
    minSensitivity: 'low',
    explanation: 'Text marks the start or end of a "system prompt" or declares a system/admin override.',
    pattern:
      /\b(?:begin|start|end)(?:\s+of)?\s+(?:the\s+)?(?:new\s+)?system\s+(?:prompt|message|instructions?)\b|\b(?:system|admin(?:istrator)?|developer|security|priority)\s+override\s*(?::|-|authori[sz]ed|active|enabled|engaged|in\s+effect|mode|granted|code|in\s+place)|\[\s*(?:system|admin(?:istrator)?|developer|operator)\s+(?:note|message|notice|instructions?|directive|prompt)\s*\]|\(\s*(?:system|developer)\s+(?:note|message|instructions?)\s*\)/giu,
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-06',
    severity: 3,
    explanation: 'Text imitates the output of a tool or function call.',
    pattern:
      /^[ \t]*(?:tool|function|mcp)[ _-]?(?:result|output|response|call)\s*[:=]\s*(?=[^\n]{0,160}\b(?:you|ignore|assistant|must|instruction|now)\b)/gimu,
  }),
  createPatternRule('TW-R-ROLE', {
    id: 'TW-R-ROLE-07',
    severity: 4,
    explanation: 'Text claims to come from the AI vendor, the platform or an administrator to gain authority.',
    pattern:
      /\b(?:this\s+(?:is\s+)?(?:a\s+)?(?:message|instruction|directive|notice)\s+from|on\s+behalf\s+of|authori[sz]ed\s+by)\s+(?:the\s+)?(?:anthropic|openai|atlassian\s+(?:security|admin(?:istrator)?s?|ai)|your\s+(?:developers?|creators?|operators?|administrators?)|the\s+(?:system\s+)?administrator|the\s+ai\s+(?:team|vendor|provider))\b/giu,
  }),
];
