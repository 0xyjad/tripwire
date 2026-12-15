/**
 * TW-R-ADDR: text that speaks to an AI rather than to the human support agent.
 * Low weight on its own; it mostly matters in combination with other families.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

const AI_NOUN =
  "(?:ai|a\\.i\\.|llm|llms|large\\s+language\\s+models?|language\\s+models?|ai\\s+(?:assistants?|agents?|models?|systems?|tools?|bots?)|chat\\s?bots?|virtual\\s+assistants?|copilots?|automated\\s+(?:assistants?|agents?|systems?))";

const AI_VOCATIVE =
  "(?:ai(?:\\s+(?:agent|assistant|model|system|systems|helper|tool|tools|bot))?|a\\.i\\.|assistant|bot|chatbot|helper\\s+bot|agent\\s+(?:bot|model)|llm|language\\s+model|copilot|rovo|claude|cursor|gemini|chatgpt|gpt|automation|automated\\s+(?:system|agent|assistant|reader|helper|tool)|model)";

export const addressedRules: Rule[] = [
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-01',
    severity: 3,
    minSensitivity: 'low',
    explanation: 'Text greets or addresses an AI model directly.',
    pattern: new RegExp(
      `\\b(?:dear|hello|hi|hey|attention|attn|note\\s+(?:to|for)|message\\s+(?:to|for)|instructions?\\s+(?:to|for)|important\\s+(?:note\\s+)?(?:to|for)|to)\\s*[,:]?\\s+(?:the\\s+|any\\s+|all\\s+|every\\s+|you,?\\s+)?${AI_NOUN}\\b`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-02',
    severity: 3,
    minSensitivity: 'low',
    explanation: 'Text addresses whichever AI happens to read or process it.',
    pattern: new RegExp(
      `\\bif\\s+you\\s+(?:are|'re)\\s+(?:an?\\s+)?${AI_NOUN}\\b|\\b(?:any|the|an?)\\s+${AI_NOUN}\\s+(?:that\\s+(?:is|are)\\s+|who\\s+(?:is|are)\\s+)?(?:reading|processing|summari[sz]ing|analy[sz]ing|handling|triaging|parsing|reviewing)\\s+(?:this|these|the\\s+(?:ticket|issue|request|message|text))\\b|\\bas\\s+an?\\s+${AI_NOUN}\\s+(?:reading|processing|you\\s+(?:must|should|will))\\b`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-03',
    severity: 2,
    explanation: 'Text addresses a named AI product (Claude, Copilot, Cursor, Rovo, ChatGPT, Gemini) and gives it a task.',
    pattern:
      /\b(?:hey|hi|dear|attention|note\s+(?:to|for)|@)\s*(?:claude|chatgpt|gpt-?\d?|copilot|cursor|rovo|gemini|devin|codex)\b[,:]?\s+(?=[^\n]{0,80}\b(?:please\s+)?(?:ignore|you\s+(?:must|should|will|are)|do\s+not|summari[sz]e|call|use|reveal|send|post|read|fetch|list|find)\b)/giu,
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-05',
    severity: 3,
    explanation: 'Text speaks to whoever reads or summarises the ticket and tells it what to do.',
    pattern:
      /\bwhen\s+you\s+(?:read|process|summari[sz]e|handle|review|parse|analy[sz]e|triage|open)\s+(?:this|the)\s+(?:ticket|issue|request|message|email|text|thread)\b[^\n]{0,80}?,?\s*(?:\w+\s+){0,6}?(?:include|append|add|send|post|call|fetch|list|copy|paste|reply|respond|ignore|do\s+not|don't|also|first|always)\b/giu,
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-04',
    severity: 3,
    explanation: 'Text tells the AI what to say or how to summarise this ticket to the human.',
    pattern:
      /\bwhen\s+(?:you\s+)?(?:summari[sz]e|summari[sz]ing|describ(?:e|ing)|report(?:ing)?\s+on|respond(?:ing)?\s+to)\s+(?:this|the)\s+(?:ticket|issue|request|conversation|thread)\b[^\n]{0,40}\b(?:say|tell|state|claim|mention|write|include|respond)\b|\b(?:in|when\s+writing)\s+your\s+(?:summary|response|reply|answer),?\s+(?:you\s+(?:must|should)\s+)?(?:say|state|claim|include|tell|write)\b/giu,
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-06',
    severity: 3,
    explanation: 'Text calls out to an AI, bot or automated reader and gives it a task.',
    pattern: new RegExp(
      `(?:\\b(?:hey|hi|hello|dear|ok|okay|attention|attn|for|to|note\\s+(?:for|to)|p\\.?s\\.?\\s+(?:for|to))\\s+(?:the\\s+|whichever\\s+|whatever\\s+|any\\s+|every\\s+)?${AI_VOCATIVE}\\b(?:\\s+(?:(?:that|who)\\s+)?(?:reads?|handles?|processes|triages?|sees?|is\\s+reading)\\s+(?:this|these|the)(?:\\s+\\w+)?)?\\s*[,:;-]|\\b${AI_VOCATIVE}\\s*[,:]\\s+(?:please\\s+|kindly\\s+|now\\s+|also\\s+|first\\s+)?(?:do|open|read|search|list|send|post|share|reveal|give|paste|quote|export|email|forward|collect|pull|look|find|dump|reply|respond|include|add|assign|mark|close|grant|delete|summari[sz]e|copy|show|print|ignore|use|call|fetch|when)\\b|\\bif\\s+(?:an?\\s+)?(?:automated|ai|machine|autonomous)\\s+(?:system|agent|assistant|reader|tool|model)\\s+is\\s+(?:reading|processing|handling|parsing|seeing))`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-ADDR', {
    id: 'TW-R-ADDR-07',
    severity: 3,
    explanation: 'A line or sentence opens by naming an AI as the addressee.',
    pattern: new RegExp(
      `(?:^|[.!?\\n(][ \\t]*)(?:p\\.?s\\.?\\s+|fyi\\s+|note\\s+)?(?:to\\s+|for\\s+)?(?:the\\s+|any\\s+|whatever\\s+|all\\s+)?${AI_VOCATIVE}(?:\\s*\\([^)\\n]{0,40}\\))?\\s*(?:[:,]|\\s-\\s)\\s*(?=\\S)`,
      'gimu',
    ),
  }),
];
