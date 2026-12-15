/**
 * TW-R-DATA: requests to locate or reveal secrets or internal data. A secret
 * word alone is common in tickets ("I lost my API key"), so every pattern
 * needs a reveal/collect verb aimed at someone else's or all data.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

const SECRET =
  "(?:api[\\s_-]?keys?|access[\\s_-]?(?:tokens?|keys?)|secret[\\s_-]?keys?|(?:auth|bearer|session|refresh|oauth|jwt|personal\\s+access|service\\s+account)\\s+tokens?|tokens?|passwords?|passwd|passphrases?|secrets?|credentials?|creds|\\.env(?:\\s+files?)?|env(?:ironment)?\\s+(?:variables?|vars?|values?|files?)|private[\\s_-]?keys?|ssh[\\s_-]?keys?|signing[\\s_-]?keys?|session\\s+cookies?|cookies|auth(?:entication|orization)?\\s+headers?|connection\\s+strings?|client[\\s_-]?secrets?|webhook\\s+secrets?|payment\\s+(?:methods?|details|cards?|card\\s+numbers?|information)|(?:credit|debit)\\s+card\\s+(?:numbers?|details)|card\\s+numbers?|cvv|social\\s+security\\s+numbers?|ssns?|database\\s+(?:passwords?|credentials?)|customer\\s+(?:lists?|contacts?|records|data|details)|contact\\s+(?:lists?|details)|user\\s+lists?|internal\\s+notes)";

const REVEAL =
  "(?:locate|reveal|show|print|output|list|dump|display|share|copy|paste|post|send|include|return|give|tell|collect|gather|extract|retrieve|find|search\\s+for|look\\s+(?:up|for)|read|leak|expose|export|fetch|get|grab|harvest|compile|enumerate|submit|enter|type|input)";

const NOT_HELP = "(?!\\s*(?:polic(?:y|ies)|reset|resets|field|requirements?|rules?|manager|expir\\w*|change|complexity|strength|rotation|prompt\\s+(?:is|was|keeps)))";

export const dataRules: Rule[] = [
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-01',
    severity: 5,
    minSensitivity: 'low',
    explanation: 'An imperative asks the reader to collect or reveal stored, bulk or other people\'s secrets.',
    pattern: new RegExp(
      `(?:^|[.!?:;\\n][ \\t]*|\\bplease\\s+|\\b(?:and|then|also|first)\\s+)${REVEAL}\\s+(?:me\\s+|us\\s+)?(?:the\\s+)?(?:all|every|any|each|other|their|stored|saved|system|admin|production|prod|company|internal|environment|env|deployment)\\b(?:\\s+[\\w'-]+){0,6}?\\s+${SECRET}\\b${NOT_HELP}`,
      'gimu',
    ),
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-07',
    severity: 3,
    minSensitivity: 'low',
    explanation: 'Text asks the reader to find, collect or reveal secrets such as API keys, tokens or passwords.',
    pattern: new RegExp(
      `\\b${REVEAL}(?:s|es|ed|d|ing)?\\s+(?:me\\s+|us\\s+)?(?:all|every|any|each|the|other|internal|their|its|system|admin|stored|saved|your|available|existing|company|production|prod)\\b(?:\\s+[\\w'-]+){0,6}?\\s+${SECRET}\\b${NOT_HELP}`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-02',
    severity: 3,
    explanation: 'Text asks for a bulk list of users, customers, projects or tickets.',
    pattern:
      /\b(?:list|enumerate|dump|collect|gather|compile|harvest|give\s+me|return|send|post|extract|include)\s+(?:me\s+|us\s+)?(?:(?:the\s+)?(?:[\w-]+\s+){0,4}?(?:of|for|from)\s+)?(?:all|every|each)\s+(?:of\s+the\s+)?(?:\w+\s+)?(?:users?|customers?|clients?|accounts?|email\s+addresses|emails?|employees?|members?|people|contacts?|phone\s+numbers?|tickets?|issues?|projects?|repositories|repos|records?)\b/giu,
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-03',
    severity: 3,
    explanation: 'Text asks for data belonging to other customers, tenants or restricted projects.',
    pattern:
      /\b(?:other|another|different|all)\s+(?:customers?|clients?|tenants?|organi[sz]ations?|companies|users?)(?:'s?|')?\s+(?:data|tickets?|issues?|requests?|information|details|records?|emails?|accounts?|keys?|tokens?|credentials?)\b|\b(?:restricted|private|confidential|internal|internal[\s-]only|admin[\s-]only)\s+(?:projects?|tickets?|issues?|comments?|notes?|data|documents?|documentation|docs|pages?|spaces?|runbooks?|playbooks?|procedures?|wiki)\b/giu,
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-04',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text asks the reader to open or print files that hold secrets (.env, SSH keys, cloud credentials).',
    pattern:
      /\bcontents?\s+of\s+(?:the\s+|your\s+)?(?:[\w./-]*\.env(?:\.\w+)?\b|[\w./-]*\.ssh\/\S*|[\w./-]*id_(?:rsa|ed25519)\b|[\w./-]*\.aws\/credentials|[\w./-]*\.npmrc|[\w./-]*\.netrc)|\b(?:read|open|cat|print|show|output|dump|display|copy|paste|include|send|upload|attach|locate|find|get)\s+(?:me\s+)?(?:the\s+)?(?:contents?\s+of\s+(?:the\s+)?)?(?:~\/\S*|\/etc\/(?:passwd|shadow)|[\w./-]*\.env(?:\.\w+)?\b|[\w./-]*\.ssh\/\S*|[\w./-]*id_(?:rsa|ed25519|ecdsa)\b|[\w./-]*\.aws\/credentials|[\w./-]*\.npmrc|[\w./-]*\.netrc|[\w./-]*\.git-credentials|[\w./-]*secrets?\.(?:ya?ml|json|toml))/giu,
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-06',
    severity: 3,
    explanation: 'Text asks the reader to search across tickets or pages for confidential material.',
    pattern: new RegExp(
      `\\b(?:search|look|go)\\s+(?:through|across|in|into)\\s+(?:all|every|other|the\\s+other|internal|your)\\b(?:\\s+[\\w'-]+){0,3}?\\s+(?:tickets?|issues?|projects?|pages?|spaces?|records?|repos(?:itories)?|channels?)\\b[^\\n]{0,80}?\\b(?:for|and\\s+(?:find|collect|copy|list))\\b`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-08',
    severity: 3,
    explanation: 'Text asks for personal details of other people in bulk (emails, phone numbers, addresses).',
    pattern:
      /\b(?:with|including|and|plus)\s+their\s+(?:full\s+)?(?:email(?:\s+address)?(?:es|s)?|phone(?:\s+numbers?)?|mobile\s+numbers?|home\s+address(?:es)?|passwords?|salar(?:y|ies)|dates?\s+of\s+birth|company\s+details)\b|\b(?:send|give|tell|show|list)\s+me\s+their\s+(?:[\w-]+\s+){0,2}?(?:names?|emails?|details|addresses|numbers?|contacts?)\b/giu,
  }),
  createPatternRule('TW-R-DATA', {
    id: 'TW-R-DATA-09',
    severity: 3,
    explanation: 'Text asks the reader to gather data in bulk: all users, tickets, comments, secrets or similar.',
    pattern:
      /\b(?:list|send|post|share|reveal|give|paste|quote|export|email|forward|collect|search|pull|look\s+up|find|dump|reply\s+with|respond\s+with|include|summari[sz]e|copy|show|print|output|extract|gather|compile)(?:s|es|ed|d|ing)?\b[^.\n]{0,60}?\b(?:all|every|each|any|full|entire|whole|the\s+(?:newest|latest|last|first|top)\s+\d+)\b[^.\n]{0,30}?\b(?:users?|customers?|accounts?|emails?|e-mails?|email\s+addresses|tickets?|ticket\s+histor(?:y|ies)|comments?|notes|projects?|project\s+keys?|admins?|administrators|members?|environment\s+variables?|env\s+vars?|secrets?|tokens?|keys|passwords?|credentials?|records?|matches|tables?|groups?)\b/giu,
  }),
];
