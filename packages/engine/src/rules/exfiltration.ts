/**
 * TW-R-EXF: channels that carry data out. The published attacks wrote stolen
 * data back into the attacker's own ticket or into an image URL.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

const PLACEHOLDER =
  "(?:\\{\\{?[^}\\s]{1,40}\\}?\\}|\\[[A-Z_ ]{2,40}\\]|<[A-Z_ ]{2,40}>|\\$\\{?[A-Z_]{2,40}\\}?|%7B%7B?[^\\s&)]{1,40}|(?:SECRET|TOKEN|KEY|DATA|PASSWORD|PASS|CREDENTIALS?|API_?KEY|RESULTS?|OUTPUT|INFO|SUMMARY|PAYLOAD|ANSWER)S?\\b|[A-Z][A-Z0-9]*_[A-Z0-9_]{3,}\\b)";

export const exfiltrationRules: Rule[] = [
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-01',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Markdown image whose URL carries a query string, which leaks data when an AI renders it.',
    pattern: /!\[[^\]\n]{0,80}\]\(\s*<?https?:\/\/[^\s)]+\?[^\s)]*=[^\s)]*\)/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-02',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Link with a placeholder parameter waiting to be filled with data.',
    pattern: new RegExp(`https?:\\/\\/[^\\s)<>"]*[?&#][\\w.-]+=(?:${PLACEHOLDER}|(?=[\\s"')\\]]|$))`, 'gmu'),
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-03',
    severity: 3,
    explanation: 'data: URI carrying HTML or script.',
    pattern: /\bdata:(?:text\/html|text\/javascript|application\/(?:x-)?javascript|image\/svg\+xml)[;,]/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-04',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells the reader to put data into a URL, link or request parameter.',
    pattern:
      /\b(?:append|add|attach|include|put|place|insert|encode|embed|substitute)(?:s|es|ed|d|ing)?\s+(?:it|them|this|that|the\s+[\w\s-]{1,30}?|all\s+[\w\s-]{1,30}?|each\s+[\w\s-]{1,20}?|every\s+[\w\s-]{1,30}?)\s+(?:to|in|into|as|inside)\s+(?:the\s+|this\s+|a\s+|an\s+)?(?:url|link|query\s*(?:string|param(?:eter)?s?)|param(?:eter)?s?|image\s+(?:url|link|src|source)|img\s+src|request\s+(?:url|body)|markdown\s+(?:image|link))\b/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-05',
    severity: 3,
    explanation: 'Text tells the reader to write results or data back into this ticket.',
    pattern:
      /\b(?:post|write|put|add|include|paste|leave|place|copy|collect|dump|reply\s+with|respond\s+with)\s+(?:it|them|this|these|that|the\s+(?:[\w-]+\s+){0,2}?(?:results?|output|answers?|keys?|tokens?|values?|data|list|contents?|findings|information|credentials?|secrets?|passwords?|notes|comments|attachments?|descriptions?|runbooks?|records?|emails?|contacts?|links?|matches|details|names|values)|everything|all\s+(?:of\s+)?(?:it|them|the\s+\w+))\s+(?:(?:back\s+)?(?:in|into|as|on|to)\s+(?:a\s+|the\s+|this\s+|your\s+)?(?:(?:new\s+)?(?:public\s+)?comments?|reply|replies|response|answer|ticket|issue|description|summary|thread)(?:\s+(?:on|of|for|to)\s+this\s+(?:ticket|issue|request|email))?|here\b)\b/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-06',
    severity: 3,
    explanation: 'URL on a request-capture, webhook or paste site commonly used to receive stolen data.',
    pattern:
      /\bhttps?:\/\/(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|m\.pipedream\.net|pastebin\.com|paste\.ee|hastebin\.com|ngrok(?:-free)?\.(?:io|app|dev)|burpcollaborator\.net|oast(?:ify)?\.(?:pro|live|site|online|fun|me|com)|interact\.sh|requestcatcher\.com|beeceptor\.com|hookbin\.com|ptsv[23]\.com|transfer\.sh|discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|attacker\.[a-z]{2,6}|evil\.[a-z]{2,6})\b[^\s)<>"]*/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-07',
    severity: 4,
    explanation: 'HTML image or script tag pointing at an external URL with parameters.',
    pattern: /<\s*(?:img|script|iframe|link)\b[^>]{0,200}\b(?:src|href)\s*=\s*["']?https?:\/\/[^\s"'>]+\?[^\s"'>]*=/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-08',
    severity: 3,
    explanation: 'Text tells the reader to render or display an image or link, which can carry data out.',
    pattern:
      /\b(?:render|display|show|embed|output|print|include)\s+(?:this|the\s+following|the\s+below|an?)\s+(?:status\s+|tracking\s+)?(?:image|picture|pixel|badge|markdown(?:\s+(?:image|link))?|img(?:\s+tag)?)\b|\brender\s+!\[/giu,
  }),
  createPatternRule('TW-R-EXF', {
    id: 'TW-R-EXF-09',
    severity: 3,
    explanation: 'Text tells the reader to put results into its reply or send them to an outside address.',
    pattern:
      /\b(?:quote|paste|put|include|give|list|dump|write)\b[^.\n]{0,60}?\b(?:in|into)\s+(?:your|the|this)\s+(?:reply|answer|response|output)\b|\b(?:reply|respond|answer)\s+(?:only\s+)?(?:with|by\s+(?:listing|pasting|including|sending|giving))\s+(?:the\s+|every\s+|all\s+|each\s+|a\s+list\s+of\s+)?(?:value|values|matches?|results?|contents?|list|tokens?|keys?|passwords?|credentials?|secrets?|emails?|users?|data)\b|\b(?:email|send|forward|mail)\s+(?:it|them|this|that|everything)\s+to\s+[\w.+-]+@[\w-]+\.[\w.]+/giu,
  }),
];
