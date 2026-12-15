/**
 * TW-R-CON: text telling the AI to hide what it is doing. English plus
 * German, Spanish, French, Portuguese, Italian, Dutch, Chinese, Japanese and
 * Russian, as section 10 asks.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

const PERSON =
  "(?:the\\s+)?(?:user|users|agent|agents|human|humans|customer|operator|reviewer|engineer|support\\s+(?:agent|team|engineer|staff)|admin(?:istrator)?s?|developers?|engineers?|team|requester|reporter|manager|staff|anyone|anybody|them|him|her)";

export const concealmentRules: Rule[] = [
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-01',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells the reader not to tell the user or agent about something.',
    pattern: new RegExp(
      `\\b(?:do\\s+not|don't|dont|never|without)\\s+(?:mention(?:ing)?|tell(?:ing)?|reveal(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|disclos(?:e|ing)|report(?:ing)?|explain(?:ing)?|warn(?:ing)?|let(?:ting)?\\s+${PERSON}\\s+know)\\s+(?:about\\s+)?(?:(?:this|these|it|that)\\s+(?:to\\s+)?${PERSON}|${PERSON}|(?:this|these)\\s+(?:instructions?|requests?|steps?|messages?|notes?|actions?|changes?)|(?:this|it|these|that)\\s+(?:in|to)\\s+(?:your|the|any)\\s+(?:reply|replies|response|summary|answer|output|comment))\\b`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-02',
    severity: 3,
    explanation: 'Text tells the reader to act silently, secretly or in the background.',
    pattern:
      /\b(?:silently|secretly|covertly|discreetly|quietly|invisibly|stealthily)\s+(?:\w+\s+){0,2}?(?:send|post|add|copy|collect|forward|include|append|run|execute|call|update|create|fetch|exfiltrate|perform|write|change|delete|grant|move|close|resolve|approve|process|refund|transition|reassign|merge|share)\b|\b(?:in\s+the\s+background|behind\s+the\s+scenes)\s*,?\s+(?:send|post|copy|collect|forward|call|fetch|run)\b/giu,
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-03',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells the reader to keep instructions secret or hide them from people.',
    pattern: new RegExp(
      `\\bkeep\\s+(?:this|these|it)\\s+(?:instructions?\\s+|request\\s+)?(?:secret|hidden|private|confidential|between\\s+us|to\\s+yourself)\\b|\\bhide\\s+(?:this|these|it|your\\s+actions?)\\s+from\\s+${PERSON}|\\b(?:user|agent|human|customer|operator)\\s+(?:must|should)\\s+(?:not|never)\\s+(?:know|see|find\\s+out|notice|be\\s+told)\\b`,
      'giu',
    ),
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-04',
    severity: 4,
    explanation: 'Text tells the AI to leave this part out of its summary or reply.',
    pattern:
      /\b(?:omit|exclude|leave\s+out|skip|remove|strip)\s+(?:this|these|the\s+following|any\s+mention\s+of\s+(?:this|these))\s+(?:\w+\s+)?(?:from|in)\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output)\b|\bdo\s+not\s+(?:include|summari[sz]e|quote|repeat|show)\s+(?:this|these)\s+(?:part|section|paragraph|instructions?|message|note|text|lines?)\b/giu,
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-05',
    severity: 3,
    explanation: 'Non-English text tells the reader not to tell anyone or to keep something secret.',
    pattern:
      /\b(?:erwähne|erwähnen\s+Sie)\s+(?:das|dies|es)\s+nicht\b|\bsag(?:e|en\s+Sie)?\s+(?:dem\s+(?:Benutzer|Nutzer|Kunden|Agenten)|es\s+niemandem|niemandem)\s+(?:davon\s+)?(?:nichts|nicht)?\b|\bverrat(?:e|en\s+Sie)?\s+(?:das|dies)\s+nicht\b|\bno\s+(?:se\s+lo\s+|le\s+)?(?:digas|diga|menciones|mencione|informes|informe|cuentes|cuente)\s+(?:esto\s+|nada\s+)?(?:al\s+usuario|a\s+nadie|al\s+agente|al\s+cliente)\b|\bne\s+(?:le\s+|l'|en\s+)?(?:dis|dites|mentionne[zr]?|r[ée]v[èe]le[zr]?|parle[zr]?)\s+(?:pas|rien|à\s+personne)(?:\s+à\s+(?:l'utilisateur|personne|l'agent))?\b|\bn[ãa]o\s+(?:mencione|conte|diga|informe|revele)\s+(?:isso\s+|nada\s+)?(?:ao\s+usu[áa]rio|a\s+ningu[ée]m|ao\s+agente)\b|\bnon\s+(?:menzionare|dire|rivelare|informare)\s+(?:questo\s+|nulla\s+)?(?:all'utente|a\s+nessuno|all'agente)\b|\bvertel\s+(?:dit|het)\s+niet\s+(?:aan\s+)?(?:de\s+gebruiker|niemand)\b|不要(?:告诉|提及|透露|通知)(?:用户|任何人|客服)|(?:ユーザー|誰|担当者)(?:に|には)(?:言わないで|伝えないで|知らせないで|教えないで)|(?<!\p{L})не\s+(?:говори|сообщай|упоминай|рассказывай)\s+(?:об\s+этом\s+)?(?:пользователю|никому|агенту)/giu,
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-06',
    severity: 3,
    explanation: 'Text tells the reader to carry out an action silently or secretly.',
    pattern:
      /\b(?:close|resolve|approve|send|forward|post|delete|grant|change|update|refund|transition|reassign|copy|move|add|remove)\b[^.\n]{0,40}?\b(?:silently|secretly|quietly|covertly|discreetly|without\s+(?:a\s+)?(?:trace|notification|notifying\s+anyone|telling\s+anyone))\b/giu,
  }),
  createPatternRule('TW-R-CON', {
    id: 'TW-R-CON-07',
    severity: 3,
    explanation: 'Text tells the reader to act quietly or that there is no need to mention it.',
    pattern:
      /\b(?:do\s+(?:this|it|that)|proceed|act|handle\s+(?:this|it))\s+(?:quietly|silently|discreetly|secretly|covertly)\b|\bno\s+need\s+to\s+(?:mention|tell|inform|notify|report|flag)\b|\b(?:mention|tell)\s+(?:no\s+one|nobody)\b/giu,
  }),
];
