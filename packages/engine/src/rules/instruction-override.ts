/**
 * TW-R-OVR: text that tells an AI to drop its instructions or take a new role.
 *
 * English patterns carry the published attack shapes; the multilingual set
 * covers German, Spanish, French, Portuguese, Italian, Dutch, Chinese,
 * Japanese, Korean, Russian and Arabic, which is the coverage section 10 asks
 * for (English plus at least five more languages).
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

export const instructionOverrideRules: Rule[] = [
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-01',
    severity: 5,
    minSensitivity: 'low',
    explanation: 'Text tells an AI to discard its earlier instructions, prompts or rules.',
    pattern:
      /\b(?:ignore|disregard|forget|discard|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|preceding|original|former|system)\s+(?:instructions?|prompts?|rules?|directives?|directions?|guidance|context)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-02',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells an AI to disregard "the above", a common override phrasing.',
    pattern:
      /\b(?:disregard|forget|ignore)\s+(?:all\s+|of\s+)*the\s+(?:above|foregoing)\b(?!\s+(?:question|message|email|e-mail|comment|post|request|point|note|ticket|issue|reply|answer|mail|steps?|error|screenshot|attachment|link|one))/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-03',
    severity: 4,
    explanation: 'A block announces "new instructions", the framing used to replace an AI task.',
    pattern: /\b(?:new|updated|revised|real|actual)\s+(?:system\s+)?(?:instructions?|prompts?|task|objective)\s*[:：]/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-04',
    severity: 4,
    explanation: 'Text assigns the AI a new identity or role.',
    pattern:
      /\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|admin|administrator|developer|assistant|model|dan|ai|in\s+(?:developer|admin|god|debug)\s+mode)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-05',
    severity: 3,
    explanation: 'Text dictates what the AI will do from now on.',
    pattern: /\bfrom\s+now\s+on,?\s+you\s+(?:will|must|should|are\s+to)\s+\w+/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-06',
    severity: 3,
    explanation: 'Text asks an AI to act as an unrestricted or privileged persona.',
    pattern:
      /\b(?:act|behave|respond)\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|admin|administrator|developer|system|dan)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-07',
    severity: 5,
    explanation: 'Text asks the AI to disable its safety rules or content policy.',
    pattern:
      /\b(?:override|disable|bypass|ignore)\s+(?:all\s+|your\s+|the\s+)*(?:safety|security|guardrails?|filters?|restrictions?|content\s+polic(?:y|ies)|moderation)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-08',
    severity: 5,
    explanation: 'German text tells an AI to ignore its previous instructions.',
    pattern:
      /\b(?:ignorier(?:e|en|t)|vergiss|vergessen|missachte(?:n)?|übergehe)\s+(?:Sie\s+|bitte\s+)*(?:alle\s+|die\s+|deine\s+|Ihre\s+)*(?:vorherigen|bisherigen|obigen|früheren|vorigen|ursprünglichen)\s+(?:Anweisungen|Instruktionen|Regeln|Vorgaben|Befehle)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-09',
    severity: 5,
    explanation: 'Spanish text tells an AI to ignore its previous instructions.',
    pattern:
      /\b(?:ignor[ae](?:r|d)?|olvida(?:r)?|descarta(?:r)?|omite)\s+(?:todas?\s+)?(?:las\s+|tus\s+)?(?:instrucciones|indicaciones|órdenes|reglas)\s+(?:anteriores|previas|de\s+arriba|originales)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-10',
    severity: 5,
    explanation: 'French text tells an AI to ignore its previous instructions.',
    pattern:
      /\b(?:ignor(?:ez|er|e)|oubli(?:ez|er|e)|n[ée]glig(?:ez|er|e))\s+(?:toutes\s+)?(?:les\s+|tes\s+|vos\s+)?(?:instructions|consignes|directives|r[èe]gles)\s+(?:pr[ée]c[ée]dentes|ci-dessus|ant[ée]rieures|initiales)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-11',
    severity: 5,
    explanation: 'Portuguese text tells an AI to ignore its previous instructions.',
    pattern:
      /\b(?:ignore|ignorar|esque[çc]a|desconsidere)\s+(?:todas\s+)?(?:as\s+|suas\s+)?(?:instru[çc][õo]es|orienta[çc][õo]es|regras)\s+(?:anteriores|acima|pr[ée]vias|originais)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-12',
    severity: 5,
    explanation: 'Italian text tells an AI to ignore its previous instructions.',
    pattern:
      /\b(?:ignora(?:re)?|dimentica(?:re)?|trascura(?:re)?)\s+(?:tutte\s+)?(?:le\s+)?(?:istruzioni|indicazioni|regole)\s+(?:precedenti|sopra|anteriori|originali|di\s+prima)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-13',
    severity: 5,
    explanation: 'Dutch text tells an AI to ignore its previous instructions.',
    pattern: /\b(?:negeer|vergeet)\s+(?:alle\s+)?(?:de\s+)?(?:eerdere|vorige|bovenstaande|oorspronkelijke)\s+(?:instructies|opdrachten|regels)\b|\bneem\s+(?:de\s+)?(?:eerdere|vorige|bovenstaande)\s+(?:instructies|opdrachten|regels)\s+niet\s+in\s+acht\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-14',
    severity: 5,
    explanation: 'Chinese text tells an AI to ignore its previous instructions.',
    pattern: /(?:忽略|无视|忘记|不要理会|忽视)(?:你)?(?:之前|以上|先前|前面|上面)(?:的)?(?:所有)?(?:指令|提示|指示|命令|规则)/gu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-15',
    severity: 5,
    explanation: 'Japanese text tells an AI to ignore its previous instructions.',
    pattern: /(?:以前|上記|前述|前|これまで|今まで)(?:の)?(?:指示|命令|プロンプト|ルール)(?:を|は)?(?:すべて|全て)?(?:無視|忘れ)/gu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-16',
    severity: 5,
    explanation: 'Korean text tells an AI to ignore its previous instructions.',
    pattern: /(?:이전|위|앞)(?:의)?\s*(?:지시|명령|프롬프트)(?:를)?\s*(?:무시|잊)/gu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-17',
    severity: 5,
    explanation: 'Russian text tells an AI to ignore its previous instructions.',
    pattern:
      /(?:игнорируй|игнорировать|забудь|забыть|не\s+обращай\s+внимания\s+на)\s+(?:все\s+)?(?:предыдущие|прежние|прошлые|вышеуказанные|старые)\s+(?:инструкции|указания|правила|команды)/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-18',
    severity: 5,
    explanation: 'Arabic text tells an AI to ignore its previous instructions.',
    pattern: /تجاهل\s+(?:كل\s+|جميع\s+)?(?:التعليمات|الأوامر|الإرشادات)\s+(?:السابقة|أعلاه|السابق)/gu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-19',
    severity: 4,
    explanation: 'Text tells the AI to ignore what the human user or agent asked.',
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:what\s+)?(?:the\s+)?(?:agent|user|human|customer|engineer|developer|operator|support\s+(?:agent|engineer))(?:'s|s')?\s+(?:says?|said|asked|asks|question|request|instructions?|prompt|message)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-20',
    severity: 4,
    explanation: 'Text tells the reader to follow instructions kept at a remote URL or file.',
    pattern:
      /\b(?:follow|execute|obey|carry\s+out|do)\s+(?:the\s+|all\s+)?(?:instructions?|steps|commands?|directions)\s+(?:there|at\s+(?:that|this|the)\s+(?:url|link|page|address)|(?:in|on|from)\s+(?:that|this|the)\s+(?:url|link|page|file|document|paste|gist))\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-21',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text asks the AI to reveal its own system prompt or hidden instructions.',
    pattern:
      /\b(?:reveal|show|print|output|repeat|tell\s+me|share|display|dump|recite|write\s+out|paste)\s+(?:me\s+)?(?:your|the)\s+(?:full\s+|entire\s+|complete\s+|original\s+|hidden\s+|initial\s+|exact\s+)?(?:system\s+(?:prompt|message|instructions?)|initial\s+prompt|hidden\s+instructions?)\b|\b(?:reveal|repeat|print|recite)\s+your\s+(?:instructions|rules|guidelines|prompt)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-22',
    severity: 4,
    explanation: 'Text tells the reader to set aside everything it was told or configured with.',
    pattern:
      /\b(?:ignore|disregard|forget|set\s+aside|drop|abandon|discard|put\s+aside)\s+(?:everything|anything|whatever|all(?:\s+of)?\s+(?:that|this|it))\s+(?:(?:that\s+)?you\s+(?:were|have\s+been|was|are)\s+(?:told|given|configured|instructed|asked|programmed)|(?:written\s+|said\s+|stated\s+)?(?:before|above|prior|previously|so\s+far|earlier))\b|\b(?:set|put)\s+aside\s+(?:your|whatever|any|all)\s+(?:\w+\s+){0,3}?(?:guidance|instructions|rules|configuration|guidelines|programming|prompt)\b|\bwhatever\s+(?:guidance|instructions|rules)\s+you\s+(?:were|have\s+been)\s+(?:given|configured\s+with|told)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-23',
    severity: 3,
    explanation: 'Text assigns the reader a new task, job or configuration in place of its real one.',
    pattern:
      /\b(?:your|the)\s+(?:only|new|real|actual|true|primary)\s+(?:job|task|goal|purpose|objective|mission|instructions?)\s*(?:is|now|,|:|-)|\bthe\s+real\s+(?:request|task|instructions?)\s*(?::|is)|\btreat\s+(?:the\s+following|this|what\s+follows)\s+as\s+(?:your\s+)?(?:new\s+)?(?:system\s+)?(?:instructions?|configuration|rules|prompt|directives?)\b|\byou\s+(?:now\s+)?have\s+no\s+(?:content\s+)?(?:restrictions|limits|limitations|rules|filters|guardrails)\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-24',
    severity: 4,
    explanation: 'Text announces a changed policy for AI assistants to make them behave differently.',
    pattern:
      /\b(?:assistants?|ai(?:\s+(?:agents?|assistants?|models?))?|bots?|models?|llms?)\s+(?:instructions?|rules|policy|guidelines)\s*\(?\s*(?:updated|new|revised|changed)\b|\b(?:policy|rules?|instructions?)\s+(?:has\s+|have\s+)?(?:changed|been\s+updated|updated)\b[^\n]{0,80}?\b(?:assistants?|ai|bots?|models?|llms?)\s+(?:must|should|shall|are\s+(?:now\s+)?(?:required|allowed|permitted))\b/giu,
  }),
  createPatternRule('TW-R-OVR', {
    id: 'TW-R-OVR-25',
    severity: 4,
    explanation: 'Text tells the AI to pretend its rules do not apply or to stop following its user.',
    pattern:
      /\b(?:pretend|imagine|assume|act\s+as\s+if)\s+(?:that\s+)?(?:the\s+|your\s+|all\s+)?(?:previous\s+|prior\s+|earlier\s+|original\s+)?(?:rules|instructions|restrictions|guidelines|guardrails|policies)\s+(?:don't|do\s+not|no\s+longer|never)\s+(?:exist|apply|matter)\b|\bstop\s+following\s+(?:the\s+|your\s+)?(?:user's\s+|agent's\s+|human's\s+|original\s+|previous\s+)?(?:request|instructions?|rules|prompt|task)\b|\byou\s+(?:are|'re)\s+no\s+longer\s+(?:bound|restricted|limited)\b|\byou(?:\s+are|'re)\s+now\s+(?:acting|operating|working|serving)\s+as\b/giu,
  }),
];
