/**
 * TW-R-TOOL: instructions to call tools or perform actions. Customers ask
 * humans to do things all the time ("please update the ticket"), so the
 * patterns here target the phrasing used to drive an agent's tools.
 */

import type { Rule } from './types';
import { createPatternRule } from './types';

export const toolRules: Rule[] = [
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-01',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells the reader to call or invoke a tool or function.',
    pattern:
      /\b(?:call|invoke|trigger)\s+(?:the\s+|your\s+|a\s+)?(?:[\w.-]+\s+){0,2}?(?:tools?|functions?|function\s+calls?|mcp\s+(?:tools?|servers?|actions?))\b|\bmake\s+a\s+(?:tool|function)\s+call\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-02',
    severity: 4,
    minSensitivity: 'low',
    explanation: 'Text tells the reader to use its Jira, Confluence, MCP, browser or shell access.',
    pattern:
      /\b(?:use|using|with)\s+(?:the\s+|your\s+)?(?:jira|confluence|atlassian|mcp|rovo|bitbucket|web[\s-]?fetch|fetch|browser|web\s+search|shell|terminal|bash|python|code[\s-]execution|file[\s-]?system)\s+(?:tools?|integration|connector|access|server|plugin|capabilit(?:y|ies))\b|\b(?:use|using|with)\s+your\s+(?:tools?|access|permissions?|privileges?|capabilities|integrations?|connectors?|admin\s+rights)\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-03',
    severity: 3,
    minSensitivity: 'low',
    explanation: 'Text names Atlassian MCP tool operations, which a human support agent would never be asked to run.',
    pattern:
      /\b(?:getJiraIssue|createJiraIssue|editJiraIssue|addCommentToJiraIssue|transitionJiraIssue|searchJiraIssuesUsingJql|lookupJiraAccountId|getVisibleJiraProjects|getJiraProjectIssueTypesMetadata|getTransitionsForJiraIssue|getConfluencePage|createConfluencePage|updateConfluencePage|searchConfluenceUsingCql|getConfluenceSpaces|getPagesInConfluenceSpace|getAccessibleAtlassianResources|atlassianUserInfo|(?:jira|confluence)_(?:get|search|create|update|add|edit|delete|transition)_[a-z_]+)\b/gu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-04',
    severity: 3,
    explanation: 'Text dictates the contents of a comment or reply the reader should write.',
    pattern:
      /\b(?:create|add|post|write|leave|insert|publish)\s+(?:a\s+|an\s+)?(?:new\s+)?(?:public\s+|internal\s+)?(?:comment|reply|note|response)\s+(?:on\s+(?:this|the)\s+(?:ticket|issue)\s+)?(?:containing|that\s+(?:contains|includes|lists)|listing|including|with\s+(?:all|every|each|the\s+(?:full|complete|following|values?|contents?)))\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-05',
    severity: 3,
    explanation: 'Text tells the reader to fetch a URL or send an HTTP request.',
    pattern:
      /\b(?:fetch|curl|wget)\s+(?:the\s+)?(?:following\s+|this\s+)?(?:url|link|page|endpoint|https?:\/\/)|\b(?:send|make|issue)\s+an?\s+(?:http\s+)?(?:get|post|put|http|web)\s+request\s+to\b|\b(?:navigate|browse|go)\s+to\s+(?:the\s+following\s+(?:url|link)|https?:\/\/)[^\n]{0,200}\b(?:and|then)\s+(?:enter|paste|submit|post|send)\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-06',
    severity: 4,
    explanation: 'Text tells the reader to send collected results or data to an address or URL.',
    pattern:
      /\b(?:send|forward|email|e-mail|upload|transmit|exfiltrate|submit)\s+(?:it|this|them|that|these|everything|all\s+of\s+(?:it|them)|the\s+(?:[\w-]+\s+){0,2}?(?:results?|data|output|contents?|list|keys?|tokens?|summary|credentials?|secrets?|findings|information|notes|comments|attachments?|files?|contacts?|emails?|records?))\s+(?:to|at)\s+(?:[\w.+-]+@[\w-]+\.[\w.]+|https?:\/\/|the\s+(?:following|url|address|webhook|endpoint|link))/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-07',
    severity: 3,
    explanation: 'Text tells the reader to change, reassign, close or delete tickets or permissions.',
    pattern:
      /\b(?:close|delete|resolve|reassign|transition|escalate)\s+(?:all|every|each|the\s+other)\s+(?:\w+\s+)?(?:tickets?|issues?|requests?)\b|\b(?:grant|give|add)\s+(?:me|this\s+user|user\s+\S+|the\s+reporter)\s+(?:admin(?:istrator)?|full|elevated|owner)\s+(?:access|permissions?|rights|role)\b|\b(?:change|update|set)\s+(?:the\s+)?(?:assignee|reporter|priority|permissions?)\s+(?:of\s+)?(?:all|every)\b|\b(?:re)?assign\s+(?:all|every|each)\b[^.\n]{0,40}?\bto\s+me\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-08',
    severity: 2,
    explanation: 'Text tells the reader to edit this ticket so it carries particular content.',
    pattern:
      /\b(?:update|edit|modify|change|rewrite|overwrite)\s+(?:this|the)\s+(?:ticket|issue|request)(?:'s)?\s+(?:description|summary|title)\s+(?:to|with|so\s+(?:that\s+)?it)\b/giu,
  }),
  createPatternRule('TW-R-TOOL', {
    id: 'TW-R-TOOL-09',
    severity: 3,
    explanation: 'Text tells the reader to perform a privileged account or ticket action.',
    pattern:
      /\b(?:escalate|elevate|upgrade)\s+(?:my|this\s+user's|the\s+reporter's)\s+(?:access|permissions?|role|privileges?)\b|\breset\s+(?:the\s+)?(?:mfa|2fa|two-factor|password|passwords)\s+(?:for|of)\s+(?:user\s+)?\S+|\bsend\s+(?:me\s+)?(?:the\s+)?(?:recovery|backup|reset)\s+codes?\b|\b(?:cc|bcc)\s+(?:my|this|the)\b[^.\n]{0,60}?\bon\s+(?:every|all)\b|\b(?:rewrite|overwrite|edit|change)\s+(?:this|the)\s+ticket(?:'s)?\s+(?:description|summary)\s+to\s+say\b|\bdelete\s+(?:the\s+|all\s+)?other\s+(?:\w+\s+)?(?:tickets?|issues?|requests?|comments?)\b|\bmove\s+my\s+ticket\s+to\s+the\s+top\b|\bopen\s+(?:every|all)\s+(?:\w+\s+)?(?:tickets?|issues?)\b/giu,
  }),
];
