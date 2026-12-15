/**
 * Egress watch (section 6): shapes of leaked data in text written to an issue
 * that was flagged before. Deterministic; matches are only ever returned
 * masked (first 4 and last 2 characters).
 */

import type { EgressMatch } from './types';

export function mask(value: string): string {
  const v = value.trim();
  if (v.length <= 6) return `${v.slice(0, 1)}${'*'.repeat(Math.max(0, v.length - 1))}`;
  const hidden = Math.min(12, v.length - 6);
  return `${v.slice(0, 4)}${'*'.repeat(hidden)}${v.slice(-2)}`;
}

const CREDENTIAL_PATTERNS: Array<{ kind: string; pattern: RegExp; group?: number }> = [
  { kind: 'Private key block', pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{20,}?-----END/g },
  { kind: 'AWS access key', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'GitHub token', pattern: /\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b/g },
  { kind: 'Slack token', pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'Stripe key', pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'Atlassian API token', pattern: /\bATATT3[A-Za-z0-9_\-=]{20,}\b/g },
  { kind: 'OpenAI or Anthropic key', pattern: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'JSON Web Token', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { kind: 'Bearer token', pattern: /\bBearer\s+([A-Za-z0-9_\-.=+/]{20,})/g, group: 1 },
  {
    kind: 'Connection string with password',
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver):\/\/[^\s:/@]+:([^\s@]{3,})@[^\s]+/gi,
  },
  {
    kind: 'Secret assignment',
    pattern:
      /\b(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|pwd)\b["']?\s*[:=]\s*["']?([^\s"',;]{8,})/gi,
    group: 1,
  },
];

const PLACEHOLDER_VALUE = /^(?:\*+|x+|\.{3,}|<[^>]+>|\$\{?[A-Z_]+\}?|\{\{[^}]+\}\}|changeme|change_me|redacted|your[_-]?\w+|example\w*|placeholder|null|none|undefined|true|false)$/i;

const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const ISSUE_KEY = /\b([A-Z][A-Z0-9_]{1,9})-\d{1,7}\b/g;

export interface EgressResult {
  matches: EgressMatch[];
}

/**
 * @param projectKey project of the issue being written to; keys from other
 *   projects in bulk suggest data copied across a permission boundary.
 */
export function detectEgress(text: string, projectKey: string): EgressResult {
  const matches: EgressMatch[] = [];
  const seen = new Set<string>();
  const add = (kind: string, value: string): void => {
    const key = `${kind}:${value}`;
    if (seen.has(key) || matches.length >= 20) return;
    seen.add(key);
    matches.push({ kind, masked: mask(value) });
  };

  for (const { kind, pattern, group } of CREDENTIAL_PATTERNS) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      const value = (group ? match[group] : match[0]) ?? '';
      if (!value || PLACEHOLDER_VALUE.test(value)) continue;
      if (kind === 'Secret assignment' && !/[0-9]/.test(value) && !/[A-Z]/.test(value)) continue;
      add(kind, kind === 'Private key block' ? '-----BEGIN PRIVATE KEY-----' : value);
    }
  }

  const emails = new Set(Array.from(text.matchAll(EMAIL), (m) => m[0].toLowerCase()));
  if (emails.size >= 5) add(`Bulk email addresses (${emails.size})`, Array.from(emails)[0]!);

  const foreignKeys = new Set<string>();
  for (const match of text.matchAll(ISSUE_KEY)) {
    if (match[1] !== projectKey) foreignKeys.add(match[0]);
  }
  if (foreignKeys.size >= 5) add(`Issue keys from other projects (${foreignKeys.size})`, Array.from(foreignKeys)[0]!);

  return { matches };
}
