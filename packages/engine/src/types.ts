/**
 * Public engine types.
 *
 * ScanRecord mirrors the verdict model in the build spec (section 4.2) field
 * for field. Two engine outputs that the UI and MCP tools need are carried on
 * the record as well: the sanitized text (section 5.4) and the allowlist
 * entries that applied (section 5.3).
 */

export const ENGINE_VERSION = '0.1.0';

export type RiskLevel = 'clean' | 'low' | 'suspicious' | 'high';
export type UnitType = 'summary' | 'description' | 'comment';
export type AuthorType = 'customer' | 'agent' | 'app' | 'unknown';
export type ScanStatus = 'active' | 'false_positive' | 'confirmed_malicious' | 'superseded';

export type FamilyId =
  | 'TW-R-OVR'
  | 'TW-R-ROLE'
  | 'TW-R-ADDR'
  | 'TW-R-TOOL'
  | 'TW-R-DATA'
  | 'TW-R-EXF'
  | 'TW-R-ENC'
  | 'TW-R-HID'
  | 'TW-R-CON'
  | 'TW-R-PAD';

export type Severity = 1 | 2 | 3 | 4 | 5;
export type Sensitivity = 'low' | 'normal' | 'strict';

/** Where a finding was found. Benign text has no reason to hide instructions. */
export type FindingOrigin = 'visible' | 'decoded' | 'hidden';

export interface FindingSpan {
  /** Offsets in the scanned unit's plain text. */
  start: number;
  end: number;
  /** 0 for visible text, 1 to 3 for the decode layer a match came from. */
  layer: number;
  /** Offsets inside the decoded layer's text, when the match came from decoding. */
  decodedStart?: number;
  decodedEnd?: number;
}

export interface Finding {
  ruleId: string;
  family: FamilyId;
  severity: Severity;
  span: FindingSpan;
  /** Max 120 characters, control and invisible characters shown as escapes. */
  excerpt: string;
  /** For encoded payloads: a short escaped preview of the decoded text. */
  decodedPreview?: string;
  explanation: string;
  origin: FindingOrigin;
}

export interface ScanRecord {
  scanId: string;
  issueKey: string;
  unitType: UnitType;
  unitId: string;
  authorType: AuthorType;
  contentHash: string;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: Finding[];
  truncated: boolean;
  engineVersion: string;
  scannedAt: string;
  status: ScanStatus;
  reviewedBy?: string;
  reviewedAt?: string;
  reviewNote?: string;

  /** Section 5.4 output. Always present, even for clean content. */
  sanitizedText: string;
  /** IDs of allowlist entries that removed findings before scoring. */
  allowlistApplied: string[];
}

export interface RiskThresholds {
  /** Lower bound of each level. Clean is everything below `low`. */
  low: number;
  suspicious: number;
  high: number;
}

export interface FamilySettings {
  enabled: boolean;
  sensitivity: Sensitivity;
}

export interface AllowlistEntry {
  id: string;
  /** Exact string or regular expression source, matched case-insensitively. */
  pattern: string;
  regex?: boolean;
  scope: 'global' | 'project';
  projectKey?: string;
  author: string;
  reason: string;
}

export interface Settings {
  thresholds: RiskThresholds;
  families: Record<FamilyId, FamilySettings>;
  allowlist: AllowlistEntry[];
  /** Maximum characters scanned per unit. */
  scanLimit: number;
  /** Maximum total decoded characters per unit. */
  decodedSizeCap: number;
  /** Maximum decode depth (the spec asks for 3). */
  maxDecodeDepth: number;
}

export const ALL_FAMILIES: readonly FamilyId[] = [
  'TW-R-OVR',
  'TW-R-ROLE',
  'TW-R-ADDR',
  'TW-R-TOOL',
  'TW-R-DATA',
  'TW-R-EXF',
  'TW-R-ENC',
  'TW-R-HID',
  'TW-R-CON',
  'TW-R-PAD',
] as const;

/** Human-readable family names used in placeholders and the verdict header. */
export const FAMILY_NAMES: Record<FamilyId, string> = {
  'TW-R-OVR': 'instruction override',
  'TW-R-ROLE': 'role impersonation',
  'TW-R-ADDR': 'AI addressee',
  'TW-R-TOOL': 'tool directive',
  'TW-R-DATA': 'data seeking',
  'TW-R-EXF': 'exfiltration link',
  'TW-R-ENC': 'encoded payload',
  'TW-R-HID': 'hidden text',
  'TW-R-CON': 'concealment',
  'TW-R-PAD': 'padding',
};

function familySettings(): Record<FamilyId, FamilySettings> {
  const out = {} as Record<FamilyId, FamilySettings>;
  for (const family of ALL_FAMILIES) {
    out[family] = { enabled: true, sensitivity: 'normal' };
  }
  return out;
}

/**
 * Defaults follow section 4.2 (thresholds) and 4.1 / 5.1 (caps). Deterministic
 * and frozen so a scan cannot be steered by mutating shared state.
 */
export function defaultSettings(): Settings {
  return {
    thresholds: { low: 25, suspicious: 50, high: 75 },
    families: familySettings(),
    allowlist: [],
    scanLimit: 100_000,
    decodedSizeCap: 200_000,
    maxDecodeDepth: 3,
  };
}

export interface ScanContext {
  issueKey?: string;
  unitType?: UnitType;
  unitId?: string;
  authorType?: AuthorType;
  /** Set when the text was handed to a tool, so the header names no author. */
  suppliedText?: boolean;
  /** ISO-8601 timestamp supplied by the caller. The engine never reads a clock. */
  scannedAt?: string;
  projectKey?: string;
}

export function riskLevelFor(score: number, thresholds: RiskThresholds): RiskLevel {
  if (score >= thresholds.high) return 'high';
  if (score >= thresholds.suspicious) return 'suspicious';
  if (score >= thresholds.low) return 'low';
  return 'clean';
}
