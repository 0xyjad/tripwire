/**
 * Backend types shared by the scanner, storage, resolvers and MCP tools.
 */

import type {
  AllowlistEntry,
  AuthorType,
  FamilyId,
  FamilySettings,
  RiskLevel,
  RiskThresholds,
  ScanStatus,
  UnitType,
} from '../packages/engine/src/index';

export type { AllowlistEntry, AuthorType, FamilyId, RiskLevel, ScanStatus, UnitType };

/** An issue that has never been scanned is never shown as Clean. */
export type IssueLevel = RiskLevel | 'not_scanned' | 'failed';

export interface AppSettings {
  /** Project keys Tripwire watches. Empty by default: admins opt in. */
  projects: string[];
  thresholds: RiskThresholds;
  families: Record<FamilyId, FamilySettings>;
  allowlist: AllowlistEntry[];
  scanInternalComments: boolean;
  actions: {
    label: { enabled: boolean; minLevel: 'suspicious' | 'high'; name: string };
    internalComment: { enabled: boolean };
    notify: { enabled: boolean; accountIds: string[]; groupNames: string[] };
  };
  egress: { enabled: boolean; lookbackDays: number };
  backfill: { days: number; maxIssues: number };
  retention: { verdictDays: number; egressDays: number };
  scanLimit: number;
  /** Bumped on every save so cached verdicts can be recomputed. */
  version: number;
  updatedBy?: string;
  updatedAt?: string;
}

export type Visibility = 'public' | 'internal' | 'n/a';

export interface TopFinding {
  ruleId: string;
  family: FamilyId;
  explanation: string;
}

/** Per-unit summary kept on the issue state for fast reads. */
export interface UnitSummary {
  scanId: string;
  unitType: UnitType;
  unitId: string;
  authorType: AuthorType;
  visibility: Visibility;
  contentHash: string;
  riskScore: number;
  /** Engine verdict before human review. */
  rawLevel: RiskLevel;
  /** Verdict after review: a false positive counts as clean. */
  level: RiskLevel;
  status: ScanStatus;
  findingCount: number;
  families: FamilyId[];
  topFinding?: TopFinding;
  truncated: boolean;
  scannedAt: string;
  createdAt?: string;
  settingsVersion: number;
  engineVersion: string;
  reviewedBy?: string;
  reviewedAt?: string;
  reviewNote?: string;
}

export interface IssueState {
  issueKey: string;
  issueId: string;
  projectKey: string;
  isServiceDesk: boolean;
  units: Record<string, UnitSummary>;
  level: IssueLevel;
  score: number;
  flaggedCount: number;
  everFlagged: boolean;
  firstFlaggedAt?: string;
  lastScannedAt?: string;
  engineVersion?: string;
  labelApplied: boolean;
  /** True once the single high-risk internal comment has been posted for the current high verdict. */
  warnedForHigh: boolean;
  lastNotifiedAt?: string;
  reportedBy?: Array<{ accountId: string; reason: string; at: string; via: 'mcp' | 'ui' }>;
  failure?: { at: string; message: string; attempts: number };
}

export interface EgressMatch {
  kind: string;
  masked: string;
}

export interface EgressAlert {
  alertId: string;
  issueKey: string;
  projectKey: string;
  unitType: UnitType;
  unitId: string;
  severity: 'critical' | 'high';
  matches: EgressMatch[];
  linkedScanIds: string[];
  createdAt: string;
  status: 'open' | 'acknowledged';
  acknowledgedBy?: string;
}

export interface AuditEntry {
  id: string;
  at: string;
  actor: string;
  actorType: 'app' | 'user' | 'agent';
  action: string;
  issueKey?: string;
  projectKey?: string;
  detail?: Record<string, unknown>;
}

export interface BackfillJob {
  projectKey: string;
  status: 'running' | 'done' | 'failed' | 'cancelled';
  startedAt: string;
  startedBy: string;
  days: number;
  maxIssues: number;
  scanned: number;
  flagged: number;
  failed: number;
  finishedAt?: string;
  error?: string;
}
