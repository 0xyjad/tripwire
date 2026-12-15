/**
 * Admin settings, stored in Forge storage. Defaults follow the spec: no
 * projects in scope until an admin opts in, internal comments scanned,
 * label and internal-comment actions on, notifications off.
 */

import { kvs } from '@forge/kvs';
import {
  ALL_FAMILIES,
  defaultSettings as defaultEngineSettings,
  type Settings as EngineSettings,
} from '../packages/engine/src/index';
import type { AppSettings } from './types';

const KEY = 'settings:v1';

export function defaultAppSettings(): AppSettings {
  const engine = defaultEngineSettings();
  return {
    projects: [],
    thresholds: engine.thresholds,
    families: engine.families,
    allowlist: [],
    scanInternalComments: true,
    actions: {
      label: { enabled: true, minLevel: 'suspicious', name: 'tripwire-flagged' },
      internalComment: { enabled: true },
      notify: { enabled: false, accountIds: [], groupNames: [] },
    },
    egress: { enabled: true, lookbackDays: 30 },
    backfill: { days: 30, maxIssues: 500 },
    retention: { verdictDays: 180, egressDays: 365 },
    scanLimit: engine.scanLimit,
    version: 1,
  };
}

/** Merge stored settings over defaults so new fields always have a value. */
export function normalizeSettings(stored: Partial<AppSettings> | undefined): AppSettings {
  const base = defaultAppSettings();
  if (!stored) return base;
  const families = { ...base.families };
  for (const family of ALL_FAMILIES) {
    const value = stored.families?.[family];
    if (value) families[family] = { enabled: value.enabled !== false, sensitivity: value.sensitivity ?? 'normal' };
  }
  return {
    ...base,
    ...stored,
    projects: Array.isArray(stored.projects) ? stored.projects.map(String) : base.projects,
    thresholds: { ...base.thresholds, ...stored.thresholds },
    families,
    allowlist: Array.isArray(stored.allowlist) ? stored.allowlist : [],
    actions: {
      label: { ...base.actions.label, ...stored.actions?.label },
      internalComment: { ...base.actions.internalComment, ...stored.actions?.internalComment },
      notify: { ...base.actions.notify, ...stored.actions?.notify },
    },
    egress: { ...base.egress, ...stored.egress },
    backfill: { ...base.backfill, ...stored.backfill },
    retention: { ...base.retention, ...stored.retention },
    version: typeof stored.version === 'number' ? stored.version : base.version,
  };
}

export function validateSettings(settings: AppSettings): string[] {
  const errors: string[] = [];
  const { low, suspicious, high } = settings.thresholds;
  if (!(low > 0 && low < suspicious && suspicious < high && high <= 100)) {
    errors.push('Thresholds must increase: 0 < low < suspicious < high <= 100.');
  }
  if (!/^[A-Za-z0-9_.-]{1,255}$/.test(settings.actions.label.name)) {
    errors.push('The label may only contain letters, digits, dots, dashes and underscores.');
  }
  if (settings.egress.lookbackDays < 1 || settings.egress.lookbackDays > 365) errors.push('Egress look-back must be 1 to 365 days.');
  if (settings.backfill.maxIssues < 1 || settings.backfill.maxIssues > 5000) errors.push('Backfill limit must be 1 to 5000 issues.');
  if (settings.scanLimit < 1000 || settings.scanLimit > 500_000) errors.push('Scan limit must be 1,000 to 500,000 characters.');
  for (const entry of settings.allowlist) {
    if (!entry.pattern || entry.pattern.length > 500) errors.push(`Allowlist entry ${entry.id} needs a pattern of 1 to 500 characters.`);
    if (entry.regex) {
      try {
        new RegExp(entry.pattern, 'iu');
      } catch {
        errors.push(`Allowlist entry ${entry.id} is not a valid regular expression.`);
      }
    }
    if (!entry.reason) errors.push(`Allowlist entry ${entry.id} needs a reason.`);
  }
  return errors;
}

export async function loadSettings(): Promise<AppSettings> {
  return normalizeSettings(await kvs.get<Partial<AppSettings>>(KEY));
}

export async function saveSettings(settings: AppSettings, accountId: string, now: string): Promise<AppSettings> {
  const previous = await loadSettings();
  const next: AppSettings = { ...settings, version: previous.version + 1, updatedBy: accountId, updatedAt: now };
  await kvs.set(KEY, next);
  return next;
}

export function toEngineSettings(settings: AppSettings): EngineSettings {
  const engine = defaultEngineSettings();
  return {
    ...engine,
    thresholds: settings.thresholds,
    families: settings.families,
    allowlist: settings.allowlist,
    scanLimit: settings.scanLimit,
  };
}

export function isInScope(settings: AppSettings, projectKey: string): boolean {
  return settings.projects.includes(projectKey);
}
