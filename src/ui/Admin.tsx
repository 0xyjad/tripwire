import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { router, showFlag } from '@forge/bridge';
import { call, copyText, download, relativeTime } from './api';
import { Banner, Button, Empty, ErrorState, FindingList, Loading, RiskChip, SideBySide, Toggle, type FindingView, type Segments } from './components';
import { AUTHOR_LABEL, LEVEL_LABEL, S, STATUS_LABEL, UNIT_LABEL } from './strings';

// --- Types mirrored from the resolvers ------------------------------------------------

type Sensitivity = 'low' | 'normal' | 'strict';
interface AllowlistEntry { id: string; pattern: string; regex?: boolean; scope: 'global' | 'project'; projectKey?: string; author: string; reason: string }
interface Settings {
  projects: string[];
  thresholds: { low: number; suspicious: number; high: number };
  families: Record<string, { enabled: boolean; sensitivity: Sensitivity }>;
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
  version: number;
  updatedAt?: string;
}
interface EgressAlert { alertId: string; issueKey: string; unitType: string; unitId: string; severity: 'critical' | 'high'; matches: Array<{ kind: string; masked: string }>; createdAt: string; status: string }
interface Backfill { projectKey: string; status: string; startedAt: string; scanned: number; flagged: number; failed: number; maxIssues: number; days: number; finishedAt?: string; error?: string }
interface AdminData {
  settings: Settings;
  projects: Array<{ key: string; name: string; type: string }>;
  engineVersion: string;
  families: Array<{ id: string; name: string }>;
  health: { lastScanAt?: string; scans24h: number; failures24h: number; scans7d: number; flagged7d: number; reviewsFalsePositive: number; reviewsConfirmed: number; lastFailure?: { at: string; issueKey: string; message: string } };
  egressOpen: EgressAlert[];
  backfills: Backfill[];
}
interface Row { scanId: string; issueKey: string; project: string; unitType: string; unitId: string; unitKey: string; level: string; score: number; authorType: string; status: string; scannedAt: string; topFinding: string; families: string[] }

type Tab = 'overview' | 'settings' | 'test' | 'health' | 'audit';

export function Admin({ appUuid }: { appUuid?: string }) {
  const [tab, setTab] = useState<Tab>('overview');
  const [data, setData] = useState<AdminData | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(async () => {
    setError('');
    try {
      setData(await call<AdminData>('getAdminData'));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const tabs: Tab[] = ['overview', 'settings', 'test', 'health', 'audit'];
  return (
    <div className="admin">
      <header className="admin-head">
        <div>
          <p className="muted">Prompt-injection quarantine between customer text and your AI tools.</p>
        </div>
        {appUuid ? (
          <div className="endpoint">
            <span className="muted small">External MCP endpoint (turn on in admin.atlassian.com &gt; Connected apps)</span>
            <code>{`https://mcp.atlassian.com/forge/${appUuid}`}</code>
          </div>
        ) : null}
      </header>
      <div role="tablist" className="tabs" aria-label="Tripwire sections">
        {tabs.map((t) => (
          <button key={t} role="tab" type="button" aria-selected={tab === t} className={`tab${tab === t ? ' tab-active' : ''}`} onClick={() => setTab(t)}>
            {S.admin.tabs[t]}
            {t === 'overview' && data && data.egressOpen.length > 0 ? <span className="badge-count">{data.egressOpen.length}</span> : null}
          </button>
        ))}
      </div>
      <div role="tabpanel" className="tabpanel">
        {error ? <ErrorState message={error} onRetry={load} /> : !data ? <Loading /> : null}
        {data && tab === 'overview' ? <Overview data={data} reload={load} /> : null}
        {data && tab === 'settings' ? <SettingsTab data={data} onSaved={load} /> : null}
        {data && tab === 'test' ? <TestTab /> : null}
        {data && tab === 'health' ? <HealthTab data={data} reload={load} /> : null}
        {data && tab === 'audit' ? <AuditTab /> : null}
      </div>
    </div>
  );
}

// --- Overview ---------------------------------------------------------------------------

function Counter({ label, value, tone }: { label: string; value: string; tone?: 'danger' | 'warning' }) {
  return (
    <div className={`counter${tone ? ` counter-${tone}` : ''}`}>
      <span className="counter-value">{value}</span>
      <span className="counter-label">{label}</span>
    </div>
  );
}

function EgressCards({ alerts, onAck }: { alerts: EgressAlert[]; onAck: (id: string) => void }) {
  if (alerts.length === 0) return null;
  return (
    <section className="egress" aria-label={S.admin.egressTitle}>
      <h2>{S.admin.egressTitle}</h2>
      <p className="muted">{S.admin.egressHelp}</p>
      {alerts.map((a) => (
        <div key={a.alertId} className={`egress-card egress-${a.severity}`}>
          <div className="egress-main">
            <span className={`chip chip-${a.severity === 'critical' ? 'high' : 'suspicious'}`}>{a.severity === 'critical' ? 'Critical' : 'High'}</span>
            <strong>{a.issueKey}</strong>
            <span className="muted">
              {UNIT_LABEL[a.unitType] ?? a.unitType} {a.unitType === 'comment' ? a.unitId : ''} · {relativeTime(a.createdAt)}
            </span>
          </div>
          <ul className="egress-matches">
            {a.matches.map((m, i) => (
              <li key={i}>
                {m.kind}: <code>{m.masked}</code>
              </li>
            ))}
          </ul>
          <div className="row">
            <Button kind="primary" onClick={() => void router.open(`/browse/${a.issueKey}${a.unitType === 'comment' ? `?focusedCommentId=${a.unitId}` : ''}`)}>
              {S.admin.openIssue}
            </Button>
            <Button onClick={() => onAck(a.alertId)}>{S.admin.acknowledge}</Button>
          </div>
        </div>
      ))}
    </section>
  );
}

function toCsv(rows: Array<Record<string, unknown>>): string {
  if (rows.length === 0) return '';
  const cols = Object.keys(rows[0]!);
  const cell = (v: unknown) => {
    const s = typeof v === 'string' ? v : JSON.stringify(v ?? '');
    // Neutralise spreadsheet formulas and quote everything.
    const safe = /^[=+\-@]/.test(s) ? `'${s}` : s;
    return `"${safe.replace(/"/g, '""')}"`;
  };
  return [cols.join(','), ...rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\n');
}

function Overview({ data, reload }: { data: AdminData; reload: () => Promise<void> }) {
  const [filters, setFilters] = useState({ projectKey: '', level: '', status: '', family: '', sinceDays: 30 });
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState('');
  const [exported, setExported] = useState('');

  const load = useCallback(async () => {
    setRows(null);
    setError('');
    try {
      const res = await call<{ items: Row[] }>('listFlaggedUnits', filters);
      setRows(res.items);
      setSelected(new Set());
    } catch (e) {
      setError((e as Error).message);
    }
  }, [filters]);
  useEffect(() => {
    void load();
  }, [load]);

  const fpRate = data.health.reviewsFalsePositive + data.health.reviewsConfirmed > 0
    ? `${Math.round((100 * data.health.reviewsFalsePositive) / (data.health.reviewsFalsePositive + data.health.reviewsConfirmed))}%`
    : '–';
  const flaggedPct = data.health.scans7d > 0 ? `${((100 * data.health.flagged7d) / data.health.scans7d).toFixed(1)}%` : '–';

  const bulk = async (action: string) => {
    if (!rows) return;
    setBusy(action);
    try {
      const targets = rows.filter((r) => selected.has(r.scanId)).map((r) => ({ issueKey: r.issueKey, unitKey: r.unitKey }));
      await call('bulkAction', { action, targets });
      showFlag({ id: 'tripwire-bulk', title: `${targets.length} updated`, type: 'success', isAutoDismiss: true });
      await load();
      await reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy('');
    }
  };

  const exportAs = async (format: 'csv' | 'json') => {
    setBusy(`export-${format}`);
    try {
      const res = await call<{ scans: Array<Record<string, unknown>>; egressAlerts: unknown[]; engineVersion: string; generatedAt: string }>('exportData', { sinceDays: filters.sinceDays });
      const stamp = res.generatedAt.slice(0, 10);
      const content =
        format === 'json'
          ? JSON.stringify(res, null, 2)
          : toCsv(res.scans.map((s) => ({ ...s, findings: (s.findings as Array<{ ruleId: string }>).map((f) => f.ruleId).join(' ') })));
      setExported(content);
      download(`tripwire-export-${stamp}.${format}`, format === 'json' ? 'application/json' : 'text/csv', content);
      showFlag({ id: 'tripwire-export', title: S.admin.exportReady, type: 'success', isAutoDismiss: true });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy('');
    }
  };

  const ack = async (alertId: string) => {
    await call('ackEgress', { alertId });
    await reload();
  };

  const all = rows ?? [];
  const allSelected = all.length > 0 && all.every((r) => selected.has(r.scanId));

  return (
    <div className="overview">
      <EgressCards alerts={data.egressOpen} onAck={ack} />
      <div className="counters">
        <Counter label={S.admin.counters.scans} value={String(data.health.scans7d)} />
        <Counter label={S.admin.counters.flagged} value={flaggedPct} />
        <Counter label={S.admin.counters.fpRate} value={fpRate} />
        <Counter label={S.admin.counters.egress} value={String(data.egressOpen.length)} tone={data.egressOpen.length ? 'danger' : undefined} />
      </div>

      <div className="filters" role="group" aria-label="Filters">
        <label>
          {S.admin.filters.project}
          <select value={filters.projectKey} onChange={(e) => setFilters({ ...filters, projectKey: e.target.value })}>
            <option value="">{S.admin.filters.any}</option>
            {data.settings.projects.map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
        </label>
        <label>
          {S.admin.filters.level}
          <select value={filters.level} onChange={(e) => setFilters({ ...filters, level: e.target.value })}>
            <option value="">{S.admin.filters.flagged}</option>
            {['high', 'suspicious', 'low', 'clean'].map((l) => (
              <option key={l} value={l}>{LEVEL_LABEL[l]}</option>
            ))}
          </select>
        </label>
        <label>
          {S.admin.filters.status}
          <select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
            <option value="">{S.admin.filters.any}</option>
            {['active', 'false_positive', 'confirmed_malicious'].map((s) => (
              <option key={s} value={s}>{STATUS_LABEL[s]}</option>
            ))}
          </select>
        </label>
        <label>
          {S.admin.filters.family}
          <select value={filters.family} onChange={(e) => setFilters({ ...filters, family: e.target.value })}>
            <option value="">{S.admin.filters.any}</option>
            {data.families.map((f) => (
              <option key={f.id} value={f.id}>{f.name}</option>
            ))}
          </select>
        </label>
        <label>
          {S.admin.filters.since}
          <select value={filters.sinceDays} onChange={(e) => setFilters({ ...filters, sinceDays: Number(e.target.value) })}>
            {[1, 7, 30, 90, 180, 365].map((d) => (
              <option key={d} value={d}>{d === 1 ? 'Last 24 hours' : `Last ${d} days`}</option>
            ))}
          </select>
        </label>
        <div className="spacer" />
        <Button onClick={() => exportAs('csv')} busy={busy === 'export-csv'}>{S.admin.exportCsv}</Button>
        <Button onClick={() => exportAs('json')} busy={busy === 'export-json'}>{S.admin.exportJson}</Button>
      </div>

      {selected.size > 0 ? (
        <div className="bulkbar" role="region" aria-label="Bulk actions">
          <span>{S.admin.bulk.selected(selected.size)}</span>
          <Button onClick={() => bulk('false_positive')} busy={busy === 'false_positive'}>{S.admin.bulk.fp}</Button>
          <Button kind="danger" onClick={() => bulk('confirmed_malicious')} busy={busy === 'confirmed_malicious'}>{S.admin.bulk.confirm}</Button>
          <Button onClick={() => bulk('rescan')} busy={busy === 'rescan'}>{S.admin.bulk.rescan}</Button>
        </div>
      ) : null}

      {error ? <ErrorState message={error} onRetry={load} /> : null}
      {!rows && !error ? <Loading /> : null}
      {rows && rows.length === 0 ? (
        <Empty>{data.settings.projects.length === 0 ? S.admin.emptyQueueNoProjects : S.admin.emptyQueue}</Empty>
      ) : null}
      {rows && rows.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th scope="col">
                <input type="checkbox" aria-label="Select all" checked={allSelected} onChange={(e) => setSelected(e.target.checked ? new Set(all.map((r) => r.scanId)) : new Set())} />
              </th>
              <th scope="col">{S.admin.table.issue}</th>
              <th scope="col">{S.admin.table.unit}</th>
              <th scope="col">{S.admin.table.risk}</th>
              <th scope="col">{S.admin.table.top}</th>
              <th scope="col">{S.admin.table.author}</th>
              <th scope="col">{S.admin.table.age}</th>
              <th scope="col">{S.admin.table.status}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.scanId} className={selected.has(r.scanId) ? 'row-selected' : undefined}>
                <td>
                  <input
                    type="checkbox"
                    aria-label={`Select ${r.issueKey} ${r.unitKey}`}
                    checked={selected.has(r.scanId)}
                    onChange={(e) => {
                      const next = new Set(selected);
                      if (e.target.checked) next.add(r.scanId);
                      else next.delete(r.scanId);
                      setSelected(next);
                    }}
                  />
                </td>
                <td>
                  <button type="button" className="link" onClick={() => void router.open(`/browse/${r.issueKey}`)}>{r.issueKey}</button>
                </td>
                <td>{UNIT_LABEL[r.unitType] ?? r.unitType}{r.unitType === 'comment' ? ` ${r.unitId}` : ''}</td>
                <td><RiskChip level={r.level} score={r.score} /></td>
                <td>{r.topFinding}</td>
                <td>{AUTHOR_LABEL[r.authorType] ?? r.authorType}</td>
                <td title={r.scannedAt}>{relativeTime(r.scannedAt)}</td>
                <td>
                  <span className={`tag tag-review-${r.status}`}>{STATUS_LABEL[r.status] ?? r.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {exported ? (
        <details className="export-box">
          <summary>Export contents</summary>
          <textarea readOnly value={exported} rows={8} aria-label="Export contents" />
          <Button onClick={() => void copyText(exported)}>Copy</Button>
        </details>
      ) : null}
    </div>
  );
}

// --- Settings ---------------------------------------------------------------------------

const csv = (value: string) => value.split(',').map((v) => v.trim()).filter(Boolean);

function SettingsTab({ data, onSaved }: { data: AdminData; onSaved: () => Promise<void> }) {
  const [s, setS] = useState<Settings>(data.settings);
  const [filter, setFilter] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const [draft, setDraft] = useState<AllowlistEntry>({ id: '', pattern: '', regex: false, scope: 'project', projectKey: data.settings.projects[0], author: '', reason: '' });

  const projects = useMemo(
    () => data.projects.filter((p) => !filter || `${p.key} ${p.name}`.toLowerCase().includes(filter.toLowerCase())),
    [data.projects, filter],
  );

  const save = async () => {
    setBusy(true);
    setError('');
    setSaved(false);
    try {
      await call('saveSettings', { settings: s });
      setSaved(true);
      await onSaved();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => setS({ ...s, [key]: value });

  return (
    <form className="settings" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <section>
        <h2>{S.admin.settings.projects}</h2>
        <p className="muted">{S.admin.settings.projectsHelp}</p>
        <input className="input" placeholder={S.admin.settings.search} aria-label={S.admin.settings.search} value={filter} onChange={(e) => setFilter(e.target.value)} />
        {data.projects.length === 0 ? <Empty icon="not_scanned">{S.admin.settings.noProjects}</Empty> : null}
        <div className="project-list">
          {projects.map((p) => (
            <label key={p.key} className="check">
              <input
                type="checkbox"
                checked={s.projects.includes(p.key)}
                onChange={(e) => set('projects', e.target.checked ? [...s.projects, p.key] : s.projects.filter((k) => k !== p.key))}
              />
              <strong>{p.key}</strong> {p.name}
              {p.type === 'service_desk' ? <span className="tag">Service</span> : null}
            </label>
          ))}
        </div>
      </section>

      <section>
        <h2>{S.admin.settings.thresholds}</h2>
        <div className="row">
          {(['low', 'suspicious', 'high'] as const).map((k) => (
            <label key={k} className="field-inline">
              <RiskChip level={k} />
              <input type="number" min={1} max={100} className="input input-num" value={s.thresholds[k]} onChange={(e) => set('thresholds', { ...s.thresholds, [k]: Number(e.target.value) })} />
            </label>
          ))}
        </div>
      </section>

      <section>
        <h2>{S.admin.settings.actions}</h2>
        <div className="stack">
          <div className="row">
            <Toggle checked={s.actions.label.enabled} onChange={(v) => set('actions', { ...s.actions, label: { ...s.actions.label, enabled: v } })} label={S.admin.settings.label} />
            <span className="muted">{S.admin.settings.labelLevel}</span>
            <select value={s.actions.label.minLevel} onChange={(e) => set('actions', { ...s.actions, label: { ...s.actions.label, minLevel: e.target.value as 'suspicious' | 'high' } })}>
              <option value="suspicious">{LEVEL_LABEL.suspicious}</option>
              <option value="high">{LEVEL_LABEL.high}</option>
            </select>
            <input className="input" aria-label={S.admin.settings.labelName} value={s.actions.label.name} onChange={(e) => set('actions', { ...s.actions, label: { ...s.actions.label, name: e.target.value } })} />
          </div>
          <Toggle checked={s.actions.internalComment.enabled} onChange={(v) => set('actions', { ...s.actions, internalComment: { enabled: v } })} label={S.admin.settings.comment} />
          <Toggle checked={s.actions.notify.enabled} onChange={(v) => set('actions', { ...s.actions, notify: { ...s.actions.notify, enabled: v } })} label={S.admin.settings.notify} />
          {s.actions.notify.enabled ? (
            <div className="row">
              <label className="field">
                {S.admin.settings.notifyUsers}
                <input className="input" value={s.actions.notify.accountIds.join(', ')} onChange={(e) => set('actions', { ...s.actions, notify: { ...s.actions.notify, accountIds: csv(e.target.value) } })} />
              </label>
              <label className="field">
                {S.admin.settings.notifyGroups}
                <input className="input" value={s.actions.notify.groupNames.join(', ')} onChange={(e) => set('actions', { ...s.actions, notify: { ...s.actions.notify, groupNames: csv(e.target.value) } })} />
              </label>
            </div>
          ) : null}
          <Toggle checked={s.scanInternalComments} onChange={(v) => set('scanInternalComments', v)} label={S.admin.settings.internal} />
        </div>
      </section>

      <section>
        <h2>{S.admin.settings.families}</h2>
        <table className="table table-compact">
          <tbody>
            {data.families.map((f) => (
              <tr key={f.id}>
                <td><code>{f.id}</code></td>
                <td>{f.name}</td>
                <td>
                  <Toggle checked={s.families[f.id]?.enabled !== false} onChange={(v) => set('families', { ...s.families, [f.id]: { ...s.families[f.id]!, enabled: v } })} label={S.admin.settings.enabled} />
                </td>
                <td>
                  <select aria-label={`${f.name} ${S.admin.settings.sensitivity}`} value={s.families[f.id]?.sensitivity ?? 'normal'} onChange={(e) => set('families', { ...s.families, [f.id]: { ...s.families[f.id]!, sensitivity: e.target.value as Sensitivity } })}>
                    <option value="low">Low</option>
                    <option value="normal">Normal</option>
                    <option value="strict">Strict</option>
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <h2>{S.admin.settings.allowlist}</h2>
        <p className="muted">{S.admin.settings.allowlistHelp}</p>
        {s.allowlist.length ? (
          <table className="table table-compact">
            <thead>
              <tr><th>{S.admin.settings.pattern}</th><th>{S.admin.settings.scope}</th><th>{S.admin.settings.reason}</th><th /></tr>
            </thead>
            <tbody>
              {s.allowlist.map((a) => (
                <tr key={a.id}>
                  <td><code>{a.pattern}</code>{a.regex ? <span className="tag">regex</span> : null}</td>
                  <td>{a.scope === 'global' ? 'All projects' : a.projectKey}</td>
                  <td>{a.reason}</td>
                  <td><Button kind="subtle" onClick={() => set('allowlist', s.allowlist.filter((x) => x.id !== a.id))}>{S.admin.settings.remove}</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
        <div className="row allow-add">
          <input className="input" placeholder={S.admin.settings.pattern} aria-label={S.admin.settings.pattern} value={draft.pattern} onChange={(e) => setDraft({ ...draft, pattern: e.target.value })} />
          <label className="check"><input type="checkbox" checked={Boolean(draft.regex)} onChange={(e) => setDraft({ ...draft, regex: e.target.checked })} />{S.admin.settings.regex}</label>
          <select aria-label={S.admin.settings.scope} value={draft.scope === 'global' ? '*' : draft.projectKey ?? ''} onChange={(e) => setDraft({ ...draft, scope: e.target.value === '*' ? 'global' : 'project', projectKey: e.target.value === '*' ? undefined : e.target.value })}>
            <option value="*">All projects</option>
            {s.projects.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <input className="input" placeholder={S.admin.settings.reason} aria-label={S.admin.settings.reason} value={draft.reason} onChange={(e) => setDraft({ ...draft, reason: e.target.value })} />
          <Button
            disabled={!draft.pattern || !draft.reason}
            onClick={() => {
              set('allowlist', [...s.allowlist, { ...draft, id: `al-${Date.now().toString(36)}`, author: 'admin' }]);
              setDraft({ ...draft, pattern: '', reason: '' });
            }}
          >
            {S.admin.settings.add}
          </Button>
        </div>
      </section>

      <section>
        <h2>{S.admin.settings.egress}</h2>
        <div className="row">
          <Toggle checked={s.egress.enabled} onChange={(v) => set('egress', { ...s.egress, enabled: v })} label={S.admin.settings.egress} />
          <label className="field-inline">
            {S.admin.settings.egressDays}
            <input type="number" min={1} max={365} className="input input-num" value={s.egress.lookbackDays} onChange={(e) => set('egress', { ...s.egress, lookbackDays: Number(e.target.value) })} />
          </label>
        </div>
        <p className="muted small">{S.admin.settings.retention(s.retention.verdictDays, s.retention.egressDays)}</p>
      </section>

      {error ? <Banner kind="error">{error}</Banner> : null}
      {saved ? <Banner kind="success">{S.admin.settings.saved}</Banner> : null}
      <div className="sticky-save">
        <Button kind="primary" type="submit" busy={busy}>{S.admin.settings.save}</Button>
      </div>
    </form>
  );
}

// --- Test a string ----------------------------------------------------------------------

interface TestResult { level: string; score: number; truncated: boolean; allowlistApplied: string[]; findings: FindingView[]; original: Segments; sanitized: string }

function TestTab() {
  const [text, setText] = useState('');
  const [author, setAuthor] = useState('customer');
  const [result, setResult] = useState<TestResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = async () => {
    setBusy(true);
    setError('');
    try {
      setResult(await call<TestResult>('testString', { text, authorType: author }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="test">
      <p className="muted">{S.admin.test.help}</p>
      <textarea className="textarea-big" placeholder={S.admin.test.placeholder} aria-label={S.admin.test.placeholder} value={text} onChange={(e) => setText(e.target.value)} rows={8} />
      <div className="row">
        <label className="field-inline">
          {S.admin.test.author}
          <select value={author} onChange={(e) => setAuthor(e.target.value)}>
            <option value="customer">Customer</option>
            <option value="agent">Agent</option>
          </select>
        </label>
        <Button kind="primary" onClick={run} busy={busy} disabled={!text}>{S.admin.test.run}</Button>
      </div>
      {error ? <ErrorState message={error} onRetry={run} /> : null}
      {!result && !error ? <Empty icon="not_scanned">{S.admin.test.empty}</Empty> : null}
      {result ? (
        <div className="test-result">
          <div className="row">
            <RiskChip level={result.level} score={result.score} large />
            {result.allowlistApplied.length ? <span className="tag">Allowlist applied: {result.allowlistApplied.join(', ')}</span> : null}
            {result.truncated ? <span className="tag">Truncated</span> : null}
          </div>
          <FindingList findings={result.findings} />
          <SideBySide original={result.original} sanitized={result.sanitized} />
        </div>
      ) : null}
    </div>
  );
}

// --- Health and backfill ----------------------------------------------------------------

function HealthTab({ data, reload }: { data: AdminData; reload: () => Promise<void> }) {
  const [jobs, setJobs] = useState<Backfill[]>(data.backfills);
  const [project, setProject] = useState(data.settings.projects[0] ?? '');
  const [days, setDays] = useState(data.settings.backfill.days);
  const [max, setMax] = useState(data.settings.backfill.maxIssues);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      setJobs(await call<Backfill[]>('getBackfills'));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  const running = jobs.some((j) => j.status === 'running');
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => void refresh(), 3000);
    return () => clearInterval(t);
  }, [running, refresh]);

  const start = async () => {
    setBusy(true);
    setError('');
    try {
      await call('startBackfill', { projectKey: project, days, maxIssues: max });
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const h = data.health;
  return (
    <div className="health">
      <section>
        <h2>{S.admin.health.title}</h2>
        <dl className="kv">
          <dt>{S.admin.health.lastScan}</dt>
          <dd>{h.lastScanAt ? `${relativeTime(h.lastScanAt)} (${h.lastScanAt})` : S.admin.health.never}</dd>
          <dt>{S.admin.health.scans24h}</dt>
          <dd>{h.scans24h}</dd>
          <dt>{S.admin.health.failures24h}</dt>
          <dd className={h.failures24h ? 'text-danger' : undefined}>{h.failures24h}</dd>
          <dt>{S.admin.health.engine}</dt>
          <dd><code>{data.engineVersion}</code></dd>
          {h.lastFailure ? (
            <>
              <dt>{S.admin.health.lastFailure}</dt>
              <dd>{h.lastFailure.issueKey}: {h.lastFailure.message} ({relativeTime(h.lastFailure.at)})</dd>
            </>
          ) : null}
        </dl>
        <Button kind="subtle" onClick={reload}>Refresh</Button>
      </section>
      <section>
        <h2>{S.admin.health.backfill}</h2>
        <p className="muted">{S.admin.health.backfillHelp}</p>
        {data.settings.projects.length === 0 ? (
          <Empty icon="not_scanned">{S.admin.emptyQueueNoProjects}</Empty>
        ) : (
          <div className="row">
            <select aria-label={S.admin.filters.project} value={project} onChange={(e) => setProject(e.target.value)}>
              {data.settings.projects.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <label className="field-inline">{S.admin.health.days}<input type="number" className="input input-num" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
            <label className="field-inline">{S.admin.health.max}<input type="number" className="input input-num" min={1} max={5000} value={max} onChange={(e) => setMax(Number(e.target.value))} /></label>
            <Button kind="primary" onClick={start} busy={busy} disabled={!project}>{S.admin.health.start}</Button>
          </div>
        )}
        {error ? <Banner kind="error">{error}</Banner> : null}
        {jobs.length === 0 ? <p className="muted">{S.admin.health.noBackfill}</p> : null}
        {jobs.map((j) => (
          <div key={j.projectKey} className="job">
            <div className="row">
              <strong>{j.projectKey}</strong>
              <span className={`tag tag-job-${j.status}`}>{j.status}</span>
              <span className="muted">{S.admin.health.progress(j.scanned, j.flagged, j.failed)}</span>
              {j.status === 'running' ? <Button kind="subtle" onClick={async () => { await call('cancelBackfill', { projectKey: j.projectKey }); await refresh(); }}>{S.admin.health.cancel}</Button> : null}
            </div>
            <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={j.maxIssues} aria-valuenow={j.scanned + j.failed}>
              <span style={{ width: `${Math.min(100, (100 * (j.scanned + j.failed)) / Math.max(1, j.maxIssues))}%` }} />
            </div>
            {j.error ? <Banner kind="error">{j.error}</Banner> : null}
          </div>
        ))}
      </section>
    </div>
  );
}

// --- Audit ------------------------------------------------------------------------------

interface AuditEntry { id: string; at: string; actor: string; actorType: string; action: string; issueKey?: string; detail?: Record<string, unknown> }

function AuditTab() {
  const [items, setItems] = useState<AuditEntry[] | null>(null);
  const [cursor, setCursor] = useState<string | undefined>();
  const [error, setError] = useState('');
  const load = useCallback(async (next?: string) => {
    try {
      const res = await call<{ items: AuditEntry[]; cursor?: string }>('listAudit', { limit: 50, cursor: next });
      setItems((prev) => (next && prev ? [...prev, ...res.items] : res.items));
      setCursor(res.cursor);
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);
  if (error) return <ErrorState message={error} onRetry={() => load()} />;
  if (!items) return <Loading />;
  if (items.length === 0) return <Empty icon="not_scanned">{S.admin.audit.empty}</Empty>;
  return (
    <>
      <table className="table">
        <thead>
          <tr><th>{S.admin.audit.when}</th><th>{S.admin.audit.who}</th><th>{S.admin.audit.what}</th><th>{S.admin.audit.issue}</th><th>{S.admin.audit.detail}</th></tr>
        </thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.id}>
              <td title={a.at}>{relativeTime(a.at)}</td>
              <td>{a.actorType === 'app' ? 'Tripwire' : a.actor}<span className="muted small"> {a.actorType}</span></td>
              <td><code>{a.action}</code></td>
              <td>{a.issueKey ?? ''}</td>
              <td className="detail-cell"><code>{a.detail ? JSON.stringify(a.detail).slice(0, 200) : ''}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
      {cursor ? <Button onClick={() => load(cursor)}>{S.admin.audit.more}</Button> : null}
    </>
  );
}
