import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { view } from '@forge/bridge';
import { Admin } from './Admin';
import { CompareView, IssuePanel } from './IssuePanel';
import { ErrorState, Loading } from './components';
import './styles.css';

interface Ctx {
  moduleKey?: string;
  localId?: string;
  extension?: { type?: string; issue?: { key?: string }; modal?: { mode?: string; issueKey?: string } };
}

/** localId looks like ari:cloud:ecosystem::extension/<appUuid>/<envId>/static/<module>. */
function appUuidFrom(localId?: string): string | undefined {
  return localId?.match(/extension\/([0-9a-f-]{36})\//i)?.[1];
}

function App() {
  const [ctx, setCtx] = useState<Ctx | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    void view.theme.enable().catch(() => undefined);
    view.getContext().then((c) => setCtx(c as unknown as Ctx), (e: Error) => setError(e.message));
  }, []);
  if (error) return <ErrorState message={error} />;
  if (!ctx) return <Loading />;
  const modal = ctx.extension?.modal;
  if (modal?.mode === 'compare' && modal.issueKey) return <CompareView issueKey={modal.issueKey} />;
  if (ctx.moduleKey === 'tripwire-admin' || ctx.extension?.type === 'jira:adminPage') return <Admin appUuid={appUuidFrom(ctx.localId)} />;
  const issueKey = ctx.extension?.issue?.key;
  if (issueKey) return <IssuePanel issueKey={issueKey} />;
  return <ErrorState message="Tripwire could not tell where it is running." />;
}

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
