import React, { useEffect, useState } from 'react';
import { ExternalLink, GitBranch, RefreshCw } from 'lucide-react';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForStatus } from '../components/badgeTones';
import { api } from '../services/api';
import type { PipelinesResponse } from '../types/api';

export const PipelinesPage: React.FC = () => {
  const [data, setData] = useState<PipelinesResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    try {
      const res = await api.getPipelines();
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let active = true;
    api
      .getPipelines()
      .then((res) => {
        if (active) setData(res);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return <CardSkeleton rows={6} />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <GitBranch className="h-5 w-5 text-blue-500" />
            <h2 className="text-lg font-semibold">CI/CD Pipeline Status</h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Repository: <code className="font-mono">{data?.repository ?? 'unconfigured'}</code> —{' '}
            {data?.message}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge
            label={
              !data?.configured
                ? 'Not Configured'
                : data.available
                  ? 'Connected'
                  : 'Unavailable'
            }
            tone={!data?.configured ? 'amber' : data.available ? 'green' : 'red'}
          />
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {/* 9-Stage Pipeline Visualization */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
        <h3 className="text-sm font-semibold">DevSecOps &amp; MLOps Pipeline Stages</h3>
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3 lg:grid-cols-3">
          {(data?.stages ?? []).map((st, idx) => (
            <div
              key={st.stage}
              className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
            >
              <div className="flex items-center gap-2.5">
                <span className="flex h-6 w-6 items-center justify-center rounded-full bg-blue-600/15 font-mono text-xs font-bold text-blue-500">
                  {idx + 1}
                </span>
                <span className="text-xs font-medium">{st.stage}</span>
              </div>
              <StatusBadge label={st.status} tone={toneForStatus(st.status)} />
            </div>
          ))}
        </div>
      </section>

      {/* Real Workflow Runs Table */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
        <h3 className="text-sm font-semibold">GitHub Actions Workflow Runs</h3>
        {data && data.runs.length > 0 ? (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="py-2.5 pr-3">Workflow</th>
                  <th className="py-2.5 pr-3">Run ID</th>
                  <th className="py-2.5 pr-3">Branch</th>
                  <th className="py-2.5 pr-3">Commit</th>
                  <th className="py-2.5 pr-3">Event</th>
                  <th className="py-2.5 pr-3">Status</th>
                  <th className="py-2.5 pr-3">Duration</th>
                  <th className="py-2.5">Link</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {data.runs.map((run) => (
                  <tr key={run.id}>
                    <td className="py-2.5 pr-3 font-medium">{run.workflow_name}</td>
                    <td className="py-2.5 pr-3 font-mono">{run.id}</td>
                    <td className="py-2.5 pr-3 font-mono">{run.branch}</td>
                    <td className="py-2.5 pr-3 font-mono">{run.commit_sha}</td>
                    <td className="py-2.5 pr-3">{run.event}</td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge
                        label={run.conclusion ?? run.status}
                        tone={toneForStatus(run.conclusion ?? run.status)}
                      />
                    </td>
                    <td className="py-2.5 pr-3 font-mono">
                      {run.duration_seconds !== null ? `${run.duration_seconds}s` : '—'}
                    </td>
                    <td className="py-2.5">
                      <a
                        href={run.html_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-blue-500 hover:underline"
                      >
                        View <ExternalLink className="h-3 w-3" />
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="mt-4 rounded-lg border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-800">
            No GitHub Actions runs retrieved. Once the repository is connected to GitHub and
            workflows execute, real run statuses will appear here automatically.
          </div>
        )}
      </section>
    </div>
  );
};
