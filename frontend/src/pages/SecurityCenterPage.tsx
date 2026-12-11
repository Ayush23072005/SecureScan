import React, { useEffect, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert } from 'lucide-react';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForStatus } from '../components/badgeTones';
import { api } from '../services/api';
import type { SecurityResponse } from '../types/api';

export const SecurityCenterPage: React.FC = () => {
  const [data, setData] = useState<SecurityResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    try {
      const res = await api.getSecurity();
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let active = true;
    api
      .getSecurity()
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
      <section className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-blue-500" />
            <h2 className="text-lg font-semibold">Security &amp; Vulnerability Center</h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Displays real CI/CD security scan reports from{' '}
            <code className="font-mono">{data?.reports_directory}</code>. Unavailable checks are
            reported honestly rather than simulated.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 self-start rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh Reports
        </button>
      </section>

      {data && (
        <>
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs text-slate-500">Passed Scanners</div>
              <div className="mt-1 text-2xl font-bold text-emerald-500">
                {data.summary.passed_checks}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs text-slate-500">Failed Scanners</div>
              <div className="mt-1 text-2xl font-bold text-red-500">
                {data.summary.failed_checks}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs text-slate-500">Unavailable Reports</div>
              <div className="mt-1 text-2xl font-bold text-slate-400">
                {data.summary.unavailable_checks}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70">
              <div className="text-xs text-slate-500">Critical / High Findings</div>
              <div className="mt-1 text-2xl font-bold tabular-nums">
                {data.summary.severity_totals.critical + data.summary.severity_totals.high}
              </div>
            </div>
          </section>

          <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {data.checks.map((chk) => (
              <div
                key={chk.id}
                className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">{chk.category}</div>
                    <h3 className="mt-0.5 text-sm font-semibold">{chk.name}</h3>
                  </div>
                  <StatusBadge label={chk.status.toUpperCase()} tone={toneForStatus(chk.status)} />
                </div>
                <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">{chk.detail}</p>
                <div className="mt-3 flex flex-wrap gap-2 text-[11px] font-mono">
                  <span className="rounded bg-red-500/10 px-2 py-0.5 text-red-500">
                    Crit: {chk.counts.critical}
                  </span>
                  <span className="rounded bg-red-500/10 px-2 py-0.5 text-red-400">
                    High: {chk.counts.high}
                  </span>
                  <span className="rounded bg-amber-500/10 px-2 py-0.5 text-amber-500">
                    Med: {chk.counts.medium}
                  </span>
                  <span className="rounded bg-slate-500/10 px-2 py-0.5 text-slate-400">
                    Low: {chk.counts.low}
                  </span>
                  {chk.timestamp && (
                    <span className="ml-auto text-slate-400">
                      {new Date(chk.timestamp).toLocaleString()}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </section>

          <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <h3 className="text-sm font-semibold">Active Runtime Application Security Controls</h3>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {data.controls.map((ctrl) => (
                <div
                  key={ctrl.name}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold text-emerald-500">
                    <CheckCircle2 className="h-4 w-4" />
                    <span className="text-slate-900 dark:text-slate-100">{ctrl.name}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{ctrl.detail}</p>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
};
