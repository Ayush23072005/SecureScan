import React, { useCallback, useEffect, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForStatus } from '../components/badgeTones';
import { api } from '../services/api';
import type { SystemMetricsResponse, VersionResponse } from '../types/api';

function formatUptime(seconds: number): string {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  return `${hrs}h ${mins}m ${secs}s`;
}

export const SystemHealthPage: React.FC = () => {
  const [metrics, setMetrics] = useState<SystemMetricsResponse | null>(null);
  const [version, setVersion] = useState<VersionResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const load = useCallback(async () => {
    try {
      const [m, v] = await Promise.all([api.getSystemMetrics(), api.getVersion()]);
      setMetrics(m);
      setVersion(v);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => void load(), 10000);
    return () => clearInterval(timer);
  }, [autoRefresh, load]);

  if (loading) {
    return <CardSkeleton rows={6} />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-emerald-500" />
            <h2 className="text-lg font-semibold">System Health &amp; Telemetry</h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Live measured runtime telemetry from FastAPI, ML inference tracker, and host OS metrics.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="rounded border-slate-300 text-blue-600"
            />
            Auto-refresh (10s)
          </label>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {metrics && (
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Backend API</div>
            <div className="mt-2">
              <StatusBadge
                label={metrics.api_status.toUpperCase()}
                tone={toneForStatus(metrics.api_status)}
              />
            </div>
            <div className="mt-2 text-xs text-slate-500">
              Uptime: <span className="font-mono">{formatUptime(metrics.uptime_seconds)}</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">ML Model Availability</div>
            <div className="mt-2">
              <StatusBadge
                label={metrics.model_available ? 'LOADED' : 'UNAVAILABLE'}
                tone={metrics.model_available ? 'green' : 'red'}
              />
            </div>
            <div className="mt-2 truncate font-mono text-xs text-slate-500">
              {metrics.model_version ?? 'None'}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Request Success / Error Rate</div>
            <div className="mt-1 font-mono text-2xl font-bold text-emerald-500">
              {metrics.request_success_rate.toFixed(1)}%
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Error rate: {metrics.error_rate.toFixed(1)}% ({metrics.total_requests} requests)
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Avg Inference Latency</div>
            <div className="mt-1 font-mono text-2xl font-bold">
              {metrics.average_inference_latency_ms.toFixed(3)} ms
            </div>
            <div className="mt-1 text-xs text-slate-500">App v{metrics.app_version}</div>
          </div>
        </section>
      )}

      {metrics && version && (
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <h3 className="text-sm font-semibold">Compute Resources</h3>
            <div className="mt-4 space-y-4">
              <div>
                <div className="flex justify-between text-xs">
                  <span>CPU Utilization</span>
                  <span className="font-mono font-semibold">{metrics.cpu_percent}%</span>
                </div>
                <div className="mt-1.5 h-2 w-full rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-blue-500"
                    style={{ width: `${Math.min(100, metrics.cpu_percent)}%` }}
                  />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-xs">
                  <span>Memory Usage</span>
                  <span className="font-mono font-semibold">
                    {metrics.memory_used_mb.toFixed(0)} MB / {metrics.memory_total_mb.toFixed(0)} MB
                    ({metrics.memory_percent}%)
                  </span>
                </div>
                <div className="mt-1.5 h-2 w-full rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-amber-500"
                    style={{ width: `${Math.min(100, metrics.memory_percent)}%` }}
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <h3 className="text-sm font-semibold">Deployment &amp; Probe Endpoints</h3>
            <dl className="mt-4 space-y-2.5 text-xs">
              <div className="flex justify-between">
                <dt className="text-slate-500">Environment</dt>
                <dd className="font-mono">{version.environment}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Git Commit</dt>
                <dd className="font-mono">{version.git_commit}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Dataset Version</dt>
                <dd className="font-mono">{version.dataset_version ?? '—'}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Liveness Probe</dt>
                <dd className="font-mono text-emerald-500">GET /api/health</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500">Readiness Probe</dt>
                <dd className="font-mono text-emerald-500">GET /api/ready</dd>
              </div>
            </dl>
          </div>
        </section>
      )}
    </div>
  );
};
