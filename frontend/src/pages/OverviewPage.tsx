import React, { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForClassification, toneForStatus } from '../components/badgeTones';
import { api } from '../services/api';
import type {
  AnalyticsResponse,
  ModelsMetricsResponse,
  PipelinesResponse,
  SystemMetricsResponse,
} from '../types/api';

export const OverviewPage: React.FC = () => {
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [models, setModels] = useState<ModelsMetricsResponse | null>(null);
  const [pipelines, setPipelines] = useState<PipelinesResponse | null>(null);
  const [system, setSystem] = useState<SystemMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      setLoading(true);
      try {
        const [a, m, p, s] = await Promise.all([
          api.getAnalytics(30),
          api.getModelMetrics().catch(() => null),
          api.getPipelines().catch(() => null),
          api.getSystemMetrics().catch(() => null),
        ]);
        if (!mounted) return;
        setAnalytics(a);
        setModels(m);
        setPipelines(p);
        setSystem(s);
      } finally {
        if (mounted) setLoading(false);
      }
    };
    void load();
    return () => {
      mounted = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <CardSkeleton />
        <CardSkeleton />
        <CardSkeleton />
        <CardSkeleton />
      </div>
    );
  }

  const testMetrics = models?.evaluation.test_metrics;
  const latestRun = pipelines?.runs[0];
  const ciStatus = !pipelines?.configured
    ? 'Not Configured'
    : !pipelines.available
      ? 'Unavailable'
      : latestRun?.conclusion ?? latestRun?.status ?? 'Unknown';

  return (
    <div className="space-y-6">
      {/* Top KPI Grid */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total URLs Scanned</div>
          <div className="mt-1 text-2xl font-bold tabular-nums">{analytics?.total_scans ?? 0}</div>
          <div className="mt-2 flex gap-2 text-xs">
            <span className="text-emerald-500">{analytics?.likely_legitimate ?? 0} legit</span>
            <span className="text-amber-500">{analytics?.suspicious ?? 0} uncertain</span>
            <span className="text-red-500">{analytics?.likely_phishing ?? 0} phishing</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="text-xs text-slate-500 dark:text-slate-400">Production Model</div>
          <div className="mt-1 text-lg font-bold">
            {models?.evaluation.algorithm ?? 'Unavailable'}
          </div>
          <div className="mt-1 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
            {models?.evaluation.model_version ?? 'No model loaded'}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Held-Out Test Performance
          </div>
          <div className="mt-1 text-2xl font-bold tabular-nums">
            {testMetrics ? `${(testMetrics.accuracy * 100).toFixed(2)}%` : '—'}
            <span className="ml-1.5 text-xs font-normal text-slate-400">Accuracy</span>
          </div>
          <div className="mt-2 flex gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>
              Recall:{' '}
              <strong className="text-slate-900 dark:text-slate-100">
                {testMetrics ? `${(testMetrics.recall * 100).toFixed(2)}%` : '—'}
              </strong>
            </span>
            <span>
              F1:{' '}
              <strong className="text-slate-900 dark:text-slate-100">
                {testMetrics ? `${(testMetrics.f1_score * 100).toFixed(2)}%` : '—'}
              </strong>
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="text-xs text-slate-500 dark:text-slate-400">Ops &amp; CI/CD Status</div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <StatusBadge
              label={`API: ${system?.api_status ?? 'unknown'}`}
              tone={toneForStatus(system?.api_status)}
            />
            <StatusBadge label={`CI: ${ciStatus}`} tone={toneForStatus(ciStatus)} />
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Avg inference latency:{' '}
            <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
              {analytics?.average_inference_ms
                ? `${analytics.average_inference_ms.toFixed(3)} ms`
                : `${testMetrics?.inference_latency_ms ?? 0} ms`}
            </span>
          </div>
        </div>
      </section>

      {/* Charts Row 1 */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70 lg:col-span-2">
          <h3 className="text-sm font-semibold">URL Scan Activity Over Time</h3>
          {analytics && analytics.daily_trend.length > 0 ? (
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={analytics.daily_trend}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Area
                    type="monotone"
                    dataKey="legitimate"
                    stackId="1"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.25}
                    name="Likely legitimate"
                  />
                  <Area
                    type="monotone"
                    dataKey="suspicious"
                    stackId="1"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.25}
                    name="Suspicious"
                  />
                  <Area
                    type="monotone"
                    dataKey="phishing"
                    stackId="1"
                    stroke="#ef4444"
                    fill="#ef4444"
                    fillOpacity={0.3}
                    name="Likely phishing"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              No scan records yet. Scan URLs to populate live activity trends.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Threat Classification Distribution</h3>
          {analytics && analytics.total_scans > 0 ? (
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={analytics.classification_breakdown}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={3}
                  >
                    {analytics.classification_breakdown.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              No classification data recorded yet.
            </div>
          )}
        </div>
      </section>

      {/* Charts Row 2 */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Model Performance Comparison (Validation)</h3>
          {models?.evaluation.candidate_comparison.length ? (
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={models.evaluation.candidate_comparison}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="algorithm" tick={{ fontSize: 11 }} />
                  <YAxis domain={[0.8, 1]} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="accuracy" name="Accuracy" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="recall" name="Phishing Recall" fill="#10b981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="f1_score" name="F1 Score" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              Model comparison metrics unavailable.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Risk Score Distribution</h3>
          {analytics && analytics.total_scans > 0 ? (
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={analytics.risk_score_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="bucket" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" name="URLs" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              Scan URLs to view risk score distribution.
            </div>
          )}
        </div>
      </section>

      {/* Indicators + Recent Activity */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Frequently Detected Risk Indicators</h3>
          {analytics && analytics.top_risk_indicators.length > 0 ? (
            <ul className="mt-4 space-y-2">
              {analytics.top_risk_indicators.map((ind) => (
                <li
                  key={ind.indicator}
                  className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-950/60"
                >
                  <span>{ind.indicator}</span>
                  <span className="font-mono font-semibold">{ind.count}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-xs text-slate-500">No risk indicator counts recorded yet.</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Recent Scan Activity</h3>
          {analytics && analytics.recent_scans.length > 0 ? (
            <div className="mt-4 space-y-2">
              {analytics.recent_scans.slice(0, 6).map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-950/60"
                >
                  <code className="truncate font-mono">{item.redacted_url}</code>
                  <StatusBadge
                    label={`${item.risk_score.toFixed(0)}/100`}
                    tone={toneForClassification(item.classification)}
                  />
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-4 text-xs text-slate-500">No recent scans recorded yet.</p>
          )}
        </div>
      </section>
    </div>
  );
};
