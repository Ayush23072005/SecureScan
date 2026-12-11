import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForStatus } from '../components/badgeTones';
import { api } from '../services/api';
import type { ModelsMetricsResponse } from '../types/api';

export const ModelRegistryPage: React.FC = () => {
  const [data, setData] = useState<ModelsMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      setLoading(true);
      try {
        const res = await api.getModelMetrics();
        if (mounted) setData(res);
      } catch (err) {
        if (mounted) setError(err instanceof Error ? err.message : 'Failed to load model metrics.');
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
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <CardSkeleton rows={5} />
        <CardSkeleton rows={5} />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-sm text-amber-500">
        {error ?? 'Model evaluation metrics unavailable.'}
      </div>
    );
  }

  const { evaluation, models } = data;
  const cm = evaluation.test_metrics.confusion_matrix;

  return (
    <div className="space-y-6">
      {/* Production Model Card */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Active Production Model
            </div>
            <h2 className="mt-1 text-xl font-bold">{evaluation.algorithm}</h2>
            <p className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
              Version: {evaluation.model_version} · Dataset: {evaluation.dataset_version} · Commit:{' '}
              {evaluation.git_commit}
            </p>
          </div>
          <StatusBadge label="Production Deployed" tone="green" />
        </div>

        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: 'Test Accuracy', val: `${(evaluation.test_metrics.accuracy * 100).toFixed(2)}%` },
            { label: 'Test Precision', val: `${(evaluation.test_metrics.precision * 100).toFixed(2)}%` },
            { label: 'Phishing Recall', val: `${(evaluation.test_metrics.recall * 100).toFixed(2)}%` },
            { label: 'Test F1 Score', val: `${(evaluation.test_metrics.f1_score * 100).toFixed(2)}%` },
            { label: 'Test ROC-AUC', val: `${(evaluation.test_metrics.roc_auc * 100).toFixed(2)}%` },
            { label: 'Artifact Size', val: `${evaluation.test_metrics.artifact_size_mb.toFixed(2)} MB` },
          ].map((m) => (
            <div
              key={m.label}
              className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
            >
              <div className="text-[11px] text-slate-500 dark:text-slate-400">{m.label}</div>
              <div className="mt-1 font-mono text-lg font-bold">{m.val}</div>
            </div>
          ))}
        </div>
      </section>

      {/* ROC Curve + Confusion Matrix */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">Held-Out Test ROC Curve</h3>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={evaluation.test_metrics.roc_curve}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                <XAxis dataKey="fpr" type="number" domain={[0, 1]} tick={{ fontSize: 11 }} />
                <YAxis dataKey="tpr" type="number" domain={[0, 1]} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Line
                  type="monotone"
                  dataKey="tpr"
                  stroke="#3b82f6"
                  strokeWidth={2}
                  dot={false}
                  name="True Positive Rate"
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <h3 className="text-sm font-semibold">
            Held-Out Test Confusion Matrix (n = {evaluation.test_metrics.sample_count})
          </h3>
          <div className="mt-5 grid grid-cols-2 gap-3">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
              <div className="text-xs text-emerald-700 dark:text-emerald-400">
                True Negative (Legit -&gt; Legit)
              </div>
              <div className="mt-1 font-mono text-2xl font-bold">{cm.tn}</div>
            </div>
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4">
              <div className="text-xs text-amber-700 dark:text-amber-400">
                False Positive (Legit -&gt; Phishing)
              </div>
              <div className="mt-1 font-mono text-2xl font-bold">{cm.fp}</div>
            </div>
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4">
              <div className="text-xs text-red-700 dark:text-red-400">
                False Negative (Phishing Missed)
              </div>
              <div className="mt-1 font-mono text-2xl font-bold">{cm.fn}</div>
            </div>
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
              <div className="text-xs text-emerald-700 dark:text-emerald-400">
                True Positive (Phishing Caught)
              </div>
              <div className="mt-1 font-mono text-2xl font-bold">{cm.tp}</div>
            </div>
          </div>
        </div>
      </section>

      {/* Feature Importance */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
        <h3 className="text-sm font-semibold">Top Lexical Feature Importances</h3>
        <div className="mt-4 h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={evaluation.test_metrics.feature_importance.slice(0, 12)}
              layout="vertical"
              margin={{ left: 40 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
              <XAxis type="number" tick={{ fontSize: 11 }} />
              <YAxis type="category" dataKey="feature" width={160} tick={{ fontSize: 11 }} />
              <Tooltip />
              <Bar dataKey="importance" name="Normalized Importance" fill="#3b82f6" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Experiment History Table */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
        <h3 className="text-sm font-semibold">Model Registry &amp; Experiment Comparison</h3>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="py-2.5 pr-3">Algorithm</th>
                <th className="py-2.5 pr-3">Version</th>
                <th className="py-2.5 pr-3">Accuracy</th>
                <th className="py-2.5 pr-3">Recall</th>
                <th className="py-2.5 pr-3">F1</th>
                <th className="py-2.5 pr-3">ROC-AUC</th>
                <th className="py-2.5 pr-3">Latency</th>
                <th className="py-2.5 pr-3">Size</th>
                <th className="py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {models.map((m) => (
                <tr key={m.model_version}>
                  <td className="py-2.5 pr-3 font-medium">{m.algorithm}</td>
                  <td className="py-2.5 pr-3 font-mono">{m.model_version}</td>
                  <td className="py-2.5 pr-3 font-mono">
                    {(m.validation_metrics.accuracy * 100).toFixed(2)}%
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {(m.validation_metrics.recall * 100).toFixed(2)}%
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {(m.validation_metrics.f1_score * 100).toFixed(2)}%
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {(m.validation_metrics.roc_auc * 100).toFixed(2)}%
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {m.validation_metrics.inference_latency_ms.toFixed(3)} ms
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {m.validation_metrics.artifact_size_mb.toFixed(2)} MB
                  </td>
                  <td className="py-2.5">
                    <StatusBadge label={m.status} tone={toneForStatus(m.status)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
