import React, { useEffect, useState } from 'react';
import { Lock, Save } from 'lucide-react';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { useAppState } from '../hooks/AppStateContext';
import { api } from '../services/api';

export const SettingsPage: React.FC = () => {
  const { theme, toggleTheme, adminKey, setAdminKey, pushToast } = useAppState();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const [phishingThreshold, setPhishingThreshold] = useState(0.7);
  const [uncertaintyThreshold, setUncertaintyThreshold] = useState(0.4);
  const [retentionDays, setRetentionDays] = useState(30);
  const [githubOwner, setGithubOwner] = useState('');
  const [githubRepo, setGithubRepo] = useState('');
  const [authConfigured, setAuthConfigured] = useState(false);

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        const res = await api.getSettings();
        if (!mounted) return;
        setPhishingThreshold(res.phishing_threshold);
        setUncertaintyThreshold(res.uncertainty_threshold);
        setRetentionDays(res.history_retention_days);
        setGithubOwner(res.github_owner);
        setGithubRepo(res.github_repo);
        setAuthConfigured(res.admin_auth_configured);
      } finally {
        if (mounted) setLoading(false);
      }
    };
    void load();
    return () => {
      mounted = false;
    };
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminKey.trim()) {
      pushToast({
        type: 'warning',
        title: 'Admin key required',
        detail: 'System-wide configuration changes require a valid X-Admin-Key.',
      });
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateSettings(
        {
          phishing_threshold: phishingThreshold,
          uncertainty_threshold: uncertaintyThreshold,
          history_retention_days: retentionDays,
          github_owner: githubOwner,
          github_repo: githubRepo,
        },
        adminKey.trim(),
      );
      setPhishingThreshold(updated.phishing_threshold);
      setUncertaintyThreshold(updated.uncertainty_threshold);
      setRetentionDays(updated.history_retention_days);
      pushToast({ type: 'success', title: 'Settings saved' });
    } catch (err) {
      pushToast({
        type: 'error',
        title: 'Save failed',
        detail: err instanceof Error ? err.message : undefined,
      });
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return <CardSkeleton rows={6} />;
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold">Platform Settings</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Configure ML classification thresholds, scan retention, and GitHub repository metadata.
            </p>
          </div>
          <StatusBadge
            label={authConfigured ? 'Prod Admin Key Active' : 'Default Dev Admin Key'}
            tone={authConfigured ? 'green' : 'amber'}
          />
        </div>

        <form onSubmit={(e) => void handleSave(e)} className="mt-6 space-y-5">
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                Phishing Classification Threshold ({phishingThreshold.toFixed(2)})
              </label>
              <input
                type="range"
                min={0.5}
                max={0.95}
                step={0.05}
                value={phishingThreshold}
                onChange={(e) => setPhishingThreshold(Number(e.target.value))}
                className="mt-2 w-full accent-blue-600"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Probabilities &ge; {(phishingThreshold * 100).toFixed(0)}% are classified as
                Likely phishing.
              </p>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                Uncertainty Threshold ({uncertaintyThreshold.toFixed(2)})
              </label>
              <input
                type="range"
                min={0.1}
                max={0.7}
                step={0.05}
                value={uncertaintyThreshold}
                onChange={(e) => setUncertaintyThreshold(Number(e.target.value))}
                className="mt-2 w-full accent-amber-500"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Probabilities between {(uncertaintyThreshold * 100).toFixed(0)}% and{' '}
                {(phishingThreshold * 100).toFixed(0)}% are flagged as Suspicious or uncertain.
              </p>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                Scan History Retention (Days)
              </label>
              <input
                type="number"
                min={1}
                max={365}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                Display Theme
              </label>
              <button
                type="button"
                onClick={toggleTheme}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-left text-sm dark:border-slate-700 dark:bg-slate-950"
              >
                Current: {theme === 'dark' ? 'Dark Cybersecurity Theme' : 'Light Theme'} (Click to
                switch)
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                GitHub Owner / Organization
              </label>
              <input
                type="text"
                value={githubOwner}
                onChange={(e) => setGithubOwner(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-950"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                GitHub Repository Name
              </label>
              <input
                type="text"
                value={githubRepo}
                onChange={(e) => setGithubRepo(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
          </div>

          <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-500">
              <Lock className="h-4 w-4" />
              Administrator Authorization (Required to Save)
            </div>
            <input
              type="password"
              value={adminKey}
              onChange={(e) => setAdminKey(e.target.value)}
              placeholder="Enter X-Admin-Key (never persisted to disk)"
              className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
            />
          </div>

          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <Save className="h-4 w-4" />
            {saving ? 'Saving...' : 'Save Configuration'}
          </button>
        </form>
      </section>
    </div>
  );
};
