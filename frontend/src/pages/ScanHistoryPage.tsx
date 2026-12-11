import React, { useCallback, useEffect, useState } from 'react';
import { Download, Search, Trash2 } from 'lucide-react';
import { CardSkeleton, StatusBadge } from '../components/StatusBadge';
import { toneForClassification } from '../components/badgeTones';
import { useAppState } from '../hooks/AppStateContext';
import { api } from '../services/api';
import type { HistoryItem, HistoryResponse } from '../types/api';

export const ScanHistoryPage: React.FC = () => {
  const { adminKey, setAdminKey, pushToast, setActiveTab } = useAppState();
  const [data, setData] = useState<HistoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [classification, setClassification] = useState('All');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);
  const [pendingDelete, setPendingDelete] = useState<HistoryItem | null>(null);
  const [promptAdminKey, setPromptAdminKey] = useState('');

  const pageSize = 15;

  const fetchHistory = useCallback(async () => {
    try {
      const res = await api.getHistory({
        search,
        classification,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        page,
        page_size: pageSize,
      });
      setData(res);
    } catch (err) {
      pushToast({
        type: 'error',
        title: 'Failed to load history',
        detail: err instanceof Error ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [search, classification, dateFrom, dateTo, page, pushToast]);

  useEffect(() => {
    let active = true;
    api
      .getHistory({
        search,
        classification,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        page,
        page_size: pageSize,
      })
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err: unknown) => {
        if (active) {
          pushToast({
            type: 'error',
            title: 'Failed to load history',
            detail: err instanceof Error ? err.message : undefined,
          });
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [search, classification, dateFrom, dateTo, page, pushToast]);

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    const keyToUse = (promptAdminKey || adminKey).trim();
    if (!keyToUse) {
      pushToast({
        type: 'warning',
        title: 'Administrator key required',
        detail: 'Enter the X-Admin-Key to delete scan history records.',
      });
      return;
    }
    try {
      await api.deleteHistoryItem(pendingDelete.id, keyToUse);
      if (promptAdminKey) setAdminKey(promptAdminKey);
      pushToast({ type: 'success', title: 'Record deleted' });
      setPendingDelete(null);
      setPromptAdminKey('');
      void fetchHistory();
    } catch (err) {
      pushToast({
        type: 'error',
        title: 'Deletion failed',
        detail: err instanceof Error ? err.message : undefined,
      });
    }
  };

  const totalPages = data ? Math.max(1, Math.ceil(data.total / pageSize)) : 1;

  return (
    <div className="space-y-5">
      <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold">Sanitized Scan History</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Userinfo, fragments, and query parameter values are automatically redacted before
              storage. URLs are never rendered as clickable links.
            </p>
          </div>
          <a
            href="/api/history/export"
            className="inline-flex items-center gap-1.5 self-start rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" /> Export CSV
          </a>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search URL or domain..."
              className="w-full rounded-lg border border-slate-300 bg-slate-50 py-2 pl-8 pr-3 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
          </div>

          <select
            value={classification}
            onChange={(e) => {
              setClassification(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by classification"
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="All">All Classifications</option>
            <option value="Likely legitimate">Likely legitimate</option>
            <option value="Suspicious or uncertain">Suspicious or uncertain</option>
            <option value="Likely phishing">Likely phishing</option>
          </select>

          <input
            type="date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setPage(1);
            }}
            aria-label="Filter from date"
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
          />

          <input
            type="date"
            value={dateTo}
            onChange={(e) => {
              setDateTo(e.target.value);
              setPage(1);
            }}
            aria-label="Filter to date"
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
          />
        </div>
      </section>

      {loading ? (
        <CardSkeleton rows={6} />
      ) : data && data.items.length > 0 ? (
        <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="py-2.5 pr-3">Redacted URL</th>
                  <th className="py-2.5 pr-3">Classification</th>
                  <th className="py-2.5 pr-3">Risk Score</th>
                  <th className="py-2.5 pr-3">Model</th>
                  <th className="py-2.5 pr-3">Latency</th>
                  <th className="py-2.5 pr-3">Timestamp</th>
                  <th className="py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {data.items.map((item) => (
                  <tr key={item.id}>
                    <td className="max-w-xs truncate py-2.5 pr-3 font-mono">{item.redacted_url}</td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge
                        label={item.classification}
                        tone={toneForClassification(item.classification)}
                      />
                    </td>
                    <td className="py-2.5 pr-3 font-mono font-semibold">
                      {item.risk_score.toFixed(1)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-500">{item.model_version}</td>
                    <td className="py-2.5 pr-3 font-mono">
                      {item.inference_duration_ms.toFixed(2)} ms
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-500">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        aria-label={`Delete record ${item.id}`}
                        onClick={() => setPendingDelete(item)}
                        className="rounded p-1 text-slate-400 hover:bg-red-500/10 hover:text-red-500"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-4 flex items-center justify-between text-xs text-slate-500">
            <span>
              Showing page {page} of {totalPages} ({data.total} total records)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-lg border border-slate-300 px-3 py-1 disabled:opacity-40 dark:border-slate-700"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="rounded-lg border border-slate-300 px-3 py-1 disabled:opacity-40 dark:border-slate-700"
              >
                Next
              </button>
            </div>
          </div>
        </section>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white/60 p-10 text-center dark:border-slate-800 dark:bg-slate-900/40">
          <p className="text-sm font-medium">No scan history records match your filter.</p>
          <button
            type="button"
            onClick={() => setActiveTab('scanner')}
            className="mt-3 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white"
          >
            Go to URL Scanner
          </button>
        </div>
      )}

      {/* Confirmation Dialog */}
      {pendingDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <h3 className="text-base font-semibold">Confirm History Deletion</h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Delete scan record #{pendingDelete.id} (
              <code className="font-mono">{pendingDelete.domain}</code>)? This requires
              administrator authorization.
            </p>
            {!adminKey && (
              <input
                type="password"
                value={promptAdminKey}
                onChange={(e) => setPromptAdminKey(e.target.value)}
                placeholder="Enter X-Admin-Key"
                className="mt-3 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950"
              />
            )}
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setPendingDelete(null);
                  setPromptAdminKey('');
                }}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium dark:border-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void confirmDelete()}
                className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
              >
                Delete Record
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
