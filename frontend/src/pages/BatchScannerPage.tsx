import React, { useMemo, useRef, useState } from 'react';
import { Download, FileSpreadsheet, Upload, AlertCircle } from 'lucide-react';
import { StatusBadge } from '../components/StatusBadge';
import { toneForClassification } from '../components/badgeTones';
import { useAppState } from '../hooks/AppStateContext';
import { api, neutralizeCsvCell } from '../services/api';

const SAMPLE_CSV = [
  'url',
  'https://www.example.com',
  'https://docs.example.org',
  'https://login-verify-paypal.example.invalid/auth/confirm',
  'http://198.51.100.77/secure/account/update?token=demo123',
  'https://user:pass@xn--gogle-1ta.example.invalid/signin',
  'javascript:alert(1)',
].join('\n');

export const BatchScannerPage: React.FC = () => {
  const { batchResult, setBatchResult, batchFilter, setBatchFilter, pushToast } = useAppState();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [persist, setPersist] = useState(true);
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleDownloadSample = () => {
    const blob = new Blob([SAMPLE_CSV], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'securescan_sample_urls.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleUpload = async () => {
    if (!selectedFile) {
      setError('Please select a CSV file containing a "url" column.');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.scanBatch(selectedFile, persist);
      setBatchResult(res);
      pushToast({
        type: 'success',
        title: 'Batch scan complete',
        detail: `Processed ${res.summary.processed_rows}/${res.summary.total_rows} URLs`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Batch scan failed.';
      setError(msg);
      pushToast({ type: 'error', title: 'Batch scan failed', detail: msg });
    } finally {
      setLoading(false);
    }
  };

  const filteredResults = useMemo(() => {
    if (!batchResult) return [];
    return batchResult.results.filter((row) => {
      if (batchFilter === 'Errors' && !row.error) return false;
      if (
        batchFilter !== 'All' &&
        batchFilter !== 'Errors' &&
        row.classification !== batchFilter
      ) {
        return false;
      }
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        return (
          row.submitted_url.toLowerCase().includes(q) ||
          (row.redacted_url ?? '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [batchResult, batchFilter, search]);

  const handleExportResults = () => {
    if (!batchResult) return;
    const headers = [
      'row_number',
      'redacted_url',
      'classification',
      'risk_score',
      'phishing_probability',
      'severity',
      'error',
    ];
    const lines = [
      headers.join(','),
      ...filteredResults.map((r) =>
        [
          r.row_number,
          neutralizeCsvCell(r.redacted_url ?? r.submitted_url),
          neutralizeCsvCell(r.classification ?? ''),
          r.risk_score ?? '',
          r.phishing_probability ?? '',
          neutralizeCsvCell(r.severity ?? ''),
          neutralizeCsvCell(r.error ?? ''),
        ].join(','),
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'securescan_batch_results.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold">Batch CSV URL Scanner</h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Upload a UTF-8 CSV file with a <code className="font-mono">url</code> column (max 500
              records, 2 MB). Formula injection is neutralized on CSV export.
            </p>
          </div>
          <button
            type="button"
            onClick={handleDownloadSample}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" /> Sample CSV
          </button>
        </div>

        <div className="mt-5 flex flex-col gap-4 sm:flex-row sm:items-center">
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,text/csv"
            onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
            className="block w-full text-sm text-slate-600 file:mr-4 file:rounded-lg file:border-0 file:bg-blue-600/10 file:px-4 file:py-2 file:text-xs file:font-semibold file:text-blue-600 hover:file:bg-blue-600/20 dark:text-slate-300 dark:file:text-blue-400"
          />

          <label className="inline-flex shrink-0 cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
            <input
              type="checkbox"
              checked={persist}
              onChange={(e) => setPersist(e.target.checked)}
              className="rounded border-slate-300 text-blue-600"
            />
            Save to history
          </label>

          <button
            type="button"
            onClick={() => void handleUpload()}
            disabled={loading || !selectedFile}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <Upload className="h-4 w-4" />
            {loading ? 'Processing...' : 'Run Batch Scan'}
          </button>
        </div>

        {loading && (
          <div className="mt-4">
            <div className="mb-1 text-xs text-slate-500">Running lexical feature extraction &amp; ML inference...</div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div className="h-full w-2/3 animate-pulse rounded-full bg-blue-500" />
            </div>
          </div>
        )}

        {error && (
          <div className="mt-4 flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-sm text-red-600 dark:text-red-400">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </section>

      {batchResult ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {[
              { label: 'Total Rows', val: batchResult.summary.total_rows },
              { label: 'Likely Legitimate', val: batchResult.summary.likely_legitimate },
              { label: 'Suspicious', val: batchResult.summary.suspicious },
              { label: 'Likely Phishing', val: batchResult.summary.likely_phishing },
              { label: 'Validation Errors', val: batchResult.summary.error_rows },
              { label: 'Avg Risk Score', val: `${batchResult.summary.average_risk_score.toFixed(1)}` },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="text-xs text-slate-500 dark:text-slate-400">{kpi.label}</div>
                <div className="mt-1 text-xl font-bold tabular-nums">{kpi.val}</div>
              </div>
            ))}
          </div>

          <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={batchFilter}
                  onChange={(e) => setBatchFilter(e.target.value)}
                  aria-label="Filter batch results"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
                >
                  <option value="All">All Classifications</option>
                  <option value="Likely legitimate">Likely legitimate</option>
                  <option value="Suspicious or uncertain">Suspicious or uncertain</option>
                  <option value="Likely phishing">Likely phishing</option>
                  <option value="Errors">Errors only</option>
                </select>
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter URL..."
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
                />
              </div>
              <button
                type="button"
                onClick={handleExportResults}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" /> Export Filtered CSV
              </button>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-3">#</th>
                    <th className="py-2.5 pr-3">URL (Non-clickable)</th>
                    <th className="py-2.5 pr-3">Classification</th>
                    <th className="py-2.5 pr-3">Risk Score</th>
                    <th className="py-2.5">Status / Error</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {filteredResults.map((row) => (
                    <tr key={row.row_number}>
                      <td className="py-2.5 pr-3 font-mono text-slate-500">{row.row_number}</td>
                      <td className="max-w-md truncate py-2.5 pr-3 font-mono">
                        {row.redacted_url ?? row.submitted_url}
                      </td>
                      <td className="py-2.5 pr-3">
                        {row.classification ? (
                          <StatusBadge
                            label={row.classification}
                            tone={toneForClassification(row.classification)}
                          />
                        ) : (
                          <StatusBadge label="Invalid Input" tone="red" />
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono font-semibold">
                        {row.risk_score !== null && row.risk_score !== undefined
                          ? `${row.risk_score.toFixed(1)}`
                          : '—'}
                      </td>
                      <td className="py-2.5 text-slate-500 dark:text-slate-400">
                        {row.error ? (
                          <span className="text-red-500">{row.error}</span>
                        ) : (
                          <span>OK ({row.scan_duration_ms?.toFixed(2)} ms)</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white/60 p-10 text-center dark:border-slate-800 dark:bg-slate-900/40">
          <FileSpreadsheet className="mx-auto h-8 w-8 text-slate-400" />
          <h3 className="mt-3 text-sm font-semibold">No batch scan executed yet</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Download the sample CSV or upload your own CSV file to score up to 500 URLs at once.
          </p>
        </div>
      )}
    </div>
  );
};
