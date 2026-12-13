import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Info,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { StatusBadge } from '../components/StatusBadge';
import { toneForClassification, toneForStatus } from '../components/badgeTones';
import { useAppState } from '../hooks/AppStateContext';
import { api } from '../services/api';

const SYNTHETIC_EXAMPLES = [
  {
    label: 'Legitimate Home',
    url: 'https://www.example.com',
  },
  {
    label: 'Brand Lookalike',
    url: 'https://login-verify-paypal.example.invalid/auth/update',
  },
  {
    label: 'Raw IP + Query',
    url: 'http://198.51.100.42/account/confirm?token=demo991',
  },
  {
    label: 'Userinfo + Punycode',
    url: 'https://user:demo@xn--pple-43d.example.invalid/signin#verify',
  },
];

const MAX_URL_LENGTH = 2048;

function validateScannerInput(raw: string): string | null {
  if (!raw) return 'Enter a URL string to analyze.';
  if (raw.length > MAX_URL_LENGTH) {
    return `URL exceeds the ${MAX_URL_LENGTH}-character maximum limit.`;
  }
  if (/\s/.test(raw)) return 'URL cannot contain spaces or whitespace.';
  if (/^(javascript|data|file|vbscript):/i.test(raw)) {
    return 'Unsupported URL scheme. Only http:// and https:// URLs are permitted.';
  }
  if (!raw.includes('.') && !raw.includes(':')) {
    return 'Enter a valid domain or URL (for example, https://example.com).';
  }
  return null;
}

export const UrlScannerPage: React.FC = () => {
  const {
    scannerUrl,
    setScannerUrl,
    scannerPersist,
    setScannerPersist,
    scannerResult,
    setScannerResult,
    pushToast,
  } = useAppState();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runScan = async (targetUrl?: string) => {
    if (loading) return;
    const candidate = (targetUrl ?? scannerUrl).trim();
    const validationError = validateScannerInput(candidate);
    if (validationError) {
      setError(validationError);
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const res = await api.scanUrl(candidate, scannerPersist);
      setScannerResult(res);
      pushToast({
        type:
          res.classification === 'Likely phishing'
            ? 'error'
            : res.classification === 'Suspicious or uncertain'
              ? 'warning'
              : 'success',
        title: `Scan complete: ${res.classification}`,
        detail: `Risk score ${res.risk_score.toFixed(1)}/100 in ${res.scan_duration_ms.toFixed(2)} ms`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to scan URL.';
      setError(msg);
      pushToast({ type: 'error', title: 'Scan failed', detail: msg });
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runScan();
  };

  const riskBarColor =
    !scannerResult
      ? 'bg-blue-500'
      : scannerResult.classification === 'Likely phishing'
        ? 'bg-red-500'
        : scannerResult.classification === 'Suspicious or uncertain'
          ? 'bg-amber-500'
          : 'bg-emerald-500';

  return (
    <div className="space-y-6">
      {/* Scanner Form */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/70">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold">Lexical Phishing URL Scanner</h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Analyze URL syntax, domain structure, entropy, and impersonation signals without ever
              visiting or resolving the target URL.
            </p>
          </div>
          <StatusBadge label="Zero Outbound Fetch" tone="blue" />
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={scannerUrl}
                onChange={(e) => {
                  setScannerUrl(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="https://example.com/account/login"
                aria-label="URL to analyze"
                className="w-full rounded-lg border border-slate-300 bg-slate-50 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-60"
            >
              {loading ? 'Analyzing...' : 'Analyze URL'}
            </button>
          </div>

          <div className="flex justify-end">
            <span
              className={`text-xs tabular-nums ${
                scannerUrl.trim().length > MAX_URL_LENGTH
                  ? 'text-red-500'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              {scannerUrl.trim().length} / {MAX_URL_LENGTH} characters
            </span>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Synthetic demos:
              </span>
              {SYNTHETIC_EXAMPLES.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    setScannerUrl(ex.url);
                    void runScan(ex.url);
                  }}
                  className="rounded-md border border-slate-200 bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-blue-500/40 hover:bg-blue-500/10 hover:text-blue-600 dark:border-slate-800 dark:bg-slate-800/70 dark:text-slate-300 dark:hover:text-blue-400"
                >
                  {ex.label}
                </button>
              ))}
            </div>

            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
              <input
                type="checkbox"
                checked={scannerPersist}
                onChange={(e) => setScannerPersist(e.target.checked)}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-700 dark:bg-slate-900"
              />
              Save redacted record to history
            </label>
          </div>

          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-sm text-red-600 dark:text-red-400">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </form>
      </section>

      {/* Results Panel */}
      {scannerResult ? (
        <div className="space-y-6">
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70 lg:col-span-2">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Classification Result
                  </div>
                  <div className="flex items-center gap-2.5">
                    {scannerResult.classification === 'Likely phishing' ? (
                      <ShieldAlert className="h-6 w-6 text-red-500" />
                    ) : scannerResult.classification === 'Suspicious or uncertain' ? (
                      <AlertTriangle className="h-6 w-6 text-amber-500" />
                    ) : (
                      <ShieldCheck className="h-6 w-6 text-emerald-500" />
                    )}
                    <span className="text-xl font-bold">{scannerResult.classification}</span>
                    <StatusBadge
                      label={`Severity: ${scannerResult.severity.toUpperCase()}`}
                      tone={toneForClassification(scannerResult.classification)}
                    />
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-xs text-slate-500 dark:text-slate-400">Risk Score</div>
                  <div className="text-3xl font-bold tabular-nums">
                    {scannerResult.risk_score.toFixed(1)}
                    <span className="text-sm font-normal text-slate-400"> / 100</span>
                  </div>
                </div>
              </div>

              <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className={`h-full transition-all duration-300 ${riskBarColor}`}
                  style={{ width: `${Math.min(100, Math.max(2, scannerResult.risk_score))}%` }}
                />
              </div>

              <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/70">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Submitted URL (non-clickable text)
                </div>
                <code className="mt-1 block break-all font-mono text-xs text-slate-800 dark:text-slate-200">
                  {scannerResult.submitted_url}
                </code>
              </div>

              <p className="mt-4 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                {scannerResult.explanation}
              </p>

              <div className="mt-3 flex items-start gap-2 rounded-lg border border-blue-500/20 bg-blue-500/5 p-3 text-xs text-slate-600 dark:text-slate-300">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-500" />
                <span>{scannerResult.disclaimer}</span>
              </div>
            </div>

            {/* Metadata Card */}
            <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
              <h3 className="text-sm font-semibold">Inference Telemetry</h3>
              <dl className="space-y-2.5 text-sm">
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Phishing Probability</dt>
                  <dd className="font-mono font-semibold">
                    {(scannerResult.phishing_probability * 100).toFixed(2)}%
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Model Confidence</dt>
                  <dd className="font-mono font-semibold">
                    {(scannerResult.confidence * 100).toFixed(2)}%
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Parsed Host</dt>
                  <dd className="max-w-[160px] truncate font-mono text-xs">
                    {scannerResult.domain}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="flex items-center gap-1 text-slate-500 dark:text-slate-400">
                    <Clock className="h-3.5 w-3.5" /> Scan Duration
                  </dt>
                  <dd className="font-mono">{scannerResult.scan_duration_ms.toFixed(3)} ms</dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="flex items-center gap-1 text-slate-500 dark:text-slate-400">
                    <Cpu className="h-3.5 w-3.5" /> Model Version
                  </dt>
                  <dd className="max-w-[160px] truncate font-mono text-xs">
                    {scannerResult.model_version}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Timestamp</dt>
                  <dd className="font-mono text-xs">
                    {new Date(scannerResult.timestamp).toLocaleString()}
                  </dd>
                </div>
              </dl>
            </div>
          </section>

          {/* Detected Risk Indicators + Extracted Features */}
          <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
              <h3 className="text-sm font-semibold">
                Detected Risk Indicators ({scannerResult.risk_indicators.length})
              </h3>
              {scannerResult.risk_indicators.length === 0 ? (
                <div className="mt-4 flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4 text-sm text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-4 w-4" />
                  No high-risk lexical indicators flagged for this URL.
                </div>
              ) : (
                <ul className="mt-4 space-y-2.5">
                  {scannerResult.risk_indicators.map((ind) => (
                    <li
                      key={ind.code}
                      className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium">{ind.label}</span>
                        <StatusBadge
                          label={ind.severity.toUpperCase()}
                          tone={toneForStatus(ind.severity)}
                        />
                      </div>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        {ind.detail}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
              <h3 className="text-sm font-semibold">
                Extracted URL Features ({Object.keys(scannerResult.extracted_features).length})
              </h3>
              <div className="mt-4 grid max-h-80 grid-cols-2 gap-2 overflow-y-auto pr-1 sm:grid-cols-3">
                {Object.entries(scannerResult.extracted_features).map(([key, val]) => (
                  <div
                    key={key}
                    className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {key}
                    </div>
                    <div className="mt-0.5 font-mono text-sm font-semibold">{val}</div>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </div>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white/60 p-10 text-center dark:border-slate-800 dark:bg-slate-900/40">
          <Search className="mx-auto h-8 w-8 text-slate-400" />
          <h3 className="mt-3 text-sm font-semibold">Ready to analyze a URL</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Enter any URL above or select one of the synthetic demonstration presets to inspect the
            ML risk breakdown.
          </p>
        </div>
      )}
    </div>
  );
};
