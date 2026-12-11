import type {
  AnalyticsResponse,
  BatchScanResponse,
  HistoryResponse,
  ModelsMetricsResponse,
  PipelinesResponse,
  ScanResponse,
  SecurityResponse,
  SettingsPublicResponse,
  SystemMetricsResponse,
  VersionResponse,
} from '../types/api';

const API_BASE = '/api';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (typeof data?.detail === 'string') {
        message = data.detail;
      } else if (data?.detail) {
        message = JSON.stringify(data.detail);
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }
  return response.json() as Promise<T>;
}

export function neutralizeCsvCell(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export const api = {
  scanUrl(url: string, persist = true): Promise<ScanResponse> {
    return request<ScanResponse>('/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, persist }),
    });
  },

  scanBatch(file: File, persist = true): Promise<BatchScanResponse> {
    const formData = new FormData();
    formData.append('file', file);
    return request<BatchScanResponse>(`/scan/batch?persist=${persist}`, {
      method: 'POST',
      body: formData,
    });
  },

  getAnalytics(days = 30): Promise<AnalyticsResponse> {
    return request<AnalyticsResponse>(`/analytics?days=${days}`);
  },

  getHistory(params: {
    search?: string;
    classification?: string;
    date_from?: string;
    date_to?: string;
    page?: number;
    page_size?: number;
  }): Promise<HistoryResponse> {
    const qs = new URLSearchParams();
    if (params.search) qs.set('search', params.search);
    if (params.classification && params.classification !== 'All') {
      qs.set('classification', params.classification);
    }
    if (params.date_from) qs.set('date_from', params.date_from);
    if (params.date_to) qs.set('date_to', params.date_to);
    qs.set('page', String(params.page ?? 1));
    qs.set('page_size', String(params.page_size ?? 15));
    return request<HistoryResponse>(`/history?${qs.toString()}`);
  },

  deleteHistoryItem(id: number, adminKey: string): Promise<{ status: string; id: number }> {
    return request<{ status: string; id: number }>(`/history/${id}`, {
      method: 'DELETE',
      headers: { 'X-Admin-Key': adminKey },
    });
  },

  getModelMetrics(): Promise<ModelsMetricsResponse> {
    return request<ModelsMetricsResponse>('/models/metrics');
  },

  getModelsRegistry(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>('/models');
  },

  getPipelines(): Promise<PipelinesResponse> {
    return request<PipelinesResponse>('/pipelines');
  },

  getSecurity(): Promise<SecurityResponse> {
    return request<SecurityResponse>('/security');
  },

  getSystemMetrics(): Promise<SystemMetricsResponse> {
    return request<SystemMetricsResponse>('/system/metrics');
  },

  getVersion(): Promise<VersionResponse> {
    return request<VersionResponse>('/version');
  },

  getSettings(): Promise<SettingsPublicResponse> {
    return request<SettingsPublicResponse>('/settings');
  },

  updateSettings(
    payload: {
      phishing_threshold: number;
      uncertainty_threshold: number;
      history_retention_days: number;
      github_owner?: string;
      github_repo?: string;
    },
    adminKey: string,
  ): Promise<SettingsPublicResponse> {
    return request<SettingsPublicResponse>('/settings', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-Admin-Key': adminKey,
      },
      body: JSON.stringify(payload),
    });
  },
};
