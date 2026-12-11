export type TabId =
  | 'overview'
  | 'scanner'
  | 'batch'
  | 'analytics'
  | 'models'
  | 'pipelines'
  | 'security'
  | 'history'
  | 'health'
  | 'settings';

export interface RiskIndicator {
  code: string;
  label: string;
  severity: 'low' | 'medium' | 'high' | string;
  detail: string;
}

export interface ScanResponse {
  id: number | null;
  submitted_url: string;
  redacted_url: string;
  domain: string;
  classification: 'Likely legitimate' | 'Suspicious or uncertain' | 'Likely phishing' | string;
  risk_score: number;
  phishing_probability: number;
  confidence: number;
  severity: string;
  risk_indicators: RiskIndicator[];
  extracted_features: Record<string, number>;
  model_version: string;
  scan_duration_ms: number;
  timestamp: string;
  explanation: string;
  disclaimer: string;
}

export interface BatchItemResult {
  row_number: number;
  submitted_url: string;
  redacted_url?: string | null;
  classification?: string | null;
  risk_score?: number | null;
  phishing_probability?: number | null;
  severity?: string | null;
  scan_duration_ms?: number | null;
  error?: string | null;
}

export interface BatchScanSummary {
  total_rows: number;
  processed_rows: number;
  error_rows: number;
  likely_legitimate: number;
  suspicious: number;
  likely_phishing: number;
  average_risk_score: number;
  total_duration_ms: number;
}

export interface BatchScanResponse {
  summary: BatchScanSummary;
  results: BatchItemResult[];
  model_version: string;
}

export interface HistoryItem {
  id: number;
  redacted_url: string;
  domain: string;
  classification: string;
  risk_score: number;
  phishing_probability: number;
  severity: string;
  model_version: string;
  inference_duration_ms: number;
  scan_source: string;
  created_at: string;
}

export interface HistoryResponse {
  items: HistoryItem[];
  total: number;
  page: number;
  page_size: number;
}

export interface AnalyticsResponse {
  total_scans: number;
  likely_legitimate: number;
  suspicious: number;
  likely_phishing: number;
  average_risk_score: number;
  average_inference_ms: number;
  daily_trend: Array<{
    date: string;
    total: number;
    legitimate: number;
    suspicious: number;
    phishing: number;
  }>;
  classification_breakdown: Array<{
    name: string;
    value: number;
    color: string;
  }>;
  risk_score_distribution: Array<{
    bucket: string;
    count: number;
  }>;
  top_risk_indicators: Array<{
    indicator: string;
    count: number;
  }>;
  recent_scans: HistoryItem[];
}

export interface EvaluationMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  brier_score: number;
  confusion_matrix: {
    tn: number;
    fp: number;
    fn: number;
    tp: number;
    matrix: number[][];
  };
  inference_latency_ms: number;
  artifact_size_bytes: number;
  artifact_size_mb: number;
  roc_curve: Array<{ fpr: number; tpr: number; threshold: number }>;
  feature_importance: Array<{ feature: string; importance: number }>;
  sample_count: number;
}

export interface ModelRegistryEntry {
  model_key: string;
  algorithm: string;
  model_version: string;
  trained_at_utc: string;
  dataset_version: string;
  git_commit: string;
  hyperparameters: Record<string, unknown>;
  training_duration_sec: number;
  validation_metrics: EvaluationMetrics;
  test_metrics?: EvaluationMetrics;
  selection_score: number;
  meets_quality_gates: boolean;
  status: string;
  calibrated?: boolean;
  artifact_sha256?: string;
}

export interface ModelsMetricsResponse {
  evaluation: {
    generated_at_utc: string;
    model_version: string;
    algorithm: string;
    calibrated: boolean;
    dataset_version: string;
    git_commit: string;
    artifact_sha256: string;
    validation_metrics: EvaluationMetrics;
    test_metrics: EvaluationMetrics;
    candidate_comparison: Array<{
      model_key: string;
      algorithm: string;
      accuracy: number;
      precision: number;
      recall: number;
      f1_score: number;
      roc_auc: number;
      training_duration_sec: number;
      inference_latency_ms: number;
      artifact_size_mb: number;
      selection_score: number;
      status: string;
    }>;
  };
  models: ModelRegistryEntry[];
}

export interface PipelineRun {
  id: number;
  workflow_name: string;
  branch: string;
  commit_sha: string;
  event: string;
  status: string;
  conclusion: string | null;
  duration_seconds: number | null;
  created_at: string;
  html_url: string;
}

export interface PipelinesResponse {
  configured: boolean;
  available: boolean;
  repository: string;
  message: string;
  runs: PipelineRun[];
  stages: Array<{ stage: string; status: string }>;
}

export interface SecurityCheck {
  id: string;
  name: string;
  category: string;
  available: boolean;
  status: 'passed' | 'failed' | 'unavailable';
  timestamp: string | null;
  counts: { critical: number; high: number; medium: number; low: number };
  total_findings: number;
  detail: string;
}

export interface SecurityResponse {
  reports_directory: string;
  summary: {
    total_checks: number;
    available_checks: number;
    passed_checks: number;
    failed_checks: number;
    unavailable_checks: number;
    total_findings: number;
    severity_totals: { critical: number; high: number; medium: number; low: number };
  };
  checks: SecurityCheck[];
  controls: Array<{ name: string; enabled: boolean; detail: string }>;
}

export interface SystemMetricsResponse {
  api_status: string;
  model_available: boolean;
  model_version: string | null;
  app_version: string;
  uptime_seconds: number;
  total_requests: number;
  successful_requests: number;
  error_requests: number;
  request_success_rate: number;
  error_rate: number;
  average_inference_latency_ms: number;
  cpu_percent: number;
  memory_used_mb: number;
  memory_total_mb: number;
  memory_percent: number;
  timestamp: string;
}

export interface VersionResponse {
  app_name: string;
  app_version: string;
  git_commit: string;
  model_version: string | null;
  model_algorithm: string | null;
  dataset_version: string | null;
  environment: string;
}

export interface SettingsPublicResponse {
  phishing_threshold: number;
  uncertainty_threshold: number;
  history_retention_days: number;
  github_owner: string;
  github_repo: string;
  max_url_length: number;
  max_batch_records: number;
  max_batch_file_bytes: number;
  admin_auth_configured: boolean;
}
