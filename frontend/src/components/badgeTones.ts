export type BadgeTone = 'green' | 'amber' | 'red' | 'blue' | 'slate';

export function toneForClassification(classification?: string | null): BadgeTone {
  if (!classification) return 'slate';
  const lowered = classification.toLowerCase();
  if (lowered.includes('legitimate')) return 'green';
  if (lowered.includes('phishing')) return 'red';
  if (lowered.includes('suspicious') || lowered.includes('uncertain')) return 'amber';
  return 'blue';
}

export function toneForStatus(status?: string | null): BadgeTone {
  if (!status) return 'slate';
  const s = status.toLowerCase();
  if (['passed', 'success', 'healthy', 'production', 'completed'].includes(s)) return 'green';
  if (['failed', 'failure', 'error', 'critical', 'high'].includes(s)) return 'red';
  if (['in_progress', 'queued', 'pending', 'medium', 'warning'].includes(s)) return 'amber';
  if (['unavailable', 'unknown', 'evaluated'].includes(s)) return 'slate';
  return 'blue';
}
