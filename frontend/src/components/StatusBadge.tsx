import React from 'react';
import type { BadgeTone } from './badgeTones';

const TONE_CLASSES: Record<BadgeTone, string> = {
  green:
    'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30',
  amber:
    'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30',
  red: 'bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/30',
  blue: 'bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30',
  slate:
    'bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/30',
};

export const StatusBadge: React.FC<{
  label: string;
  tone?: BadgeTone;
  className?: string;
}> = ({ label, tone = 'blue', className = '' }) => (
  <span
    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${TONE_CLASSES[tone]} ${className}`}
  >
    {label}
  </span>
);

export const CardSkeleton: React.FC<{ rows?: number }> = ({ rows = 3 }) => (
  <div className="animate-pulse space-y-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900/70">
    <div className="h-4 w-1/3 rounded bg-slate-200 dark:bg-slate-800" />
    {Array.from({ length: rows }).map((_, i) => (
      <div key={i} className="h-3 w-full rounded bg-slate-200/70 dark:bg-slate-800/70" />
    ))}
  </div>
);
