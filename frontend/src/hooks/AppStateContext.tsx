import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type { BatchScanResponse, ScanResponse, TabId } from '../types/api';

export interface ToastMessage {
  id: string;
  type: 'success' | 'error' | 'warning' | 'info';
  title: string;
  detail?: string;
}

interface AppStateContextValue {
  activeTab: TabId;
  setActiveTab: (tab: TabId) => void;
  theme: 'dark' | 'light';
  toggleTheme: () => void;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (v: boolean) => void;
  // Preserved URL scanner state across tab switches
  scannerUrl: string;
  setScannerUrl: (url: string) => void;
  scannerPersist: boolean;
  setScannerPersist: (v: boolean) => void;
  scannerResult: ScanResponse | null;
  setScannerResult: (res: ScanResponse | null) => void;
  // Preserved Batch scanner state
  batchResult: BatchScanResponse | null;
  setBatchResult: (res: BatchScanResponse | null) => void;
  batchFilter: string;
  setBatchFilter: (f: string) => void;
  // Analytics range state
  analyticsDays: number;
  setAnalyticsDays: (d: number) => void;
  // Admin key kept only in browser session memory
  adminKey: string;
  setAdminKey: (key: string) => void;
  // Toast notifications
  toasts: ToastMessage[];
  pushToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;
}

const AppStateContext = createContext<AppStateContextValue | null>(null);

export const AppStateProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [activeTab, setActiveTab] = useState<TabId>('scanner');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('securescan-theme');
    return saved === 'light' ? 'light' : 'dark';
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [scannerUrl, setScannerUrl] = useState('');
  const [scannerPersist, setScannerPersist] = useState(true);
  const [scannerResult, setScannerResult] = useState<ScanResponse | null>(null);

  const [batchResult, setBatchResult] = useState<BatchScanResponse | null>(null);
  const [batchFilter, setBatchFilter] = useState('All');

  const [analyticsDays, setAnalyticsDays] = useState(30);
  const [adminKey, setAdminKey] = useState('');
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('securescan-theme', theme);
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (toast: Omit<ToastMessage, 'id'>) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
      setTimeout(() => dismissToast(id), 4500);
    },
    [dismissToast],
  );

  return (
    <AppStateContext.Provider
      value={{
        activeTab,
        setActiveTab,
        theme,
        toggleTheme,
        sidebarCollapsed,
        setSidebarCollapsed,
        scannerUrl,
        setScannerUrl,
        scannerPersist,
        setScannerPersist,
        scannerResult,
        setScannerResult,
        batchResult,
        setBatchResult,
        batchFilter,
        setBatchFilter,
        analyticsDays,
        setAnalyticsDays,
        adminKey,
        setAdminKey,
        toasts,
        pushToast,
        dismissToast,
      }}
    >
      {children}
    </AppStateContext.Provider>
  );
};

// eslint-disable-next-line react-refresh/only-export-components
export function useAppState(): AppStateContextValue {
  const ctx = useContext(AppStateContext);
  if (!ctx) {
    throw new Error('useAppState must be used within AppStateProvider');
  }
  return ctx;
}
