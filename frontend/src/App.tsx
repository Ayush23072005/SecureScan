import React from 'react';
import { Layout } from './components/Layout';
import { AppStateProvider, useAppState } from './hooks/AppStateContext';
import { BatchScannerPage } from './pages/BatchScannerPage';
import { ModelRegistryPage } from './pages/ModelRegistryPage';
import { OverviewPage } from './pages/OverviewPage';
import { PipelinesPage } from './pages/PipelinesPage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { SecurityCenterPage } from './pages/SecurityCenterPage';
import { SettingsPage } from './pages/SettingsPage';
import { SystemHealthPage } from './pages/SystemHealthPage';
import { ThreatAnalyticsPage } from './pages/ThreatAnalyticsPage';
import { UrlScannerPage } from './pages/UrlScannerPage';

const ActivePageView: React.FC = () => {
  const { activeTab } = useAppState();
  switch (activeTab) {
    case 'overview':
      return <OverviewPage />;
    case 'scanner':
      return <UrlScannerPage />;
    case 'batch':
      return <BatchScannerPage />;
    case 'analytics':
      return <ThreatAnalyticsPage />;
    case 'models':
      return <ModelRegistryPage />;
    case 'pipelines':
      return <PipelinesPage />;
    case 'security':
      return <SecurityCenterPage />;
    case 'history':
      return <ScanHistoryPage />;
    case 'health':
      return <SystemHealthPage />;
    case 'settings':
      return <SettingsPage />;
    default:
      return <UrlScannerPage />;
  }
};

export const App: React.FC = () => (
  <AppStateProvider>
    <Layout>
      <ActivePageView />
    </Layout>
  </AppStateProvider>
);

export default App;
