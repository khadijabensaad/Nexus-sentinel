import { Suspense, lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/stores/auth";
import Login from "@/pages/Login";

const Overview = lazy(() => import("@/pages/Overview"));
const NetworkUniverse = lazy(() => import("@/pages/NetworkUniverse"));
const AssetDiscovery = lazy(() => import("@/pages/AssetDiscovery"));
const SecurityAudits = lazy(() => import("@/pages/SecurityAudits"));
const LiveTraffic = lazy(() => import("@/pages/LiveTraffic"));
const AIThreatDetection = lazy(() => import("@/pages/AIThreatDetection"));
const IncidentCenter = lazy(() => import("@/pages/IncidentCenter"));
const FileIntegrity = lazy(() => import("@/pages/FileIntegrity"));
const HoneypotLab = lazy(() => import("@/pages/HoneypotLab"));
const IoCIntelligence = lazy(() => import("@/pages/IoCIntelligence"));
const SecureChannel = lazy(() => import("@/pages/SecureChannel"));
const Reports = lazy(() => import("@/pages/Reports"));
const Settings = lazy(() => import("@/pages/Settings"));

function Guard() {
  const token = useAuth((s) => s.token);
  return token ? <AppShell /> : <Navigate to="/login" replace />;
}

const Loading = () => <div className="p-8 text-sm text-muted">Loading…</div>;

export function App() {
  return (
    <BrowserRouter>
      <Suspense fallback={<Loading />}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<Guard />}>
            <Route index element={<Overview />} />
            <Route path="network" element={<NetworkUniverse />} />
            <Route path="assets" element={<AssetDiscovery />} />
            <Route path="audits" element={<SecurityAudits />} />
            <Route path="traffic" element={<LiveTraffic />} />
            <Route path="ai" element={<AIThreatDetection />} />
            <Route path="incidents" element={<IncidentCenter />} />
            <Route path="incidents/:id" element={<IncidentCenter />} />
            <Route path="integrity" element={<FileIntegrity />} />
            <Route path="honeypot" element={<HoneypotLab />} />
            <Route path="ioc" element={<IoCIntelligence />} />
            <Route path="channel" element={<SecureChannel />} />
            <Route path="reports" element={<Reports />} />
            <Route path="settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
