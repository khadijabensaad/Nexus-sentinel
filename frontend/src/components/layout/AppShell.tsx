import { AnimatePresence, motion } from "framer-motion";
import { useEffect } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { AssistantPanel } from "@/components/assistant/AssistantPanel";
import { ErrorBoundary } from "@/components/ui/ErrorBoundary";
import { Toaster } from "@/components/ui/overlays";
import { api } from "@/services/api";
import { connectWS, onMessage } from "@/services/ws";
import { useUI } from "@/stores/ui";
import { CommandSearch } from "./CommandSearch";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

export function AppShell() {
  const setMode = useUI((s) => s.setMode);
  const loc = useLocation();
  useEffect(() => {
    connectWS();
    api<{ mode: "demo" | "live" }>("/system/status").then((s) => setMode(s.mode)).catch(() => null);
    return onMessage((m) => {
      if (m.channel === "system" && m.type === "mode") setMode(m.data.mode);
    });
  }, [setMode]);
  return (
    <div className="min-h-screen flex gap-3 p-3">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:p-2 focus:bg-surface">Skip to content</a>
      <Sidebar />
      <div className="flex-1 min-w-0 flex flex-col gap-3">
        <Topbar />
        <main id="main" className="flex-1 min-w-0 px-1 pb-6 pt-2">
          <AnimatePresence mode="wait">
            <motion.div key={loc.pathname.split("/")[1]} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.16 }}>
              <ErrorBoundary resetKey={loc.pathname} fallback={(err, reset) => (
                <div role="alert" className="panel p-6 max-w-2xl">
                  <p className="text-lg font-medium text-ink">This page failed to display</p>
                  <p className="text-sm text-muted mt-1">The rest of NEXUS still works: pick another page in the menu, or retry.</p>
                  <pre className="data text-xs text-danger mt-3 whitespace-pre-wrap break-all">{err.message}</pre>
                  <div className="flex gap-2 mt-4">
                    <button onClick={reset} className="h-9 px-4 rounded-xl bg-primary text-white text-sm">Retry</button>
                    <button onClick={() => location.reload()} className="h-9 px-4 rounded-xl border hairline text-sm text-ink">Reload</button>
                  </div>
                </div>
              )}>
                <Outlet />
              </ErrorBoundary>
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <AssistantPanel />
      <CommandSearch />
      <Toaster />
    </div>
  );
}
