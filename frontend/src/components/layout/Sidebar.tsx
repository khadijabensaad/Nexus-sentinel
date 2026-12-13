import { Activity, BrainCircuit, ChevronsLeft, ChevronsRight, FileCheck2, FileText, Fingerprint, LayoutDashboard, Lock, Network, Radar, Settings, ShieldCheck, Siren, Bug } from "lucide-react";
import { NavLink } from "react-router-dom";
import { useApi } from "@/hooks/useApi";
import { useUI } from "@/stores/ui";
import { cn } from "@/utils/format";

export const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/network", label: "Network universe", icon: Network },
  { to: "/assets", label: "Asset discovery", icon: Radar },
  { to: "/audits", label: "Security audits", icon: ShieldCheck },
  { to: "/traffic", label: "Live traffic", icon: Activity },
  { to: "/ai", label: "AI detection", icon: BrainCircuit },
  { to: "/incidents", label: "Incidents", icon: Siren, badge: true },
  { to: "/integrity", label: "File integrity", icon: FileCheck2 },
  { to: "/honeypot", label: "Honeypot lab", icon: Bug },
  { to: "/ioc", label: "IoC intelligence", icon: Fingerprint },
  { to: "/channel", label: "Secure channel", icon: Lock },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Logo({ compact }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3 px-1">
      <svg viewBox="0 0 64 64" className="h-9 w-9 shrink-0" aria-hidden>
        <defs>
          <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="rgb(var(--primary))" /><stop offset="1" stopColor="rgb(var(--accent))" /></linearGradient>
        </defs>
        <path d="M32 4 56 13v18c0 15-10 25-24 29C18 56 8 46 8 31V13z" fill="rgb(var(--primary) / 0.12)" stroke="url(#lg)" strokeWidth="4" strokeLinejoin="round" />
        <circle cx="32" cy="31" r="5" fill="rgb(var(--secondary))" />
        <path d="M32 31 21 23M32 31l11-8M32 31v12" stroke="rgb(var(--secondary))" strokeWidth="2.5" strokeLinecap="round" />
      </svg>
      {!compact && (
        <div className="leading-[1.05]">
          <div className="text-[15px] font-semibold tracking-[0.04em] text-ink">NEXUS</div>
          <div className="text-[15px] font-semibold tracking-[0.04em] text-ink">SENTINEL</div>
        </div>
      )}
    </div>
  );
}

export function Sidebar() {
  const { sidebarCollapsed: c, toggleSidebar } = useUI();
  const { data } = useApi<{ open: number }>("/incidents?status=open,investigating", { live: ["incidents"] }) as any;
  const openCount = Array.isArray(data) ? data.length : 0;
  const ai = useApi<any>("/ai/summary", { live: ["system"] }).data;
  return (
    <aside className={cn("panel hidden md:flex flex-col shrink-0 h-[calc(100vh-1.5rem)] sticky top-3 transition-[width] duration-200", c ? "w-[76px]" : "w-[236px]")}>
      <div className={cn("pt-5 pb-4", c ? "px-4" : "px-5")}><Logo compact={c} /></div>
      <nav className="flex-1 overflow-y-auto scroll-thin px-3 flex flex-col gap-0.5" aria-label="Main">
        {NAV.map(({ to, label, icon: Icon, end, badge }) => (
          <NavLink key={to} to={to} end={end} title={c ? label : undefined}
            className={({ isActive }) => cn(
              "group relative flex items-center gap-3 rounded-xl h-10 text-sm transition-colors",
              c ? "justify-center" : "px-3",
              isActive ? "bg-gradient-to-r from-primary to-primary/70 text-white shadow-glow" : "text-muted hover:text-ink hover:bg-primary/8",
            )}>
            <Icon className="h-[18px] w-[18px] shrink-0" strokeWidth={1.8} />
            {!c && <span className="truncate">{label}</span>}
            {badge && openCount > 0 && (
              <span className={cn("rounded-full bg-danger text-white text-[10px] font-semibold min-w-[18px] h-[18px] px-1 flex items-center justify-center",
                c ? "absolute top-1 right-2" : "ml-auto")}>{openCount}</span>
            )}
          </NavLink>
        ))}
      </nav>
      {!c && (
        <div className="m-3 rounded-xl border hairline bg-raised/60 p-3 flex items-center gap-3">
          <BrainCircuit className="h-8 w-8 text-accent shrink-0" strokeWidth={1.5} />
          <div className="min-w-0">
            <p className="text-xs font-medium text-ink">AI threat model</p>
            <p className={cn("text-2xs flex items-center gap-1.5", ai?.active_model ? "text-success" : "text-warning")}>
              <span className={cn("h-1.5 w-1.5 rounded-full", ai?.active_model ? "bg-success" : "bg-warning")} />
              {ai?.active_model ? `Active · F1 ${ai.active_model.metrics.f1}` : "No active model"}
            </p>
          </div>
        </div>
      )}
      <button onClick={toggleSidebar} className="mx-3 mb-3 h-8 rounded-lg text-muted hover:text-ink hover:bg-primary/8 flex items-center justify-center"
        aria-label={c ? "Expand sidebar" : "Collapse sidebar"}>
        {c ? <ChevronsRight className="h-4 w-4" /> : <ChevronsLeft className="h-4 w-4" />}
      </button>
    </aside>
  );
}
