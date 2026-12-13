import * as DM from "@radix-ui/react-dropdown-menu";
import { Bell, Bot, LogOut, Menu, Moon, Search, Sun, Wifi, WifiOff } from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { disconnectWS, useLive } from "@/services/ws";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import type { Origin } from "@/types";
import { cn, timeAgo } from "@/utils/format";
import { SeverityBadge } from "@/components/ui/primitives";
import { NAV } from "./Sidebar";

function ModeSwitch() {
  const { mode, setMode, toast } = useUI();
  const canConfigure = useAuth((s) => s.can("configure"));
  const [busy, setBusy] = useState(false);
  const change = async (m: Origin) => {
    if (m === mode || busy) return;
    setBusy(true);
    try {
      await api("/system/mode", { method: "POST", json: { mode: m } });
      setMode(m);
      toast("info", m === "demo" ? "Demo Mode: showing simulated data." : "Live Mode: showing data from your authorized network.");
    } catch (e: any) {
      toast("error", e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div role="radiogroup" aria-label="Data mode" title={canConfigure ? "Switch data source" : "Only admins can switch mode"}
      className="inline-flex rounded-xl border hairline bg-raised/70 p-0.5">
      {(["demo", "live"] as Origin[]).map((m) => (
        <button key={m} role="radio" aria-checked={mode === m} disabled={!canConfigure || busy} onClick={() => change(m)}
          className={cn("h-7 px-3 rounded-[10px] text-xs capitalize transition-colors disabled:cursor-not-allowed",
            mode === m ? (m === "demo" ? "bg-accent text-white" : "bg-success text-white") : "text-muted hover:text-ink")}>
          {m === "demo" ? "Demo" : "Live"}
        </button>
      ))}
    </div>
  );
}

function Notifications() {
  const nav = useNavigate();
  const { data, reload } = useApi<{ unread: number; items: any[] }>("/notifications", { live: ["alerts"] });
  const markAll = async () => { await api("/notifications/read-all", { method: "POST" }).catch(() => null); reload(); };
  return (
    <DM.Root>
      <DM.Trigger className="relative h-9 w-9 rounded-xl text-muted hover:text-ink hover:bg-primary/10 flex items-center justify-center" aria-label="Notifications">
        <Bell className="h-[18px] w-[18px]" />
        {!!data?.unread && <span className="absolute top-1 right-1 min-w-[16px] h-4 px-1 rounded-full bg-danger text-white text-[10px] font-semibold flex items-center justify-center">{data.unread}</span>}
      </DM.Trigger>
      <DM.Portal>
        <DM.Content align="end" sideOffset={8} className="z-50 panel w-[380px] max-w-[calc(100vw-2rem)] p-2">
          <div className="flex items-center justify-between px-2 py-1.5">
            <span className="text-sm font-medium text-ink">High-priority alerts</span>
            <button onClick={markAll} className="text-xs text-primary hover:underline">Mark all read</button>
          </div>
          <div className="max-h-[360px] overflow-auto scroll-thin">
            {!data?.items.length && <p className="text-xs text-muted px-2 py-6 text-center">No high or critical alerts.</p>}
            {data?.items.map((n) => (
              <DM.Item key={n.id} onSelect={() => nav(n.incident_id ? `/incidents/${n.incident_id}` : "/incidents")}
                className={cn("flex items-start gap-3 rounded-lg px-2 py-2 cursor-pointer outline-none focus:bg-primary/10", !n.read && "bg-primary/5")}>
                <SeverityBadge severity={n.severity} className="mt-0.5" />
                <div className="min-w-0 flex-1">
                  <p className="text-xs text-ink truncate">{n.title}</p>
                  <p className="text-2xs text-muted">{n.module} · {timeAgo(n.ts)}</p>
                </div>
              </DM.Item>
            ))}
          </div>
        </DM.Content>
      </DM.Portal>
    </DM.Root>
  );
}

export function Topbar() {
  const { theme, toggleTheme, setSearch, setAssistant } = useUI();
  const { user, logout } = useAuth();
  const connected = useLive((s) => s.connected);
  const [mobileNav, setMobileNav] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setSearch(true); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setSearch]);
  return (
    <header className="panel h-14 px-3 flex items-center gap-2 sticky top-3 z-30">
      <button className="md:hidden h-9 w-9 flex items-center justify-center text-muted" onClick={() => setMobileNav((v) => !v)} aria-label="Menu"><Menu className="h-5 w-5" /></button>
      <button onClick={() => setSearch(true)} className="flex-1 max-w-[560px] h-9 rounded-xl bg-raised/70 border hairline px-3 flex items-center gap-2 text-sm text-muted hover:text-ink">
        <Search className="h-4 w-4" />
        <span className="truncate">Search assets, incidents, alerts, indicators…</span>
        <kbd className="ml-auto hidden sm:inline data text-2xs border hairline rounded-md px-1.5 py-0.5">Ctrl K</kbd>
      </button>
      <div className="flex-1" />
      <ModeSwitch />
      <span title={connected ? "Real-time connection active" : "Real-time connection lost — retrying"} className={cn("hidden sm:flex h-9 w-9 items-center justify-center", connected ? "text-success" : "text-warning")}>
        {connected ? <Wifi className="h-4 w-4" /> : <WifiOff className="h-4 w-4" />}
      </span>
      <button onClick={() => setAssistant(true)} className="h-9 px-3 rounded-xl text-sm text-ink bg-accent/12 hover:bg-accent/20 border border-accent/30 flex items-center gap-2" aria-label="Open security assistant">
        <Bot className="h-4 w-4 text-accent" /><span className="hidden lg:inline">Assistant</span>
      </button>
      <button onClick={toggleTheme} className="h-9 w-9 rounded-xl text-muted hover:text-ink hover:bg-primary/10 flex items-center justify-center" aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
        {theme === "dark" ? <Moon className="h-[18px] w-[18px]" /> : <Sun className="h-[18px] w-[18px]" />}
      </button>
      <Notifications />
      <DM.Root>
        <DM.Trigger className="flex items-center gap-2 h-9 pl-1 pr-2 rounded-xl hover:bg-primary/10" aria-label="User menu">
          <span className="h-7 w-7 rounded-full bg-gradient-to-br from-primary to-accent text-white text-xs font-semibold flex items-center justify-center">
            {(user?.full_name || user?.email || "?").slice(0, 1).toUpperCase()}
          </span>
          <span className="hidden lg:block text-sm text-ink max-w-[140px] truncate">{user?.full_name || user?.email}</span>
        </DM.Trigger>
        <DM.Portal>
          <DM.Content align="end" sideOffset={8} className="z-50 panel w-60 p-1.5">
            <div className="px-2.5 py-2">
              <p className="text-sm text-ink truncate">{user?.email}</p>
              <p className="text-2xs text-muted capitalize">Role: {user?.role}</p>
            </div>
            <DM.Separator className="h-px bg-line/15 my-1" />
            <DM.Item onSelect={() => { disconnectWS(); logout(); }} className="flex items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-ink cursor-pointer outline-none focus:bg-primary/10">
              <LogOut className="h-4 w-4" /> Sign out
            </DM.Item>
          </DM.Content>
        </DM.Portal>
      </DM.Root>
      {mobileNav && (
        <nav className="md:hidden absolute left-0 right-0 top-16 panel p-2 grid grid-cols-2 gap-1" onClick={() => setMobileNav(false)}>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end} className={({ isActive }) => cn("rounded-lg px-3 py-2 text-sm", isActive ? "bg-primary text-white" : "text-ink")}>{n.label}</NavLink>
          ))}
        </nav>
      )}
    </header>
  );
}
