import { Bug, Play, ShieldAlert, Square } from "lucide-react";
import { useState } from "react";
import { HBars } from "@/components/charts/Charts";
import { DemoNotice } from "@/components/dashboard/ModeNotice";
import { DataTable } from "@/components/tables/DataTable";
import { Drawer } from "@/components/ui/overlays";
import { Button, EmptyState, OriginBadge, PageHeader, Panel, PanelHeader } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { cn, dateTime, num } from "@/utils/format";

export default function HoneypotLab() {
  const { mode, toast } = useUI();
  const isAdmin = useAuth((s) => s.can("configure"));
  const status = useApi<any>("/honeypot/status", { live: ["honeypot"] });
  const stats = useApi<any>("/honeypot/stats", { live: ["honeypot"] });
  const sessions = useApi<any[]>("/honeypot/sessions", { live: ["honeypot"] });
  const [open, setOpen] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  const toggle = async () => {
    setBusy(true);
    try { await api(`/honeypot/${status.data?.running ? "stop" : "start"}`, { method: "POST" }); status.reload(); toast("success", status.data?.running ? "Honeypot stopped." : "Honeypot listening."); }
    catch (e: any) { toast("error", e.message); } finally { setBusy(false); }
  };
  const s = status.data;
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Honeypot lab" sub="Low-interaction decoy services (SSH, HTTP, Telnet). Every connection is logged with source IP, timestamp and inputs, and raises a correlated security event. Nothing typed by a visitor is ever executed."
        actions={<OriginBadge origin={sessions.data?.[0]?.origin ?? mode} />} />
      <div className="grid xl:grid-cols-[1fr_1fr_1fr] gap-3">
        <Panel className="p-5 flex flex-col gap-3">
          <div className="flex items-center gap-3">
            <div className={cn("h-11 w-11 rounded-2xl flex items-center justify-center", s?.running ? "bg-success/15 text-success" : "bg-muted/15 text-muted")}><Bug className="h-6 w-6" /></div>
            <div><p className="text-sm text-ink font-medium">{s?.running ? "Listening" : "Stopped"}</p><p className="text-2xs text-muted">{s?.isolation}</p></div>
            <Button className="ml-auto" size="sm" variant={s?.running ? "danger" : "primary"} disabled={!isAdmin || (mode !== "live" && !s?.running)} loading={busy} onClick={toggle}>
              {s?.running ? <><Square className="h-3.5 w-3.5" />Stop</> : <><Play className="h-3.5 w-3.5" />Start</>}
            </Button>
          </div>
          <ul className="flex flex-col gap-1 text-xs">{s?.services.map((x: any) => (
            <li key={x.port} className="flex items-center gap-2"><span className={cn("h-1.5 w-1.5 rounded-full", x.listening ? "bg-success" : "bg-muted")} /><span className="uppercase text-ink w-14">{x.service}</span><span className="data text-muted">{s.host}:{x.port}</span></li>))}</ul>
          <DemoNotice action="Starting the honeypot" />
          <p className="text-2xs text-muted flex gap-1.5"><ShieldAlert className="h-3.5 w-3.5 shrink-0" />Default bind is 127.0.0.1. Set HONEYPOT_HOST to an isolated lab interface only; never expose it on a production network.</p>
        </Panel>
        <Panel className="p-5 grid grid-cols-2 gap-3 content-start">
          <div><p className="text-xs text-muted">Sessions</p><p className="text-2xl font-semibold text-ink">{num(stats.data?.sessions)}</p></div>
          <div><p className="text-xs text-muted">Unique sources</p><p className="text-2xl font-semibold text-ink">{num(stats.data?.unique_sources)}</p></div>
          <div className="col-span-2"><p className="text-xs text-muted mb-1">Top sources</p>
            {stats.data?.top_sources.map(([ip, n]: [string, number]) => <p key={ip} className="text-xs flex justify-between"><span className="data">{ip}</span><span className="text-muted">{n}</span></p>)}
            {!stats.data?.top_sources.length && <p className="text-xs text-muted">—</p>}
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="Most frequent inputs" />
          <div className="px-3 pb-3">{stats.data?.top_commands.length ? <HBars data={stats.data.top_commands.map(([name, value]: any) => ({ name, value }))} height={180} color="accent" /> : <p className="text-xs text-muted text-center py-10">No commands captured.</p>}</div>
        </Panel>
      </div>
      <Panel>
        <PanelHeader title="Connection log" />
        <DataTable rows={sessions.data ?? []} rowKey={(x) => x.id} onRowClick={setOpen} empty={<EmptyState icon={<Bug className="h-8 w-8" />} title="No honeypot interactions yet" />} columns={[
          { key: "ts", header: "Time", render: (x) => <span className="text-xs text-muted">{dateTime(x.started_at)}</span>, sortValue: (x) => x.started_at },
          { key: "svc", header: "Service", render: (x) => <span className="uppercase text-xs text-ink">{x.service}</span> },
          { key: "port", header: "Port", render: (x) => <span className="data">{x.port}</span> },
          { key: "src", header: "Source", render: (x) => <span className="data">{x.src_ip}:{x.src_port}</span>, sortValue: (x) => x.src_ip },
          { key: "n", header: "Interactions", render: (x) => <span className="data">{x.interactions.length}</span>, sortValue: (x) => x.interactions.length },
          { key: "b", header: "Bytes in", render: (x) => <span className="data text-muted">{x.bytes_in}</span> },
        ]} />
      </Panel>
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open ? `Session from ${open.src_ip}` : ""}>
        {open && (
          <div className="p-5">
            <p className="text-xs text-muted mb-3">{open.service.toUpperCase()} decoy on port {open.port} · {dateTime(open.started_at)}</p>
            <pre className="data text-xs rounded-xl bg-raised/70 border hairline p-3 whitespace-pre-wrap break-all">
              {open.interactions.map((i: any) => `${i.dir === "in" ? "> " : "< "}${i.data}`).join("\n") || "(connection only)"}
            </pre>
            <p className="text-2xs text-muted mt-2">Passwords submitted to decoys are stored as length only.</p>
          </div>
        )}
      </Drawer>
    </div>
  );
}
