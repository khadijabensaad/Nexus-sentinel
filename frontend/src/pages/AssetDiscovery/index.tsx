import { Download, Play, Radar, Search, ShieldQuestion } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DemoNotice } from "@/components/dashboard/ModeNotice";
import { DEVICE_ICON } from "@/components/3d/Topology2D";
import { DataTable } from "@/components/tables/DataTable";
import { Drawer } from "@/components/ui/overlays";
import { Button, EmptyState, ErrorState, Field, Input, OriginBadge, PageHeader, Panel, PanelHeader, Select, SeverityBadge, Skeleton, StatusBadge, Tabs, Tag } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api, download } from "@/services/api";
import { onMessage } from "@/services/ws";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import type { Asset } from "@/types";
import { dateTime, timeAgo } from "@/utils/format";

function ScanForms({ onStarted }: { onStarted: () => void }) {
  const { toast, mode } = useUI();
  const can = useAuth((s) => s.can("operate"));
  const { data: status } = useApi<any>("/system/status");
  const { data: caps } = useApi<any>("/discovery/capabilities");
  const [tab, setTab] = useState<"discovery" | "ports">("discovery");
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,5900,6379,8080,8443");
  const [proto, setProto] = useState<"tcp" | "udp">("tcp");
  const [methods, setMethods] = useState<string[]>(["ping", "tcp", "arp"]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  useEffect(() => onMessage((m) => {
    if (m.channel !== "scans") return;
    if (m.type === "progress") setProgress(m.data);
    if (m.type === "completed") { setProgress(null); toast("success", `Scan #${m.data.id} completed.`); onStarted(); }
    if (m.type === "failed") { setProgress(null); toast("error", `Scan #${m.data.id} failed: ${m.data.error}`); onStarted(); }
  }), [toast, onStarted]);
  const allow: string[] = status?.scope?.scan_allowlist ?? [];
  const disabled = mode !== "live" || !can;
  const start = async () => {
    setBusy(true);
    try {
      if (tab === "discovery") await api("/discovery/scans", { method: "POST", json: { target, methods } });
      else await api("/discovery/portscan", { method: "POST", json: { target, ports, protocol: proto, banners: true } });
      toast("info", "Scan queued. Results appear here when it finishes.");
      onStarted();
    } catch (e: any) {
      toast("error", e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel>
      <PanelHeader title="Run a scan" sub="Only targets inside the authorized allowlist are accepted. Rate limits and safe defaults apply."
        actions={<Tabs value={tab} onChange={setTab} items={[{ value: "discovery", label: "Host discovery" }, { value: "ports", label: "Port scan" }]} />} />
      <div className="px-5 pb-5 flex flex-col gap-3">
        <DemoNotice action="Scanning" />
        <div className="grid sm:grid-cols-[1fr_auto] gap-3 items-end">
          <Field label={tab === "discovery" ? "Target range (CIDR or host)" : "Target host"} hint={<>Authorized scope: <span className="data">{allow.join(", ") || "loading…"}</span></>}>
            <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={tab === "discovery" ? "192.168.56.0/24" : "192.168.56.10"} className="data" />
          </Field>
          <Button variant="primary" onClick={start} loading={busy} disabled={disabled || !target}><Play className="h-4 w-4" />Start</Button>
        </div>
        {tab === "discovery" ? (
          <div className="flex flex-wrap gap-4 text-xs text-ink">
            {[["ping", "ICMP ping sweep"], ["tcp", "TCP liveness probe"], ["arp", caps?.arp_broadcast ? "ARP broadcast" : "ARP cache (no raw-socket privileges)"]].map(([k, l]) => (
              <label key={k} className="flex items-center gap-2">
                <input type="checkbox" checked={methods.includes(k)} onChange={() => setMethods((m) => m.includes(k) ? m.filter((x) => x !== k) : [...m, k])} className="accent-[rgb(var(--primary))]" />{l}
              </label>
            ))}
          </div>
        ) : (
          <div className="grid sm:grid-cols-[1fr_140px] gap-3">
            <Field label="Ports" hint="Comma list or ranges, max 1024 ports per scan"><Input value={ports} onChange={(e) => setPorts(e.target.value)} className="data" /></Field>
            <Field label="Protocol"><Select value={proto} onChange={(e) => setProto(e.target.value as any)}><option value="tcp">TCP connect</option><option value="udp">UDP probe</option></Select></Field>
          </div>
        )}
        {progress && (
          <div className="flex items-center gap-3 text-xs text-muted">
            <div className="flex-1 h-1.5 rounded-full bg-primary/10 overflow-hidden"><div className="h-full bg-secondary" style={{ width: `${(100 * progress.done) / progress.total}%` }} /></div>
            {progress.done}/{progress.total} ports
          </div>
        )}
        {caps && !caps.privileged && <p className="text-2xs text-muted">{caps.notes}</p>}
      </div>
    </Panel>
  );
}

function AssetDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const { data, error, loading, reload } = useApi<any>(`/assets/${id}`, { live: ["alerts", "scans"] });
  const can = useAuth((s) => s.can("operate"));
  const toast = useUI((s) => s.toast);
  const [label, setLabel] = useState("");
  useEffect(() => { setLabel(data?.label ?? ""); }, [data?.label]);
  const patch = async (body: any, msg: string) => {
    try { await api(`/assets/${id}`, { method: "PATCH", json: body }); toast("success", msg); reload(); } catch (e: any) { toast("error", e.message); }
  };
  return (
    <Drawer open onClose={onClose} title={data ? <span className="data">{data.ip}</span> : "Asset"} width={500}>
      {loading && <div className="p-5 flex flex-col gap-3"><Skeleton className="h-6" /><Skeleton className="h-40" /></div>}
      <ErrorState error={error} onRetry={reload} />
      {data && (
        <div className="p-5 flex flex-col gap-5 text-sm">
          <div className="flex items-center gap-3"><StatusBadge status={data.status} /><span className="text-muted text-xs">Risk {data.risk.score}/100</span><OriginBadge origin={data.origin} /></div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Label"><Input value={label} onChange={(e) => setLabel(e.target.value)} disabled={!can} /></Field>
            <div className="flex items-end"><Button size="sm" disabled={!can || label === (data.label ?? "")} onClick={() => patch({ label }, "Label saved.")}>Save label</Button></div>
          </div>
          <dl className="grid grid-cols-[110px_1fr] gap-y-1.5 text-xs">
            <dt className="text-muted">MAC</dt><dd className="data">{data.mac ?? "—"}</dd>
            <dt className="text-muted">Hostname</dt><dd>{data.hostname ?? "—"}</dd>
            <dt className="text-muted">Type</dt><dd className="capitalize">{data.device_type}</dd>
            <dt className="text-muted">Vendor</dt><dd>{data.vendor ?? "—"}</dd>
            <dt className="text-muted">OS</dt><dd>{data.os_guess ?? "—"}</dd>
            <dt className="text-muted">First seen</dt><dd>{dateTime(data.first_seen)}</dd>
            <dt className="text-muted">Last seen</dt><dd>{dateTime(data.last_seen)}</dd>
            <dt className="text-muted">Authorized</dt><dd className="flex items-center gap-2">{data.is_authorized ? "Yes" : <span className="text-warning">No</span>}
              {can && <button className="text-primary hover:underline" onClick={() => patch({ is_authorized: !data.is_authorized }, data.is_authorized ? "Marked unauthorized." : "Marked authorized.")}>{data.is_authorized ? "Revoke" : "Mark authorized"}</button>}</dd>
          </dl>
          <div>
            <p className="text-xs text-muted mb-2">Detected services</p>
            {data.services.length ? data.services.map((s: any) => (
              <div key={`${s.port}${s.protocol}`} className="rounded-lg border hairline p-2.5 mb-1.5">
                <div className="flex items-center gap-2 text-xs"><span className="data text-secondary">{s.port}/{s.protocol}</span><span className="text-ink">{s.name}</span><span className="text-muted">{[s.product, s.version].filter(Boolean).join(" ")}</span></div>
                {s.banner && <pre className="data text-2xs text-muted mt-1.5 whitespace-pre-wrap break-all max-h-20 overflow-auto scroll-thin">{s.banner}</pre>}
              </div>
            )) : <p className="text-xs text-muted">No open ports recorded.</p>}
          </div>
          <div>
            <p className="text-xs text-muted mb-2">Risk factors</p>
            {data.risk.factors.length ? data.risk.factors.map((f: any) => <p key={f.factor} className="text-xs flex justify-between"><span>{f.factor}</span><span className="data text-muted">+{f.points}</span></p>) : <p className="text-xs text-muted">None in the last 24 h.</p>}
          </div>
          <div>
            <p className="text-xs text-muted mb-2">Alerts</p>
            {data.alerts.length ? data.alerts.map((a: any) => <div key={a.id} className="flex items-start gap-2 py-1"><SeverityBadge severity={a.severity} /><span className="text-xs flex-1">{a.title}</span><span className="text-2xs text-muted">{timeAgo(a.last_seen)}</span></div>) : <p className="text-xs text-muted">None.</p>}
          </div>
          <div>
            <p className="text-xs text-muted mb-2">Device history</p>
            <ol className="border-l hairline pl-4 flex flex-col gap-2">
              {data.history.map((h: any, i: number) => (
                <li key={i} className="text-xs relative before:absolute before:-left-[21px] before:top-1 before:h-2 before:w-2 before:rounded-full before:bg-primary">
                  <span className="text-ink">{h.event.replace(/_/g, " ")}</span> <span className="text-muted">{dateTime(h.ts)}</span>
                  {Object.keys(h.details ?? {}).length > 0 && <span className="data text-2xs text-muted block">{JSON.stringify(h.details)}</span>}
                </li>
              ))}
            </ol>
          </div>
        </div>
      )}
    </Drawer>
  );
}

export default function AssetDiscovery() {
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [status, setStatus] = useState("");
  const path = `/assets?sort=risk&order=desc${q ? `&q=${encodeURIComponent(q)}` : ""}${type ? `&device_type=${type}` : ""}${status ? `&status=${status}` : ""}`;
  const { data, error, loading, reload } = useApi<Asset[]>(path, { live: ["scans", "topology"] });
  const scans = useApi<any[]>("/discovery/scans?limit=8", { live: ["scans"] });
  const focus = params.get("focus") ? Number(params.get("focus")) : null;
  const reloadAll = useMemo(() => () => { reload(); scans.reload(); }, [reload, scans]);
  const toast = useUI((s) => s.toast);
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Asset discovery" sub="Inventory built from ping sweep, TCP liveness, ARP discovery and port scanning with banner identification."
        actions={<>
          <OriginBadge origin={data?.[0]?.origin} />
          <Button size="sm" onClick={() => download("/assets/export.csv", "assets.csv").catch((e) => toast("error", e.message))}><Download className="h-3.5 w-3.5" />Export CSV</Button>
        </>} />
      <div className="grid xl:grid-cols-[1fr_360px] gap-3">
        <ScanForms onStarted={reloadAll} />
        <Panel>
          <PanelHeader title="Recent scans" />
          <ul className="px-4 pb-4 flex flex-col gap-1.5">
            {scans.data?.map((s) => (
              <li key={s.id} className="flex items-center gap-2 text-xs rounded-lg border hairline px-3 py-2">
                <Radar className="h-3.5 w-3.5 text-primary" />
                <span className="text-ink">{s.kind.replace(/_/g, " ")}</span>
                <span className="data text-muted truncate">{s.target}</span>
                <span className={`ml-auto ${s.status === "failed" ? "text-danger" : s.status === "completed" ? "text-success" : "text-warning"}`} title={s.error ?? undefined}>{s.status}</span>
              </li>
            ))}
            {scans.data && !scans.data.length && <li className="text-xs text-muted py-4 text-center">No scans yet in this mode.</li>}
          </ul>
        </Panel>
      </div>
      <Panel>
        <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b hairline">
          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="h-4 w-4 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by IP, MAC, hostname, vendor" className="pl-9" />
          </div>
          <Select value={type} onChange={(e) => setType(e.target.value)} className="w-40" aria-label="Device type">
            <option value="">All device types</option>
            {["router", "switch", "firewall", "server", "computer", "vm", "iot", "cloud", "unknown"].map((t) => <option key={t} value={t}>{t}</option>)}
          </Select>
          <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-40" aria-label="Status">
            <option value="">All statuses</option>
            {["normal", "suspicious", "critical", "unknown", "offline"].map((t) => <option key={t} value={t}>{t}</option>)}
          </Select>
          <span className="text-xs text-muted ml-auto">{data?.length ?? 0} assets</span>
        </div>
        <ErrorState error={error} onRetry={reload} />
        {loading && !data ? <div className="p-4 flex flex-col gap-2">{Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-9" />)}</div> : (
          <DataTable rows={data ?? []} rowKey={(a) => a.id} selectedKey={focus} onRowClick={(a) => setParams({ focus: String(a.id) })}
            empty={<EmptyState icon={<ShieldQuestion className="h-8 w-8" />} title="No assets match" body="Run a host discovery scan in Live Mode, or change the filters." />}
            columns={[
              { key: "ip", header: "IP address", render: (a) => <span className="data text-ink">{a.ip}</span>, sortValue: (a) => a.ip.split(".").map((x) => x.padStart(3, "0")).join(".") },
              { key: "mac", header: "MAC", render: (a) => <span className="data text-muted">{a.mac ?? "—"}</span> },
              { key: "host", header: "Hostname", render: (a) => <span className="text-ink">{a.label ?? a.hostname ?? <span className="text-muted">—</span>}{!a.is_authorized && <Tag className="ml-2 bg-warning/15 text-warning">unauthorized</Tag>}</span>, sortValue: (a) => a.label ?? a.hostname ?? "" },
              { key: "type", header: "Type", render: (a) => { const I = DEVICE_ICON[a.device_type]; return <span className="inline-flex items-center gap-1.5 capitalize text-ink"><I className="h-3.5 w-3.5 text-primary" />{a.device_type}</span>; }, sortValue: (a) => a.device_type },
              { key: "ports", header: "Open ports", render: (a) => <span className="data text-secondary">{a.open_ports.slice(0, 6).join(", ") || "—"}{a.open_ports.length > 6 ? " …" : ""}</span>, sortValue: (a) => a.open_ports.length },
              { key: "services", header: "Services", render: (a) => <span className="text-xs text-muted">{a.services.slice(0, 3).map((s) => s.name).join(", ") || "—"}</span> },
              { key: "seen", header: "Last seen", render: (a) => <span className="text-xs text-muted">{timeAgo(a.last_seen)}</span>, sortValue: (a) => a.last_seen },
              { key: "risk", header: "Risk", render: (a) => <span className="data">{a.risk_score}</span>, sortValue: (a) => a.risk_score },
              { key: "status", header: "Status", render: (a) => <StatusBadge status={a.status} />, sortValue: (a) => ["critical", "suspicious", "unknown", "normal", "offline"].indexOf(a.status) },
            ]} />
        )}
      </Panel>
      {focus != null && <AssetDetail id={focus} onClose={() => setParams({})} />}
    </div>
  );
}
