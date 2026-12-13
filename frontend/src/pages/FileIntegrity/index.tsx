import { FolderPlus, RefreshCcw, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import { DemoNotice } from "@/components/dashboard/ModeNotice";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, ErrorState, Input, OriginBadge, PageHeader, Panel, PanelHeader } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { bytes, cn, dateTime, timeAgo } from "@/utils/format";

const STATUS_STYLE: Record<string, string> = { ok: "text-success", modified: "text-danger", deleted: "text-danger", new: "text-warning" };

export default function FileIntegrity() {
  const { mode, toast } = useUI();
  const can = useAuth((s) => s.can("operate"));
  const isAdmin = useAuth((s) => s.can("configure"));
  const roots = useApi<any>("/fim/roots");
  const paths = useApi<any[]>("/fim/paths", { live: ["fim"] });
  const events = useApi<any[]>("/fim/events", { live: ["fim"] });
  const [sel, setSel] = useState<number | null>(null);
  const current = sel ?? paths.data?.[0]?.id ?? null;
  const records = useApi<any[]>(current ? `/fim/paths/${current}/records` : null, { live: ["fim"] });
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (key: string, fn: () => Promise<any>, ok: (r: any) => string) => {
    setBusy(key);
    try { const r = await fn(); toast("success", ok(r)); paths.reload(); events.reload(); records.reload(); } catch (e: any) { toast("error", e.message); } finally { setBusy(null); }
  };
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="File integrity monitor" sub="SHA-256 baselines with periodic checks for modified, deleted and new files. Only hashes and metadata are stored; file contents are never read into the platform."
        actions={<OriginBadge origin={paths.data?.[0]?.origin ?? mode} />} />
      <Panel>
        <PanelHeader title="Monitor a directory" sub={<>Allowed roots: <span className="data">{roots.data?.allowed_roots.join(", ")}</span> · automatic check every {roots.data?.interval_s ?? "…"} s</>} />
        <div className="px-5 pb-5 flex flex-col gap-3">
          <DemoNotice action="Adding monitored directories" />
          <div className="flex gap-2">
            <Input value={path} onChange={(e) => setPath(e.target.value)} placeholder={roots.data?.allowed_roots[0] ?? "/path/to/monitor"} className="data" />
            <Button variant="primary" disabled={!isAdmin || mode !== "live" || !path} loading={busy === "add"}
              onClick={() => run("add", () => api("/fim/paths", { method: "POST", json: { path, recursive: true } }), (r) => `Baseline created: ${r.files} file(s).`)}>
              <FolderPlus className="h-4 w-4" />Add and baseline
            </Button>
          </div>
        </div>
      </Panel>
      <div className="grid xl:grid-cols-[380px_1fr] gap-3">
        <Panel>
          <PanelHeader title="Monitored paths" />
          <ErrorState error={paths.error} onRetry={paths.reload} />
          <ul className="px-3 pb-3 flex flex-col gap-1.5">
            {paths.data?.map((p) => (
              <li key={p.id}>
                <button onClick={() => setSel(p.id)} className={cn("w-full text-left rounded-xl border px-3 py-2.5", current === p.id ? "border-primary/50 bg-primary/8" : "hairline hover:bg-primary/5")}>
                  <p className="data text-xs text-ink break-all">{p.path}</p>
                  <p className="text-2xs text-muted mt-1">{p.files} files · baseline {timeAgo(p.baseline_at)} · checked {timeAgo(p.last_check)}</p>
                  <p className="text-2xs mt-1 flex gap-2">{Object.entries(p.status_counts).map(([s, n]) => <span key={s} className={STATUS_STYLE[s]}>{n as number} {s}</span>)}</p>
                </button>
              </li>
            ))}
            {paths.data && !paths.data.length && <EmptyState title="No monitored paths" body="Add a directory inside an allowed root (Live Mode)." />}
          </ul>
        </Panel>
        <Panel>
          <PanelHeader title="Baseline records" actions={current && <>
            <Button size="sm" disabled={!can} loading={busy === "check"} onClick={() => run("check", () => api(`/fim/paths/${current}/check`, { method: "POST" }), (r) => `Check done: ${r.modified} modified, ${r.deleted} deleted, ${r.created} new.`)}><RefreshCcw className="h-3.5 w-3.5" />Check now</Button>
            <Button size="sm" disabled={!can} loading={busy === "base"} onClick={() => run("base", () => api(`/fim/paths/${current}/baseline`, { method: "POST" }), (r) => `Re-baselined ${r.files} file(s). Current state accepted as authorized.`)}><ShieldCheck className="h-3.5 w-3.5" />Accept changes</Button>
            {mode === "live" && <Button size="sm" variant="danger" disabled={!isAdmin} onClick={() => run("del", () => api(`/fim/paths/${current}`, { method: "DELETE" }).then((r) => { setSel(null); return r; }), () => "Path removed from monitoring.")}><Trash2 className="h-3.5 w-3.5" /></Button>}
          </>} />
          <div className="max-h-[360px] overflow-auto scroll-thin">
            <DataTable dense rows={records.data ?? []} rowKey={(r) => r.id} empty={<EmptyState title="No records" />} columns={[
              { key: "file", header: "File", render: (r) => <span className="data text-ink break-all">{r.relative}</span>, sortValue: (r) => r.relative },
              { key: "status", header: "Status", render: (r) => <span className={cn("text-xs", STATUS_STYLE[r.status])}>{r.status}</span>, sortValue: (r) => r.status },
              { key: "sha", header: "SHA-256", render: (r) => <span className="data text-2xs text-muted" title={r.sha256}>{r.sha256?.slice(0, 16)}…</span> },
              { key: "size", header: "Size", render: (r) => <span className="text-xs text-muted">{bytes(r.size)}</span>, sortValue: (r) => r.size },
              { key: "checked", header: "Last checked", render: (r) => <span className="text-xs text-muted">{timeAgo(r.last_checked)}</span> },
            ]} />
          </div>
        </Panel>
      </div>
      <Panel>
        <PanelHeader title="Integrity event history" />
        <div className="max-h-[320px] overflow-auto scroll-thin">
          <DataTable dense rows={events.data ?? []} rowKey={(e) => e.id} empty={<EmptyState title="No integrity events" />} columns={[
            { key: "ts", header: "Time", render: (e) => <span className="text-xs text-muted whitespace-nowrap">{dateTime(e.ts)}</span> },
            { key: "change", header: "Change", render: (e) => <span className={cn("text-xs", e.change === "created" ? "text-warning" : "text-danger")}>{e.change}</span> },
            { key: "file", header: "File", render: (e) => <span className="data text-xs break-all">{e.file_path}</span> },
            { key: "hash", header: "Hash change", render: (e) => <span className="data text-2xs text-muted">{e.old_hash?.slice(0, 10) ?? "—"} → {e.new_hash?.slice(0, 10) ?? "—"}</span> },
          ]} />
        </div>
      </Panel>
    </div>
  );
}
