import { Database, RotateCcw, UserPlus } from "lucide-react";
import { useState } from "react";
import { DataTable } from "@/components/tables/DataTable";
import { Dialog } from "@/components/ui/overlays";
import { Button, EmptyState, ErrorState, Field, Input, PageHeader, Panel, PanelHeader, Select } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { cn, dateTime, timeAgo } from "@/utils/format";

function Users() {
  const toast = useUI((s) => s.toast);
  const { data, error, reload } = useApi<any[]>("/auth/users");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", full_name: "", password: "", role: "analyst" });
  const create = async () => {
    try { await api("/auth/users", { method: "POST", json: form }); toast("success", "User created."); setOpen(false); setForm({ email: "", full_name: "", password: "", role: "analyst" }); reload(); }
    catch (e: any) { toast("error", e.message); }
  };
  const update = async (id: number, body: any) => {
    try { await api(`/auth/users/${id}`, { method: "PATCH", json: body }); toast("success", "User updated."); reload(); } catch (e: any) { toast("error", e.message); }
  };
  return (
    <Panel>
      <PanelHeader title="Users and roles" sub="Admin: full control. Analyst: run scans and audits, manage incidents. Viewer: read-only." actions={<Button size="sm" variant="primary" onClick={() => setOpen(true)}><UserPlus className="h-3.5 w-3.5" />Add user</Button>} />
      <ErrorState error={error} onRetry={reload} />
      <DataTable rows={data ?? []} rowKey={(u) => u.id} columns={[
        { key: "e", header: "Email", render: (u) => <span className="text-ink">{u.email}</span> },
        { key: "n", header: "Name", render: (u) => <span className="text-muted">{u.full_name || "—"}</span> },
        { key: "r", header: "Role", render: (u) => <Select value={u.role} onChange={(e) => update(u.id, { role: e.target.value })} className="h-8 w-32 text-xs">{["admin", "analyst", "viewer"].map((r) => <option key={r}>{r}</option>)}</Select> },
        { key: "a", header: "Active", render: (u) => <button onClick={() => update(u.id, { is_active: !u.is_active })} className={cn("text-xs", u.is_active ? "text-success" : "text-muted")}>{u.is_active ? "Active" : "Disabled"}</button> },
        { key: "l", header: "Last sign-in", render: (u) => <span className="text-xs text-muted">{timeAgo(u.last_login)}</span> },
      ]} />
      <Dialog open={open} onOpenChange={setOpen} title="Add user" description="Passwords need at least 10 characters.">
        <div className="flex flex-col gap-3">
          <Field label="Email"><Input value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></Field>
          <Field label="Full name"><Input value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></Field>
          <Field label="Password"><Input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></Field>
          <Field label="Role"><Select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{["admin", "analyst", "viewer"].map((r) => <option key={r}>{r}</option>)}</Select></Field>
          <Button variant="primary" onClick={create}>Create user</Button>
        </div>
      </Dialog>
    </Panel>
  );
}

export default function Settings() {
  const isAdmin = useAuth((s) => s.can("configure"));
  const canUsers = useAuth((s) => s.can("manage_users"));
  const { theme, toggleTheme, toast } = useUI();
  const status = useApi<any>("/system/status");
  const log = useApi<any[]>(isAdmin ? "/system/audit-log?limit=150" : null);
  const [reseeding, setReseeding] = useState(false);
  const s = status.data;
  const reseed = async () => {
    setReseeding(true);
    try { await api("/system/demo/reseed", { method: "POST" }); toast("success", "Demo data regenerated."); } catch (e: any) { toast("error", e.message); } finally { setReseeding(false); }
  };
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Settings" sub="Scope, environment, users and the audit trail." />
      <div className="grid xl:grid-cols-3 gap-3">
        <Panel>
          <PanelHeader title="Authorized scope" sub="Set in the backend .env. Active modules refuse every target outside these lists." />
          <div className="px-5 pb-5 text-xs flex flex-col gap-3">
            <div><p className="text-muted mb-1">SCAN_ALLOWLIST</p><p className="data text-ink">{s?.scope.scan_allowlist.join(", ")}</p></div>
            <div><p className="text-muted mb-1">LAB_ALLOWLIST (firewall mapper)</p><p className="data text-ink">{s?.scope.lab_allowlist.join(", ")}</p></div>
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="Environment" />
          <div className="px-5 pb-5 text-xs grid grid-cols-[130px_1fr] gap-y-1.5">
            <span className="text-muted">Mode</span><span className="capitalize">{s?.mode}</span>
            <span className="text-muted">Database</span><span>{s?.database}</span>
            <span className="text-muted">Platform</span><span>{s?.capabilities.platform}</span>
            <span className="text-muted">Raw-socket privileges</span><span className={s?.capabilities.privileged ? "text-success" : "text-warning"}>{s?.capabilities.privileged ? "yes" : "no"}</span>
            <span className="text-muted">Scapy</span><span>{s?.capabilities.scapy ? "installed" : "missing"}</span>
            <span className="text-muted">Live connections</span><span>{s?.websocket_clients}</span>
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="Preferences" />
          <div className="px-5 pb-5 flex flex-col gap-3">
            <div className="flex items-center justify-between text-sm"><span>Theme</span><Button size="sm" onClick={toggleTheme}>{theme === "dark" ? "Dark" : "Light"}: switch</Button></div>
            {isAdmin && <div className="flex items-center justify-between text-sm"><span>Demo dataset</span><Button size="sm" onClick={reseed} loading={reseeding}><RotateCcw className="h-3.5 w-3.5" />Regenerate</Button></div>}
          </div>
        </Panel>
      </div>
      {canUsers && <Users />}
      {isAdmin && (
        <Panel>
          <PanelHeader title="Audit log" sub="Every sign-in, scan, audit, mode change and configuration change." />
          <div className="max-h-[420px] overflow-auto scroll-thin">
            <DataTable dense rows={log.data ?? []} rowKey={(r) => r.id} empty={<EmptyState icon={<Database className="h-8 w-8" />} title="No entries" />} columns={[
              { key: "ts", header: "Time", render: (r) => <span className="text-xs text-muted whitespace-nowrap">{dateTime(r.ts)}</span> },
              { key: "u", header: "User", render: (r) => <span className="text-xs">{r.user}</span> },
              { key: "a", header: "Action", render: (r) => <span className={cn("data text-xs", r.action.endsWith("refused") ? "text-danger" : "text-primary")}>{r.action}</span> },
              { key: "r", header: "Resource", render: (r) => <span className="data text-xs text-muted break-all">{r.resource}</span> },
              { key: "d", header: "Details", render: (r) => <span className="data text-2xs text-muted break-all">{Object.keys(r.details ?? {}).length ? JSON.stringify(r.details) : ""}</span> },
            ]} />
          </div>
          <ErrorState error={log.error} />
        </Panel>
      )}
    </div>
  );
}
