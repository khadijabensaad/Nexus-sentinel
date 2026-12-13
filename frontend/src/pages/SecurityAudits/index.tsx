import { Download, FileDown, Play, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DemoNotice } from "@/components/dashboard/ModeNotice";
import { DataTable } from "@/components/tables/DataTable";
import { Drawer } from "@/components/ui/overlays";
import { Button, EmptyState, ErrorState, Field, Input, OriginBadge, PageHeader, Panel, PanelHeader, ScoreRing, Select, SeverityBadge, Skeleton, Textarea } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api, download } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import type { Audit } from "@/types";
import { dateTime, SEV_ORDER } from "@/utils/format";

const KINDS = {
  headers: { label: "HTTP security headers", target: "http://192.168.56.10/", hint: "Full URL of an authorized web application." },
  tls: { label: "SSL/TLS certificate", target: "192.168.56.10:443", hint: "host:port — certificate, expiry, protocols and key strength." },
  dir_enum: { label: "Sensitive path exposure (safe mode)", target: "http://192.168.56.10/", hint: "≤ 60 curated paths, rate-limited, no recursion." },
  password_policy: { label: "SSH password robustness (offline simulation)", target: "lab accounts", hint: "No login attempts are made. Passwords are evaluated in memory and never stored." },
  firewall: { label: "Firewall filtering (isolated lab)", target: "192.168.56.20", hint: "Target must be in LAB_ALLOWLIST. Raw probes need admin rights; otherwise a TCP reachability matrix is used." },
} as const;
type Kind = keyof typeof KINDS;

function NewAudit({ onDone }: { onDone: () => void }) {
  const { mode, toast } = useUI();
  const can = useAuth((s) => s.can("operate"));
  const [kind, setKind] = useState<Kind>("headers");
  const [target, setTarget] = useState("");
  const [accounts, setAccounts] = useState("svc-backup:Summer2026!\nadmin.ops:correct-horse-battery-staple-91");
  const [sshd, setSshd] = useState("PasswordAuthentication yes\nPermitRootLogin prohibit-password\nMaxAuthTries 6");
  const [lockout, setLockout] = useState("5");
  const [fwPorts, setFwPorts] = useState("22,23,80,443,445,3389,8080");
  const [busy, setBusy] = useState(false);
  const run = async () => {
    const params: Record<string, unknown> = {};
    if (kind === "password_policy") {
      params.accounts = accounts.split("\n").filter((l) => l.includes(":")).map((l) => { const i = l.indexOf(":"); return { username: l.slice(0, i).trim(), password: l.slice(i + 1) }; });
      params.sshd_config = sshd;
      params.lockout_threshold = lockout ? Number(lockout) : null;
    }
    if (kind === "firewall") params.ports = fwPorts.split(",").map((p) => Number(p.trim())).filter(Boolean);
    setBusy(true);
    try {
      await api("/audits", { method: "POST", json: { kind, target: target || (kind === "password_policy" ? "lab accounts" : ""), params } });
      toast("info", "Audit started. It appears in the list below and updates when finished.");
      onDone();
    } catch (e: any) {
      toast("error", e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel>
      <PanelHeader title="New audit" sub="Restricted to explicitly authorized systems." />
      <div className="px-5 pb-5 flex flex-col gap-3">
        <DemoNotice action="Auditing" />
        <div className="grid md:grid-cols-[280px_1fr_auto] gap-3 items-end">
          <Field label="Audit type"><Select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>{Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</Select></Field>
          <Field label="Target" hint={KINDS[kind].hint}><Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={KINDS[kind].target} className="data" /></Field>
          <Button variant="primary" onClick={run} loading={busy} disabled={mode !== "live" || !can || (kind !== "password_policy" && !target)}><Play className="h-4 w-4" />Run audit</Button>
        </div>
        {kind === "password_policy" && (
          <div className="grid md:grid-cols-[1fr_1fr_140px] gap-3">
            <Field label="Lab accounts (username:password per line)"><Textarea rows={4} value={accounts} onChange={(e) => setAccounts(e.target.value)} /></Field>
            <Field label="sshd_config (optional)"><Textarea rows={4} value={sshd} onChange={(e) => setSshd(e.target.value)} /></Field>
            <Field label="Lockout after" hint="Attempts; empty = none"><Input value={lockout} onChange={(e) => setLockout(e.target.value)} /></Field>
          </div>
        )}
        {kind === "firewall" && <Field label="Ports to assess (max 32)"><Input value={fwPorts} onChange={(e) => setFwPorts(e.target.value)} className="data" /></Field>}
      </div>
    </Panel>
  );
}

function Details({ a }: { a: Audit }) {
  const d = a.details ?? {};
  if (a.kind === "tls" && d.certificate) {
    const c = d.certificate;
    return (
      <div className="flex flex-col gap-3 text-xs">
        <dl className="grid grid-cols-[110px_1fr] gap-y-1">
          <dt className="text-muted">Subject</dt><dd>{c.subject}</dd><dt className="text-muted">Issuer</dt><dd>{c.issuer}</dd>
          <dt className="text-muted">Valid until</dt><dd>{dateTime(c.not_after)} <span className={c.days_left <= 30 ? "text-danger" : "text-muted"}>({c.days_left} days)</span></dd>
          <dt className="text-muted">Key</dt><dd>{c.key}</dd><dt className="text-muted">Signature</dt><dd>{c.signature_hash}</dd>
          <dt className="text-muted">SANs</dt><dd className="data break-all">{c.sans.join(", ") || "—"}</dd>
          <dt className="text-muted">Negotiated</dt><dd>{d.negotiated} · <span className="data">{d.cipher}</span></dd>
        </dl>
        <div className="flex flex-wrap gap-2">{Object.entries(d.protocols ?? {}).map(([p, v]) => (
          <span key={p} className={`rounded-md border px-2 py-1 ${v === true ? (p.endsWith("1.0") || p.endsWith("1.1") ? "border-danger/40 text-danger" : "border-success/40 text-success") : "hairline text-muted"}`}>{p}: {v === null ? "not testable" : v ? "accepted" : "refused"}</span>))}</div>
      </div>
    );
  }
  if (a.kind === "headers") return (
    <div className="text-xs"><p className="text-muted mb-1">Security headers present</p><p className="data">{(d.present ?? []).join(", ") || "none"}</p>
      {d.status_code && <p className="text-muted mt-2">HTTP {d.status_code}{d.redirect ? ` → ${d.redirect}` : ""}</p>}</div>
  );
  if (a.kind === "password_policy") return (
    <div className="text-xs flex flex-col gap-1.5">
      <p className="text-muted">{d.mode}</p>
      {(d.accounts ?? []).map((x: any) => (
        <div key={x.username} className="rounded-lg border hairline p-2 flex flex-wrap gap-x-4 gap-y-1">
          <span className="text-ink font-medium">{x.username}</span>
          <span className={x.verdict === "weak" ? "text-danger" : x.verdict === "fair" ? "text-warning" : "text-success"}>{x.verdict}</span>
          <span className="text-muted">{x.entropy_bits} bits</span><span className="text-muted">without lockout: {x.time_without_lockout}</span>
          {x.issues.length > 0 && <span className="text-muted w-full">{x.issues.join("; ")}</span>}
        </div>))}
    </div>
  );
  if (a.kind === "dir_enum") return (
    <div className="text-xs"><p className="text-muted mb-1">{d.requests} requests at ≤ {d.rate_limit_rps} req/s</p>
      <div className="max-h-48 overflow-auto scroll-thin data">{(d.results ?? []).filter((r: any) => r.status && r.status !== 404).map((r: any) => <div key={r.path}>{r.status} /{r.path}</div>)}</div></div>
  );
  if (a.kind === "firewall") return (
    <div className="text-xs"><p className="text-muted mb-1">Mode: {d.mode}</p>{(d.rows ?? []).map((r: any) => <div key={r.port} className="flex gap-3"><span className="data w-12">{r.port}</span><span>{r.verdict}</span></div>)}</div>
  );
  return null;
}

function AuditDrawer({ id, onClose }: { id: number; onClose: () => void }) {
  const { data: a, error, loading } = useApi<Audit>(`/audits/${id}`, { live: ["audits"] });
  const findings = [...(a?.findings ?? [])].sort((x, y) => SEV_ORDER.indexOf(x.severity) - SEV_ORDER.indexOf(y.severity));
  return (
    <Drawer open onClose={onClose} title={a ? `Audit #${a.id} — ${a.kind.replace("_", " ")}` : "Audit"} width={560}>
      {loading && <div className="p-5"><Skeleton className="h-40" /></div>}
      <ErrorState error={error} />
      {a && (
        <div className="p-5 flex flex-col gap-5">
          <div className="flex items-center gap-4">
            <ScoreRing value={a.score} size={72} />
            <div className="min-w-0">
              <p className="text-sm text-ink break-all">{a.target}</p>
              <p className="text-xs text-muted">Grade {a.grade ?? "—"} · {a.status} · started {dateTime(a.started_at)}{a.finished_at ? ` · finished ${dateTime(a.finished_at)}` : ""}</p>
              <OriginBadge origin={a.origin} className="mt-1" />
            </div>
          </div>
          {a.error && <ErrorState error={{ message: a.error }} compact />}
          {a.summary && <p className="text-sm text-ink/90">{a.summary}</p>}
          <div className="flex flex-col gap-2">
            <p className="text-xs text-muted">Findings</p>
            {findings.map((f, i) => (
              <div key={i} className="rounded-xl border hairline p-3">
                <div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><span className="text-sm text-ink">{f.title}</span></div>
                {f.detail && <p className="text-xs text-muted mt-1.5">{f.detail}</p>}
                {f.remediation && <p className="text-xs text-ink/85 mt-1.5"><span className="text-success">Fix:</span> {f.remediation}</p>}
              </div>
            ))}
            {a.status === "completed" && !findings.length && <p className="text-sm text-success">No findings.</p>}
          </div>
          <div><p className="text-xs text-muted mb-2">Technical details</p><Details a={a} /></div>
        </div>
      )}
    </Drawer>
  );
}

export default function SecurityAudits() {
  const [params, setParams] = useSearchParams();
  const { data, error, loading, reload } = useApi<Audit[]>("/audits", { live: ["audits"] });
  const toast = useUI((s) => s.toast);
  const [pdfBusy, setPdfBusy] = useState(false);
  const focus = params.get("focus") ? Number(params.get("focus")) : null;
  useEffect(() => { if (data?.some((a) => a.status === "running")) { const t = setTimeout(reload, 3000); return () => clearTimeout(t); } }, [data, reload]);
  const pdf = async () => {
    setPdfBusy(true);
    try {
      const r = await api<{ id: number }>("/reports", { method: "POST", json: { kind: "audits", format: "pdf" } });
      await download(`/reports/${r.id}/download`, "audit-report.pdf");
      toast("success", "Audit report generated.");
    } catch (e: any) { toast("error", e.message); } finally { setPdfBusy(false); }
  };
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Security audits" sub="HTTP headers, TLS certificates, safe path exposure, offline password robustness and lab firewall assessment. Each audit produces a score, findings and remediation."
        actions={<>
          <Button size="sm" onClick={() => download("/exports/audits.csv", "audits.csv").catch((e) => toast("error", e.message))}><Download className="h-3.5 w-3.5" />CSV</Button>
          <Button size="sm" onClick={pdf} loading={pdfBusy}><FileDown className="h-3.5 w-3.5" />PDF report</Button>
        </>} />
      <NewAudit onDone={reload} />
      <Panel>
        <PanelHeader title="Audit history" />
        <ErrorState error={error} onRetry={reload} />
        {loading && !data ? <div className="p-4"><Skeleton className="h-40" /></div> : (
          <DataTable rows={data ?? []} rowKey={(a) => a.id} onRowClick={(a) => setParams({ focus: String(a.id) })} selectedKey={focus}
            empty={<EmptyState icon={<ShieldCheck className="h-8 w-8" />} title="No audits yet" body="Run an audit against an authorized target in Live Mode." />}
            columns={[
              { key: "score", header: "Score", render: (a) => <ScoreRing value={a.score} size={40} />, sortValue: (a) => a.score ?? -1 },
              { key: "kind", header: "Type", render: (a) => <span className="text-ink">{KINDS[a.kind as Kind]?.label ?? a.kind}</span>, sortValue: (a) => a.kind },
              { key: "target", header: "Target", render: (a) => <span className="data text-muted break-all">{a.target}</span> },
              { key: "findings", header: "Findings", render: (a) => (
                <span className="flex flex-wrap gap-1">{SEV_ORDER.filter((s) => a.severity_counts[s]).map((s) => <SeverityBadge key={s} severity={s}>{a.severity_counts[s]} {s}</SeverityBadge>)}
                  {!a.finding_count && a.status === "completed" && <span className="text-xs text-success">none</span>}</span>), sortValue: (a) => a.finding_count },
              { key: "status", header: "Status", render: (a) => <span className={a.status === "failed" ? "text-danger text-xs" : a.status === "running" ? "text-warning text-xs animate-pulse" : "text-xs text-success"}>{a.status}</span> },
              { key: "started", header: "Started", render: (a) => <span className="text-xs text-muted">{dateTime(a.started_at)}</span>, sortValue: (a) => a.started_at },
            ]} />
        )}
      </Panel>
      {focus != null && <AuditDrawer id={focus} onClose={() => setParams({})} />}
    </div>
  );
}
