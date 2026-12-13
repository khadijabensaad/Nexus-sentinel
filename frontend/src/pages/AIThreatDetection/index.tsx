import { BrainCircuit, FlaskConical, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { ScoreTimeline } from "@/components/charts/Charts";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, ErrorState, Field, Input, OriginBadge, PageHeader, Panel, PanelHeader, Tabs } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { clock, cn, dateTime } from "@/utils/format";

function Explanation({ items }: { items: { label: string; z: number; value: number; baseline_median: number; direction: string }[] }) {
  const max = Math.max(3, ...items.map((i) => Math.abs(i.z)));
  return (
    <div className="flex flex-col gap-1.5 min-w-[260px]">
      {items.map((e) => (
        <div key={e.label} className="text-2xs">
          <div className="flex justify-between gap-2"><span className="text-ink">{e.label}</span><span className="data text-muted">{e.value} vs {e.baseline_median} (z {e.z})</span></div>
          <div className="h-1.5 rounded-full bg-primary/10 mt-0.5 overflow-hidden"><div className="h-full rounded-full" style={{ width: `${(100 * Math.abs(e.z)) / max}%`, background: e.direction === "above" ? "rgb(var(--danger))" : "rgb(var(--secondary))" }} /></div>
        </div>
      ))}
    </div>
  );
}

function Metric({ label, value, hint }: { label: string; value: string | number | null | undefined; hint?: string }) {
  return (
    <div className="rounded-xl border hairline bg-raised/50 px-3 py-2.5" title={hint}>
      <p className="text-2xs text-muted">{label}</p>
      <p className="text-lg font-semibold text-ink tabular-nums">{value ?? "—"}</p>
    </div>
  );
}

const FIELDS = ["packets", "bytes", "connections", "syn", "ack", "dns_queries", "unique_dsts", "unique_dst_ports", "avg_duration_s"];

function ScoreTester() {
  const can = useAuth((s) => s.can("operate"));
  const [row, setRow] = useState<Record<string, string>>({ packets: "1500", bytes: "90000", connections: "900", syn: "900", ack: "10", dns_queries: "0", unique_dsts: "4", unique_dst_ports: "640", avg_duration_s: "0.01" });
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const score = async () => {
    try {
      const r = await api<any[]>("/ai/score", { method: "POST", json: { rows: [Object.fromEntries(Object.entries(row).map(([k, v]) => [k, Number(v)]))] } });
      setRes(r[0]); setErr(null);
    } catch (e: any) { setErr(e.message); }
  };
  return (
    <Panel>
      <PanelHeader title="Test the model" sub="Score a hand-written 60-second host window. The preset looks like a port scan." />
      <div className="px-5 pb-5">
        <div className="grid grid-cols-3 gap-2">
          {FIELDS.map((f) => <Field key={f} label={f.replace(/_/g, " ")}><Input value={row[f]} onChange={(e) => setRow({ ...row, [f]: e.target.value })} className="data h-8" /></Field>)}
        </div>
        <Button className="mt-3" size="sm" variant="primary" onClick={score} disabled={!can}><Play className="h-3.5 w-3.5" />Score window</Button>
        {err && <p className="text-xs text-danger mt-2">{err}</p>}
        {res && (
          <div className="mt-3 rounded-xl border hairline p-3">
            <p className={cn("text-sm font-medium", res.is_anomaly ? "text-danger" : "text-success")}>{res.is_anomaly ? "Anomalous" : "Normal"} · score {res.normalized}</p>
            <p className="text-2xs text-muted mb-2">Raw Isolation Forest score {res.score.toFixed(4)} · model {res.model_version}</p>
            <Explanation items={res.explanation} />
          </div>
        )}
      </div>
    </Panel>
  );
}

export default function AIThreatDetection() {
  const toast = useUI((s) => s.toast);
  const can = useAuth((s) => s.can("operate"));
  const isAdmin = useAuth((s) => s.can("configure"));
  const summary = useApi<any>("/ai/summary", { live: ["system"] });
  const models = useApi<any[]>("/ai/models", { live: ["system"] });
  const [only, setOnly] = useState<"anomalies" | "all">("anomalies");
  const preds = useApi<any[]>(`/ai/predictions?limit=300${only === "anomalies" ? "&anomalies_only=true" : ""}`, { live: ["traffic"] });
  const timeline = useApi<any[]>("/ai/predictions?limit=400", { poll: 60000 });
  const [training, setTraining] = useState(false);
  const [calibrate, setCalibrate] = useState(true);
  const m = summary.data?.active_model;
  useEffect(() => {
    if (!training) return;
    const t = setInterval(async () => {
      const s = await api<any>("/ai/models/training").catch(() => null);
      if (s && !s.running) {
        setTraining(false);
        s.error ? toast("error", `Training failed: ${s.error}`) : toast("success", "New model trained, evaluated and activated.");
        summary.reload(); models.reload();
      }
    }, 1500);
    return () => clearInterval(t);
  }, [training, toast, summary, models]);
  const train = async () => {
    try { await api(`/ai/models/train?calibrate=${calibrate}`, { method: "POST" }); setTraining(true); } catch (e: any) { toast("error", e.message); }
  };
  const activate = async (id: number) => {
    try { await api(`/ai/models/${id}/activate`, { method: "POST" }); toast("success", "Model activated."); summary.reload(); models.reload(); } catch (e: any) { toast("error", e.message); }
  };
  const tl = useMemo(() => [...(timeline.data ?? [])].reverse().map((p) => ({ t: clock(p.ts), score: p.score })), [timeline.data]);
  const cm = m?.metrics?.confusion_matrix;

  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="AI threat detection" sub="Isolation Forest anomaly detection on per-host 60-second traffic windows, with log-scaled, standardized features and per-feature explanations."
        actions={<>
          <OriginBadge origin={preds.data?.[0]?.origin} />
          <label className="flex items-center gap-1.5 text-xs text-muted" title="Add the last 24 h of this mode's traffic windows to the normal baseline (reduces false positives on roles the synthetic profiles lack)">
            <input type="checkbox" checked={calibrate} onChange={(e) => setCalibrate(e.target.checked)} className="accent-[rgb(var(--primary))]" />Calibrate on this network
          </label>
          <Button size="sm" variant="primary" onClick={train} loading={training} disabled={!can}><BrainCircuit className="h-3.5 w-3.5" />Train and evaluate</Button>
        </>} />
      <ErrorState error={summary.error} onRetry={summary.reload} />
      <div className="grid xl:grid-cols-[1.2fr_1fr] gap-3">
        <Panel>
          <PanelHeader title="Active model" sub={m ? `${m.version} · ${m.algorithm} · trained ${dateTime(m.created_at)}` : "No model trained yet"} />
          {m ? (
            <div className="px-5 pb-5 flex flex-col gap-4">
              <div className="grid grid-cols-3 md:grid-cols-6 gap-2">
                <Metric label="Precision" value={m.metrics.precision} hint="Of flagged windows, share that were truly anomalous" />
                <Metric label="Recall" value={m.metrics.recall} hint="Of anomalous windows, share that were flagged" />
                <Metric label="F1" value={m.metrics.f1} />
                <Metric label="ROC AUC" value={m.metrics.roc_auc} />
                <Metric label="PR AUC" value={m.metrics.pr_auc} />
                <Metric label="False positive rate" value={m.metrics.false_positive_rate} />
              </div>
              {m.metrics.observed_baseline && (
                <p className="text-xs text-ink/85 -mt-1">On this network's own held-out baseline ({m.metrics.observed_baseline.holdout_windows} windows), the false-positive rate is <span className="data text-ink">{(m.metrics.observed_baseline.false_positive_rate * 100).toFixed(1)}%</span>.</p>
              )}
              <div className="grid md:grid-cols-[180px_1fr] gap-4">
                <div>
                  <p className="text-xs text-muted mb-1.5">Confusion matrix (test split)</p>
                  <div className="grid grid-cols-2 gap-1 text-center text-xs">
                    <div className="rounded-lg bg-success/12 p-2"><p className="text-lg font-semibold">{cm.tn}</p><p className="text-2xs text-muted">true normal</p></div>
                    <div className="rounded-lg bg-warning/12 p-2"><p className="text-lg font-semibold">{cm.fp}</p><p className="text-2xs text-muted">false alarm</p></div>
                    <div className="rounded-lg bg-danger/12 p-2"><p className="text-lg font-semibold">{cm.fn}</p><p className="text-2xs text-muted">missed</p></div>
                    <div className="rounded-lg bg-primary/15 p-2"><p className="text-lg font-semibold">{cm.tp}</p><p className="text-2xs text-muted">detected</p></div>
                  </div>
                </div>
                <div>
                  <p className="text-xs text-muted mb-1.5">Detection rate by behaviour profile</p>
                  <div className="flex flex-col gap-1">
                    {Object.entries(m.metrics.per_profile ?? {}).map(([p, v]: any) => {
                      const attack = !["workstation", "server", "iot"].includes(p);
                      return (
                        <div key={p} className="flex items-center gap-2 text-2xs">
                          <span className={cn("w-24 truncate", attack ? "text-ink" : "text-muted")}>{p.replace("_", " ")}</span>
                          <div className="flex-1 h-1.5 rounded-full bg-primary/10 overflow-hidden"><div className="h-full rounded-full" style={{ width: `${v.flagged_rate * 100}%`, background: attack ? "rgb(var(--accent))" : "rgb(var(--warning))" }} /></div>
                          <span className="data w-12 text-right">{(v.flagged_rate * 100).toFixed(0)}%</span>
                        </div>
                      );
                    })}
                  </div>
                  <p className="text-2xs text-muted mt-1.5">Pink bars are attack profiles (higher is better); amber bars are normal profiles flagged by mistake (lower is better).</p>
                </div>
              </div>
              <div className="rounded-xl border border-warning/30 bg-warning/8 px-3 py-2.5 text-xs flex gap-2">
                <FlaskConical className="h-4 w-4 text-warning shrink-0 mt-0.5" />
                <p><span className="text-ink font-medium">Dataset: {m.dataset.name}</span> ({m.dataset.type}, {m.params.test_rows} test rows). {m.dataset.caveat ?? "Metrics computed on the stated dataset only."} Threshold: {m.params.threshold_rule}.
                  {m.dataset.calibration && <> Baseline calibration: {m.dataset.calibration.windows} windows from {m.dataset.calibration.source}.</>}</p>
              </div>
            </div>
          ) : <EmptyState icon={<BrainCircuit className="h-8 w-8" />} title="No active model" body="Train a model to start scoring traffic windows." action={<Button variant="primary" size="sm" onClick={train} disabled={!can}>Train model</Button>} />}
        </Panel>
        <div className="flex flex-col gap-3">
          <Panel>
            <PanelHeader title="Last 24 hours" />
            <div className="px-5 pb-4 grid grid-cols-3 gap-2">
              <Metric label="Windows scored" value={summary.data?.windows_scored_24h} />
              <Metric label="Anomalies" value={summary.data?.anomalies_24h} />
              <Metric label="Anomaly rate" value={summary.data?.anomaly_rate != null ? `${(summary.data.anomaly_rate * 100).toFixed(1)}%` : null} />
            </div>
            <div className="px-3 pb-3">{tl.length ? <ScoreTimeline data={tl} /> : <p className="text-xs text-muted text-center py-10">No scored windows yet.</p>}</div>
          </Panel>
          <Panel>
            <PanelHeader title="Model registry" />
            <ul className="px-4 pb-4 flex flex-col gap-1.5 max-h-[180px] overflow-auto scroll-thin">
              {models.data?.map((x) => (
                <li key={x.id} className="flex items-center gap-2 text-xs rounded-lg border hairline px-3 py-2">
                  <span className="data text-ink">{x.version}</span><span className="text-muted">F1 {x.metrics.f1}</span>
                  {x.is_active ? <span className="ml-auto text-success">active</span> : <Button size="sm" variant="ghost" className="ml-auto h-6" disabled={!isAdmin} onClick={() => activate(x.id)}>Activate</Button>}
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </div>
      <Panel>
        <PanelHeader title="Predictions" sub="Each row is one host window scored by the active model" actions={<Tabs value={only} onChange={setOnly} items={[{ value: "anomalies", label: "Anomalous" }, { value: "all", label: "All" }]} />} />
        <ErrorState error={preds.error} onRetry={preds.reload} />
        <div className="max-h-[520px] overflow-auto scroll-thin">
          <DataTable rows={preds.data ?? []} rowKey={(p) => p.id} empty={<EmptyState title="No predictions" body="Predictions appear once traffic windows are scored (every 60 s)." />}
            columns={[
              { key: "ts", header: "Detected", render: (p) => <span className="text-xs text-muted whitespace-nowrap">{dateTime(p.ts)}</span>, sortValue: (p) => p.ts },
              { key: "host", header: "Related asset", render: (p) => <span className="data">{p.host_ip}</span>, sortValue: (p) => p.host_ip },
              { key: "class", header: "Class", render: (p) => <span className={p.is_anomaly ? "text-danger text-xs" : "text-success text-xs"}>{p.is_anomaly ? "anomalous" : "normal"}</span> },
              { key: "score", header: "Score", render: (p) => <span className="data">{p.score.toFixed(2)}</span>, sortValue: (p) => p.score },
              { key: "why", header: "Most relevant features", render: (p) => <Explanation items={p.explanation} /> },
              { key: "model", header: "Model", render: (p) => <span className="data text-2xs text-muted">{p.model_version}</span> },
            ]} />
        </div>
      </Panel>
      <ScoreTester />
    </div>
  );
}
