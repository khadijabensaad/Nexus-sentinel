/** Incident response phases derived from real incident data (status-change notes + timestamps). */

export type PhaseKey = "detection" | "analysis" | "containment" | "resolution";
export interface Phase { key: PhaseKey; label: string; at: string | null; done: boolean; current: boolean }

interface IncidentLike {
  status: string;
  first_event_at: string;
  resolved_at?: string | null;
  notes?: { kind: string; body: string; created_at: string }[];
}

const ORDER: { key: PhaseKey; label: string; statuses: string[] }[] = [
  { key: "detection", label: "Detection", statuses: ["open"] },
  { key: "analysis", label: "Analysis", statuses: ["investigating"] },
  { key: "containment", label: "Containment", statuses: ["contained"] },
  { key: "resolution", label: "Resolution", statuses: ["resolved", "false_positive"] },
];

function stageIndex(status: string): number {
  const i = ORDER.findIndex((o) => o.statuses.includes(status));
  return i === -1 ? 0 : i;
}

export function incidentPhases(inc: IncidentLike): Phase[] {
  const reached: Partial<Record<PhaseKey, string>> = { detection: inc.first_event_at };
  for (const n of [...(inc.notes ?? [])].sort((a, b) => a.created_at.localeCompare(b.created_at))) {
    if (n.kind !== "status") continue;
    const m = /to (\w+)\.?$/.exec(n.body.trim());
    if (!m) continue;
    const k = ORDER[stageIndex(m[1])].key;
    if (!reached[k]) reached[k] = n.created_at;
  }
  if (inc.resolved_at && !reached.resolution) reached.resolution = inc.resolved_at;
  const cur = stageIndex(inc.status);
  return ORDER.map((o, i) => ({
    key: o.key, label: o.label,
    at: i <= cur ? reached[o.key] ?? null : null,
    done: i < cur || (i === cur && o.key === "resolution"),
    current: i === cur && o.key !== "resolution",
  }));
}

/** Minutes between two ISO timestamps (null when either is missing). */
export function minutesBetween(a: string | null | undefined, b: string | null | undefined): number | null {
  if (!a || !b) return null;
  const p = (s: string) => new Date(s.endsWith("Z") || s.includes("+") ? s : s + "Z").getTime();
  return Math.max(0, Math.round((p(b) - p(a)) / 60000));
}

/** Composite system health: device availability (60 %) and module readiness (40 %). */
export function systemHealth(availabilityPct: number | null | undefined, modules: Record<string, { state: string }> | undefined): number | null {
  if (availabilityPct == null || !modules) return null;
  const vals = Object.values(modules);
  if (!vals.length) return null;
  const ready = vals.filter((m) => ["ready", "running"].includes(m.state)).length / vals.length;
  return Math.round(0.6 * availabilityPct + 0.4 * ready * 100);
}
