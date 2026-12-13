/** Pure helpers for the 3D network scene (unit-tested, no Three.js dependency). */

export type Quality = "high" | "low";

/** Height of a risk tower: a floor so zero-risk assets stay visible, then linear in risk. */
export function towerHeight(risk: number): number {
  const r = Math.max(0, Math.min(100, Number.isFinite(risk) ? risk : 0));
  return 0.35 + (r / 100) * 5.2;
}

/** Camera distance that frames a scene of the given radius for the viewport aspect ratio. */
export function fitDistance(radius: number, aspect: number, zoom = 1): number {
  const a = Math.max(0.3, aspect || 1);
  const fit = a < 1.2 ? 3.5 : a < 1.7 ? 2.95 : 2.6;
  return (Math.max(radius, 4) + 2.5) * fit * zoom;
}

/** Number of flow particles per link: busier / highlighted links carry more traffic. */
export function particlesPerLink(quality: Quality, opts: { active?: boolean; alarming?: boolean; bandwidth?: number | null }): number {
  if (quality === "low") return opts.active || opts.alarming ? 2 : 1;
  const base = (opts.bandwidth ?? 1000) >= 10000 ? 4 : 3;
  return base + (opts.active ? 2 : 0) + (opts.alarming ? 2 : 0);
}

/** Status token used for colors; unknown and offline share the muted color. */
export function statusToken(status: string): "danger" | "warning" | "success" | "muted" {
  return status === "critical" ? "danger" : status === "suspicious" ? "warning" : status === "normal" ? "success" : "muted";
}

/** Short label shown on floating risk tags. */
export function riskTag(status: string, risk: number): string {
  const s = status === "critical" ? "Critical" : status === "suspicious" ? "Warning" : status === "normal" ? "Secure" : "Unknown";
  return `${s} · ${Math.round(risk)}`;
}
