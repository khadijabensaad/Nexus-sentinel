export type Origin = "demo" | "live";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type AssetStatus = "normal" | "suspicious" | "critical" | "unknown" | "offline";
export type DeviceType = "router" | "switch" | "firewall" | "server" | "computer" | "vm" | "iot" | "cloud" | "unknown";

export interface User {
  id: number; email: string; full_name: string; role: "admin" | "analyst" | "viewer";
  is_active: boolean; last_login: string | null; permissions: string[];
}

export interface ServiceInfo { port: number; protocol: string; state: string; name: string | null; product: string | null; version: string | null; banner?: string | null }

export interface Asset {
  id: number; ip: string; mac: string | null; hostname: string | null; label: string | null;
  device_type: DeviceType; vendor: string | null; os_guess: string | null; status: AssetStatus;
  risk_score: number; is_authorized: boolean; first_seen: string; last_seen: string; parent_id: number | null;
  origin: Origin; open_ports: number[]; services: ServiceInfo[]; alerts_24h?: number;
}

export interface Alert {
  id: number; ts: string; last_seen: string; module: string; event_type: string; severity: Severity; title: string;
  description: string; asset_id: number | null; src_ip: string | null; dst_ip: string | null; indicator: string | null;
  count: number; incident_id: number | null; acknowledged: boolean; origin: Origin; data: Record<string, unknown>;
}

export interface Incident {
  id: number; ref: string; title: string; severity: Severity; risk_score: number; status: string; origin: Origin;
  event_count: number; last_event_at: string; first_event_at: string; created_at: string; summary: string;
  assignee: string | null; modules: string[]; assets: { id: number; ip: string; label: string | null; device_type: string; status: string }[];
  recommended_actions?: string[];
  timeline?: { id: number; added_at: string; reason: string; stage: string; alert: Alert }[];
  notes?: { id: number; created_at: string; author: string; kind: string; body: string; evidence_ref: string | null }[];
}

export interface Finding { title: string; severity: Severity; detail?: string; remediation?: string; header?: string }

export interface Audit {
  id: number; kind: string; target: string; status: string; started_at: string; finished_at: string | null;
  score: number | null; grade: string | null; summary: string | null; origin: Origin; error: string | null;
  finding_count: number; severity_counts: Record<string, number>; findings?: Finding[]; details?: Record<string, any>;
  requested_by?: string | null;
}

export interface Topology {
  origin: Origin; generated_at: string; nodes: Asset[];
  links: { id: number; source: number; target: number; kind: string; bandwidth_mbps: number | null }[];
  empty_reason: string | null;
}

export interface WsMessage<T = any> { channel: string; type: string; origin: Origin; data: T; ts: string }
