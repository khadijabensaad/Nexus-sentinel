import { create } from "zustand";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import type { WsMessage } from "@/types";

type Listener = (m: WsMessage) => void;

interface LiveState {
  connected: boolean;
  /** last traffic sample per origin — demo and live streams are never mixed */
  lastSample: Partial<Record<"demo" | "live", { pps: number; bps: number; protocols: Record<string, number>; ts: string }>>;
  version: Record<string, number>; // bumps per channel — pages refetch on change
  setConnected: (v: boolean) => void;
}

export const useLive = create<LiveState>((set) => ({
  connected: false,
  lastSample: {},
  version: {},
  setConnected: (v) => set({ connected: v }),
}));

const listeners = new Set<Listener>();
let socket: WebSocket | null = null;
let retry = 0;
let timer: number | undefined;
let wanted = false;

export function onMessage(fn: Listener) {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}

function handle(m: WsMessage) {
  const st = useLive.getState();
  if (m.channel === "traffic" && m.type === "sample") useLive.setState({ lastSample: { ...st.lastSample, [m.origin]: m.data } });
  if (m.type !== "progress") {
    useLive.setState({ version: { ...st.version, [m.channel]: (st.version[m.channel] ?? 0) + 1 } });
  }
  listeners.forEach((l) => l(m));
}

export function connectWS() {
  wanted = true;
  const token = useAuth.getState().token;
  if (!token || socket) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  socket = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
  let opened = false;
  socket.onopen = () => {
    opened = true;
    retry = 0;
    useLive.getState().setConnected(true);
  };
  socket.onmessage = (e) => {
    try {
      handle(JSON.parse(e.data));
    } catch { /* ignore malformed */ }
  };
  socket.onclose = () => {
    socket = null;
    useLive.getState().setConnected(false);
    if (!opened) {
      // Handshake refused (usually an expired token or a backend restarted with a new JWT_SECRET):
      // check the session over REST — a 401 there signs the user out instead of retrying forever.
      api("/auth/me").catch(() => null);
    }
    if (wanted && useAuth.getState().token) {
      retry = Math.min(retry + 1, 6);
      timer = window.setTimeout(connectWS, 500 * 2 ** retry);
    }
  };
}

export function disconnectWS() {
  wanted = false;
  window.clearTimeout(timer);
  socket?.close();
  socket = null;
}

// In development, Vite hot-reloads this module when files change: close the old socket first,
// otherwise every edit leaves one more open connection behind.
if (import.meta.hot) {
  import.meta.hot.dispose(() => disconnectWS());
}
