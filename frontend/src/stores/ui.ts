import { create } from "zustand";
import type { Origin } from "@/types";

type Theme = "dark" | "light";

function applyTheme(t: Theme) {
  const root = document.documentElement;
  root.classList.add("theme-transition");
  root.classList.toggle("dark", t === "dark");
  window.setTimeout(() => root.classList.remove("theme-transition"), 320);
}

interface Toast { id: number; tone: "success" | "error" | "info"; text: string }

interface UIState {
  theme: Theme;
  toggleTheme: () => void;
  sidebarCollapsed: boolean;
  toggleSidebar: () => void;
  mode: Origin | null;
  setMode: (m: Origin) => void;
  assistantOpen: boolean;
  setAssistant: (open: boolean) => void;
  searchOpen: boolean;
  setSearch: (open: boolean) => void;
  toasts: Toast[];
  toast: (tone: Toast["tone"], text: string) => void;
  dismiss: (id: number) => void;
}

const initialTheme: Theme = (() => {
  try {
    return (localStorage.getItem("nexus-theme") as Theme) ?? "dark";
  } catch {
    return "dark";
  }
})();

export const useUI = create<UIState>((set, get) => ({
  theme: initialTheme,
  toggleTheme: () => {
    const next: Theme = get().theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("nexus-theme", next); } catch { /* storage unavailable */ }
    applyTheme(next);
    set({ theme: next });
  },
  sidebarCollapsed: (() => { try { return localStorage.getItem("nexus-sidebar") === "1"; } catch { return false; } })(),
  toggleSidebar: () => {
    const v = !get().sidebarCollapsed;
    try { localStorage.setItem("nexus-sidebar", v ? "1" : "0"); } catch { /* ignore */ }
    set({ sidebarCollapsed: v });
  },
  mode: null,
  setMode: (m) => set({ mode: m }),
  assistantOpen: false,
  setAssistant: (open) => set({ assistantOpen: open }),
  searchOpen: false,
  setSearch: (open) => set({ searchOpen: open }),
  toasts: [],
  toast: (tone, text) => {
    const id = Date.now() + Math.random();
    set({ toasts: [...get().toasts, { id, tone, text }] });
    window.setTimeout(() => get().dismiss(id), tone === "error" ? 7000 : 4000);
  },
  dismiss: (id) => set({ toasts: get().toasts.filter((t) => t.id !== id) }),
}));
