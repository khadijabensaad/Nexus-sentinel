import { create } from "zustand";
import type { User } from "@/types";

interface AuthState {
  token: string | null;
  user: User | null;
  notice: string | null;
  setSession: (token: string, user: User) => void;
  logout: (notice?: string) => void;
  can: (perm: string) => boolean;
}

const saved = (() => {
  try {
    return JSON.parse(sessionStorage.getItem("nexus-session") ?? "null");
  } catch {
    return null;
  }
})();

export const useAuth = create<AuthState>((set, get) => ({
  token: saved?.token ?? null,
  user: saved?.user ?? null,
  notice: null,
  setSession: (token, user) => {
    sessionStorage.setItem("nexus-session", JSON.stringify({ token, user }));
    set({ token, user, notice: null });
  },
  logout: (notice) => {
    sessionStorage.removeItem("nexus-session");
    set({ token: null, user: null, notice: notice ?? null });
  },
  can: (perm) => !!get().user?.permissions.includes(perm),
}));
