import { motion } from "framer-motion";
import { Moon, Sun } from "lucide-react";
import { useState } from "react";
import { Navigate } from "react-router-dom";
import { Logo } from "@/components/layout/Sidebar";
import { Button, Field, Input } from "@/components/ui/primitives";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import type { User } from "@/types";

export default function Login() {
  const { token, setSession, notice } = useAuth();
  const { theme, toggleTheme } = useUI();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(notice);
  const [busy, setBusy] = useState(false);
  if (token) return <Navigate to="/" replace />;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ access_token: string; user: User }>("/auth/login", { method: "POST", json: { email, password } });
      setSession(r.access_token, r.user);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="min-h-screen grid lg:grid-cols-[1.1fr_1fr]">
      <div className="relative hidden lg:flex flex-col justify-between p-12 overflow-hidden">
        <svg className="absolute inset-0 h-full w-full opacity-60" aria-hidden>
          <defs><radialGradient id="glow" cx="40%" cy="50%" r="60%"><stop offset="0" stopColor="rgb(var(--primary))" stopOpacity="0.28" /><stop offset="1" stopColor="rgb(var(--primary))" stopOpacity="0" /></radialGradient></defs>
          <rect width="100%" height="100%" fill="url(#glow)" />
          {Array.from({ length: 5 }).map((_, i) => <circle key={i} cx="40%" cy="52%" r={70 + i * 70} fill="none" stroke="rgb(var(--primary))" strokeOpacity={0.18 - i * 0.025} strokeDasharray="3 7" />)}
          {Array.from({ length: 14 }).map((_, i) => {
            const a = (i / 14) * Math.PI * 2, r = 140 + (i % 3) * 70;
            return <circle key={`n${i}`} cx={`calc(40% + ${Math.cos(a) * r}px)`} cy={`calc(52% + ${Math.sin(a) * r}px)`} r={i % 5 === 0 ? 5 : 3}
              fill={i % 5 === 0 ? "rgb(var(--accent))" : "rgb(var(--secondary))"} />;
          })}
        </svg>
        <div className="relative"><Logo /></div>
        <div className="relative max-w-[30ch]">
          <p className="text-3xl font-semibold leading-tight text-ink">See your network. Understand threats. Stay protected.</p>
          <p className="text-sm text-muted mt-4 max-w-[46ch]">Discovery, audits, traffic intelligence, anomaly detection and incident correlation, restricted to the networks you are authorized to test.</p>
        </div>
        <p className="relative text-2xs text-muted">Defensive use only · every action is written to the audit log</p>
      </div>
      <div className="flex items-center justify-center p-6">
        <motion.form initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} onSubmit={submit} className="panel w-full max-w-sm p-7 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div className="lg:hidden"><Logo /></div>
            <h1 className="text-xl font-semibold text-ink hidden lg:block">Sign in</h1>
            <button type="button" onClick={toggleTheme} className="text-muted hover:text-ink p-1" aria-label="Toggle theme">{theme === "dark" ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}</button>
          </div>
          <Field label="Email"><Input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@nexus.local" /></Field>
          <Field label="Password"><Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
          {error && <p role="alert" className="text-xs text-danger">{error}</p>}
          <Button type="submit" variant="primary" loading={busy}>Sign in</Button>
          <p className="text-2xs text-muted">The first administrator account comes from ADMIN_EMAIL and ADMIN_PASSWORD in the backend .env file.</p>
        </motion.form>
      </div>
    </div>
  );
}
