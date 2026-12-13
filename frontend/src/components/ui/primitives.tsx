import { cva, type VariantProps } from "class-variance-authority";
import { AlertTriangle, Loader2, RefreshCw } from "lucide-react";
import { forwardRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import type { AssetStatus, Origin, Severity } from "@/types";
import { cn } from "@/utils/format";

/* ------------------------------------------------------------------ Button */
const button = cva(
  "inline-flex items-center justify-center gap-2 rounded-xl font-medium transition-colors disabled:opacity-50 disabled:pointer-events-none whitespace-nowrap select-none",
  {
    variants: {
      variant: {
        primary: "bg-primary text-white hover:bg-primary/90 shadow-glow",
        secondary: "bg-raised text-ink hover:bg-primary/10 border hairline",
        ghost: "text-muted hover:text-ink hover:bg-primary/10",
        danger: "bg-danger/15 text-danger hover:bg-danger/25 border border-danger/30",
      },
      size: { sm: "h-8 px-3 text-xs", md: "h-9 px-4 text-sm", icon: "h-9 w-9", iconSm: "h-8 w-8" },
    },
    defaultVariants: { variant: "secondary", size: "md" },
  },
);

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof button> {
  loading?: boolean;
}
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, loading, children, disabled, ...p }, ref) => (
  <button ref={ref} className={cn(button({ variant, size }), className)} disabled={disabled || loading} {...p}>
    {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
    {children}
  </button>
));
Button.displayName = "Button";

/* ------------------------------------------------------------------ Inputs */
const field = "h-9 w-full rounded-xl bg-raised/70 border hairline px-3 text-sm text-ink placeholder:text-muted/70 focus:outline-none focus:ring-2 focus:ring-secondary/50";
export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => (
  <input ref={ref} className={cn(field, className)} {...p} />
));
Input.displayName = "Input";
export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(({ className, ...p }, ref) => (
  <textarea ref={ref} className={cn(field, "h-auto py-2 data", className)} {...p} />
));
Textarea.displayName = "Textarea";
export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(({ className, children, ...p }, ref) => (
  <select ref={ref} className={cn(field, "pr-8 appearance-none", className)}
    style={{ backgroundImage: "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 12 12'%3E%3Cpath d='M3 4.5 6 7.5 9 4.5' stroke='%23928fb0' fill='none' stroke-width='1.5'/%3E%3C/svg%3E\")",
      backgroundSize: "12px", backgroundRepeat: "no-repeat", backgroundPosition: "right 10px center" }} {...p}>
    {children}
  </select>
));
Select.displayName = "Select";

export function Field({ label, hint, children, className }: { label: string; hint?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <label className={cn("flex flex-col gap-1.5", className)}>
      <span className="text-xs text-muted">{label}</span>
      {children}
      {hint && <span className="text-2xs text-muted/80">{hint}</span>}
    </label>
  );
}

/* ------------------------------------------------------------------ Panels */
export function Panel({ className, children, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <section className={cn("panel", className)} {...p}>{children}</section>;
}

export function PanelHeader({ title, sub, actions, className }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <header className={cn("flex items-start justify-between gap-3 px-5 pt-4 pb-3", className)}>
      <div className="min-w-0">
        <h2 className="text-base font-medium text-ink">{title}</h2>
        {sub && <p className="text-xs text-muted mt-0.5">{sub}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </header>
  );
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-ink">{title}</h1>
        {sub && <p className="text-sm text-muted mt-1 max-w-[72ch]">{sub}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/* ------------------------------------------------------------------ Badges */
const SEV: Record<Severity, string> = {
  critical: "bg-danger/20 text-danger border-danger/40",
  high: "bg-danger/10 text-danger border-danger/25",
  medium: "bg-warning/12 text-warning border-warning/30",
  low: "bg-secondary/12 text-secondary border-secondary/30",
  info: "bg-muted/10 text-muted border-muted/25",
};
export function SeverityBadge({ severity, className, children }: { severity: Severity | string; className?: string; children?: ReactNode }) {
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-2xs font-medium capitalize", SEV[severity as Severity] ?? SEV.info, className)}>
      {children ?? severity}
    </span>
  );
}

export const STATUS_COLOR: Record<AssetStatus, string> = {
  normal: "rgb(var(--success))", suspicious: "rgb(var(--warning))", critical: "rgb(var(--danger))",
  unknown: "rgb(var(--muted))", offline: "rgb(var(--muted))",
};
export function StatusDot({ status, pulse }: { status: AssetStatus | string; pulse?: boolean }) {
  const c = STATUS_COLOR[status as AssetStatus] ?? STATUS_COLOR.unknown;
  return (
    <span className="relative inline-flex h-2.5 w-2.5 shrink-0" aria-hidden>
      {pulse && <span className="absolute inset-0 rounded-full animate-ping opacity-60" style={{ background: c }} />}
      <span className="relative h-2.5 w-2.5 rounded-full" style={{ background: c, boxShadow: `0 0 8px ${c}` }} />
    </span>
  );
}
export function StatusBadge({ status }: { status: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs capitalize text-ink">
      <StatusDot status={status} />
      {status}
    </span>
  );
}

export function Tag({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("inline-flex items-center rounded-md bg-primary/10 text-primary px-1.5 py-0.5 text-2xs", className)}>{children}</span>;
}

export function OriginBadge({ origin, className }: { origin: Origin | null | undefined; className?: string }) {
  if (!origin) return null;
  return origin === "demo" ? (
    <span title="Simulated demonstration data" className={cn("inline-flex items-center gap-1 rounded-md border border-accent/40 bg-accent/10 text-accent px-1.5 py-0.5 text-2xs font-medium", className)}>
      Demo data
    </span>
  ) : (
    <span title="Data from your network" className={cn("inline-flex items-center gap-1 rounded-md border border-success/40 bg-success/10 text-success px-1.5 py-0.5 text-2xs font-medium", className)}>
      Live
    </span>
  );
}

/* ------------------------------------------------------------------ States */
export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-lg bg-primary/10", className)} />;
}

export function EmptyState({ icon, title, body, action }: { icon?: ReactNode; title: string; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center text-center px-6 py-10 gap-2">
      {icon && <div className="text-primary/70 mb-1">{icon}</div>}
      <p className="text-sm font-medium text-ink">{title}</p>
      {body && <p className="text-xs text-muted max-w-[46ch]">{body}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry, compact }: { error: { message: string; status?: number } | null; onRetry?: () => void; compact?: boolean }) {
  if (!error) return null;
  return (
    <div role="alert" className={cn("flex items-start gap-3 rounded-xl border border-danger/30 bg-danger/8 text-sm", compact ? "p-3" : "p-4 m-4")}>
      <AlertTriangle className="h-4 w-4 text-danger mt-0.5 shrink-0" />
      <div className="flex-1 min-w-0">
        <p className="text-ink font-medium">{error.status === 403 ? "Not allowed" : error.status === 409 ? "Not available in this mode" : "Could not load data"}</p>
        <p className="text-muted text-xs mt-0.5 break-words">{error.message}</p>
      </div>
      {onRetry && (
        <Button size="sm" variant="ghost" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </Button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ Tabs */
export function Tabs<T extends string>({ value, onChange, items, className }: { value: T; onChange: (v: T) => void; items: { value: T; label: ReactNode }[]; className?: string }) {
  return (
    <div role="tablist" className={cn("inline-flex rounded-xl bg-raised/80 border hairline p-0.5", className)}>
      {items.map((it) => (
        <button key={it.value} role="tab" aria-selected={value === it.value} onClick={() => onChange(it.value)}
          className={cn("h-7 px-3 rounded-[10px] text-xs transition-colors", value === it.value ? "bg-primary text-white shadow-glow" : "text-muted hover:text-ink")}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ Score ring */
export function ScoreRing({ value, size = 64, label }: { value: number | null; size?: number; label?: string }) {
  const r = size / 2 - 5;
  const c = 2 * Math.PI * r;
  const v = value ?? 0;
  const color = v >= 75 ? "rgb(var(--success))" : v >= 50 ? "rgb(var(--warning))" : "rgb(var(--danger))";
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgb(var(--line) / 0.15)" strokeWidth={5} fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth={5} fill="none" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c - (c * v) / 100} style={{ transition: "stroke-dashoffset 600ms ease" }} />
      </svg>
      <span className="absolute text-sm font-semibold text-ink">{value == null ? "—" : Math.round(v)}</span>
      {label && <span className="sr-only">{label}</span>}
    </div>
  );
}
