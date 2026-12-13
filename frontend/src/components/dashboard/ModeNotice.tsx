import { FlaskConical } from "lucide-react";
import { useUI } from "@/stores/ui";

/** Explains why an active operation is disabled in Demo Mode. */
export function DemoNotice({ action }: { action: string }) {
  const mode = useUI((s) => s.mode);
  if (mode !== "demo") return null;
  return (
    <div className="flex items-start gap-3 rounded-xl border border-accent/30 bg-accent/8 px-4 py-3 text-xs text-ink">
      <FlaskConical className="h-4 w-4 text-accent mt-0.5 shrink-0" />
      <p>You are viewing simulated Demo Mode data. {action} touches real systems, so it only runs in Live Mode, against targets in the authorized allowlist. Switch with the Demo / Live control in the top bar.</p>
    </div>
  );
}
