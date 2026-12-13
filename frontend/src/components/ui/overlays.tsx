import * as RD from "@radix-ui/react-dialog";
import { AnimatePresence, motion } from "framer-motion";
import { CheckCircle2, Info, X, XCircle } from "lucide-react";
import type { ReactNode } from "react";
import { useUI } from "@/stores/ui";
import { cn } from "@/utils/format";

export function Dialog({ open, onOpenChange, title, description, children, wide }: {
  open: boolean; onOpenChange: (v: boolean) => void; title: string; description?: string; children: ReactNode; wide?: boolean;
}) {
  return (
    <RD.Root open={open} onOpenChange={onOpenChange}>
      <RD.Portal>
        <RD.Overlay className="fixed inset-0 z-50 bg-black/45 backdrop-blur-sm data-[state=open]:animate-in" />
        <RD.Content className={cn("fixed left-1/2 top-1/2 z-50 -translate-x-1/2 -translate-y-1/2 w-[calc(100vw-2rem)] max-h-[85vh] overflow-auto scroll-thin panel p-5 focus:outline-none", wide ? "max-w-3xl" : "max-w-lg")}>
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <RD.Title className="text-lg font-medium text-ink">{title}</RD.Title>
              {description && <RD.Description className="text-xs text-muted mt-1">{description}</RD.Description>}
            </div>
            <RD.Close className="text-muted hover:text-ink rounded-lg p-1" aria-label="Close"><X className="h-4 w-4" /></RD.Close>
          </div>
          {children}
        </RD.Content>
      </RD.Portal>
    </RD.Root>
  );
}

export function Drawer({ open, onClose, title, children, width = 460 }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; width?: number }) {
  return (
    <AnimatePresence>
      {open && (
        <motion.aside
          initial={{ x: 24, opacity: 0 }} animate={{ x: 0, opacity: 1 }} exit={{ x: 24, opacity: 0 }} transition={{ duration: 0.18, ease: "easeOut" }}
          className="fixed right-3 top-3 bottom-3 z-40 panel flex flex-col max-w-[calc(100vw-1.5rem)]" style={{ width }}
          role="dialog" aria-label={typeof title === "string" ? title : "Details"}>
          <div className="flex items-center justify-between gap-3 px-5 py-4 border-b hairline">
            <div className="min-w-0 text-base font-medium text-ink truncate">{title}</div>
            <button onClick={onClose} className="text-muted hover:text-ink rounded-lg p-1" aria-label="Close panel"><X className="h-4 w-4" /></button>
          </div>
          <div className="flex-1 overflow-auto scroll-thin">{children}</div>
        </motion.aside>
      )}
    </AnimatePresence>
  );
}

export function Toaster() {
  const { toasts, dismiss } = useUI();
  const icon = { success: <CheckCircle2 className="h-4 w-4 text-success" />, error: <XCircle className="h-4 w-4 text-danger" />, info: <Info className="h-4 w-4 text-secondary" /> };
  return (
    <div className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 w-[360px] max-w-[calc(100vw-2rem)]" aria-live="polite">
      <AnimatePresence>
        {toasts.map((t) => (
          <motion.div key={t.id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }}
            className="panel px-4 py-3 flex items-start gap-3 text-sm">
            {icon[t.tone]}
            <p className="flex-1 text-ink">{t.text}</p>
            <button onClick={() => dismiss(t.id)} className="text-muted hover:text-ink" aria-label="Dismiss"><X className="h-3.5 w-3.5" /></button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}
