import { Bot, Send } from "lucide-react";
import { useRef, useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { Drawer } from "@/components/ui/overlays";
import { Button } from "@/components/ui/primitives";
import { api } from "@/services/api";
import { useUI } from "@/stores/ui";

interface Answer { answer: string; references: { type: string; id: number; label: string }[]; uncertainty: string; provider: string; intent: string | null; origin: string }
interface Msg { role: "user" | "assistant"; text: string; meta?: Answer; error?: boolean }

const SUGGESTIONS = ["What should I investigate first?", "Which assets have the highest risk?", "Summarize the latest network anomalies.",
  "Why is 10.10.3.40 suspicious?", "Explain the latest security audit.", "What caused the most severe incident?"];

/** Minimal, safe markdown: **bold**, _italic_, lists, line breaks. No HTML injection. */
function Md({ text }: { text: string }) {
  return (
    <div className="flex flex-col gap-1">
      {text.split("\n").map((line, i) => {
        const isItem = /^-\s/.test(line);
        const parts = line.replace(/^(-)\s/, "").split(/(\*\*[^*]+\*\*|_[^_]+_)/g).map((p, j) =>
          p.startsWith("**") ? <strong key={j} className="text-ink font-medium">{p.slice(2, -2)}</strong> :
          p.startsWith("_") && p.endsWith("_") && p.length > 2 ? <em key={j} className="text-muted">{p.slice(1, -1)}</em> : <span key={j}>{p}</span>);
        if (!line.trim()) return <div key={i} className="h-1" />;
        return <p key={i} className={isItem ? "pl-3 relative before:content-['•'] before:absolute before:left-0 before:text-primary" : ""}>{parts}</p>;
      })}
    </div>
  );
}

const REF_PATH: Record<string, (id: number) => string> = {
  incident: (id) => `/incidents/${id}`, asset: (id) => `/assets?focus=${id}`, audit: (id) => `/audits?focus=${id}`, alert: () => "/incidents",
};

export function AssistantPanel() {
  const { assistantOpen, setAssistant } = useUI();
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ behavior: "smooth" }); }, [msgs]);
  const ask = async (question: string) => {
    if (!question.trim() || busy) return;
    setMsgs((m) => [...m, { role: "user", text: question }]);
    setQ("");
    setBusy(true);
    try {
      const a = await api<Answer>("/assistant/ask", { method: "POST", json: { question } });
      setMsgs((m) => [...m, { role: "assistant", text: a.answer, meta: a }]);
    } catch (e: any) {
      setMsgs((m) => [...m, { role: "assistant", text: e.message, error: true }]);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Drawer open={assistantOpen} onClose={() => setAssistant(false)} width={480}
      title={<span className="flex items-center gap-2"><Bot className="h-4 w-4 text-accent" /> Security assistant</span>}>
      <div className="flex flex-col h-full">
        <div className="flex-1 px-5 py-4 flex flex-col gap-4">
          {!msgs.length && (
            <div className="text-sm text-muted">
              <p className="mb-3">Answers come only from NEXUS data in the current mode, with references. The assistant cannot run scans or change anything.</p>
              <div className="flex flex-col gap-1.5">
                {SUGGESTIONS.map((s) => (
                  <button key={s} onClick={() => ask(s)} className="text-left text-sm text-ink rounded-lg border hairline px-3 py-2 hover:bg-primary/8">{s}</button>
                ))}
              </div>
            </div>
          )}
          {msgs.map((m, i) => m.role === "user" ? (
            <div key={i} className="self-end max-w-[85%] rounded-2xl rounded-br-md bg-primary text-white px-3.5 py-2 text-sm">{m.text}</div>
          ) : (
            <div key={i} className={`max-w-[95%] rounded-2xl rounded-bl-md border hairline px-3.5 py-3 text-sm ${m.error ? "bg-danger/8 text-danger" : "bg-raised/70 text-ink/90"}`}>
              <Md text={m.text} />
              {m.meta && (
                <div className="mt-3 pt-2.5 border-t hairline flex flex-col gap-2">
                  {m.meta.references.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {m.meta.references.slice(0, 8).map((r, j) => (
                        <Link key={j} to={REF_PATH[r.type]?.(r.id) ?? "/"} onClick={() => setAssistant(false)}
                          className="text-2xs rounded-md bg-primary/10 text-primary px-1.5 py-0.5 hover:bg-primary/20">{r.type}: {r.label}</Link>
                      ))}
                    </div>
                  )}
                  <p className="text-2xs text-muted">Uncertainty: {m.meta.uncertainty}</p>
                  <p className="text-2xs text-muted/70">Source: {m.meta.provider} · {m.meta.origin} data</p>
                </div>
              )}
            </div>
          ))}
          {busy && <div className="text-xs text-muted">Retrieving platform data…</div>}
          <div ref={end} />
        </div>
        <form onSubmit={(e) => { e.preventDefault(); ask(q); }} className="sticky bottom-0 border-t hairline p-3 flex gap-2 bg-surface/90 backdrop-blur">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask about an asset, alert or incident…" aria-label="Question"
            className="flex-1 h-10 rounded-xl bg-raised/70 border hairline px-3 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-secondary/50" />
          <Button type="submit" variant="primary" size="icon" loading={busy} aria-label="Send"><Send className="h-4 w-4" /></Button>
        </form>
      </div>
    </Drawer>
  );
}
