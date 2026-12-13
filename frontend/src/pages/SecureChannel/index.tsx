import { KeyRound, Lock, Send, Terminal } from "lucide-react";
import { useEffect, useState } from "react";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, Field, Input, PageHeader, Panel, PanelHeader } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { cn, dateTime, timeAgo } from "@/utils/format";
import { deriveRoomKey, open, seal, type RoomKey } from "@/utils/e2e";

const ROOM = "soc";

function AnalystChat() {
  const toast = useUI((s) => s.toast);
  const can = useAuth((s) => s.can("operate"));
  const me = useAuth((s) => s.user?.email);
  const { data } = useApi<any[]>(`/channel/messages?room=${ROOM}`, { live: ["channel"] });
  const [pass, setPass] = useState("");
  const [key, setKey] = useState<RoomKey | null>(null);
  const [plain, setPlain] = useState<Record<number, string | null>>({});
  const [text, setText] = useState("");
  const [deriving, setDeriving] = useState(false);
  useEffect(() => {
    if (!key || !data) return;
    Promise.all(data.map(async (m) => [m.id, await open(key, m, ROOM)] as const)).then((r) => setPlain(Object.fromEntries(r)));
  }, [key, data]);
  const unlock = async () => {
    if (pass.length < 8) return toast("error", "Use a passphrase of at least 8 characters, shared out of band.");
    setDeriving(true);
    try { setKey(await deriveRoomKey(pass, ROOM)); } finally { setDeriving(false); }
  };
  const send = async () => {
    if (!key || !text.trim()) return;
    try { await api("/channel/messages", { method: "POST", json: { room: ROOM, ...(await seal(key, text, ROOM)) } }); setText(""); }
    catch (e: any) { toast("error", e.message); }
  };
  return (
    <Panel className="flex flex-col min-h-[480px]">
      <PanelHeader title="Analyst channel (end-to-end encrypted)" sub="Messages are encrypted in your browser with AES-256-GCM. The server stores ciphertext only and cannot read them." />
      {!key ? (
        <div className="px-5 pb-5 flex flex-col gap-3 max-w-md">
          <Field label="Room passphrase" hint="Shared with your team through another channel. It never leaves this browser.">
            <Input type="password" value={pass} onChange={(e) => setPass(e.target.value)} onKeyDown={(e) => e.key === "Enter" && unlock()} />
          </Field>
          <Button variant="primary" onClick={unlock} loading={deriving}><KeyRound className="h-4 w-4" />Unlock room</Button>
          <p className="text-2xs text-muted">{data?.length ?? 0} encrypted message(s) stored on the server for this room.</p>
        </div>
      ) : (
        <>
          <div className="px-5 text-2xs text-muted mb-2">Key fingerprint <span className="data text-ink">{key.id}</span>. Messages encrypted under a different passphrase stay unreadable.</div>
          <ul className="flex-1 overflow-auto scroll-thin px-5 flex flex-col gap-2 max-h-[420px]">
            {data?.map((m) => {
              const p = plain[m.id];
              const mine = m.sender === me;
              return (
                <li key={m.id} className={cn("max-w-[80%] rounded-2xl px-3 py-2 text-sm", mine ? "self-end bg-primary text-white rounded-br-md" : "bg-raised/80 border hairline rounded-bl-md")}>
                  {p != null ? p : <span className="italic opacity-70 flex items-center gap-1"><Lock className="h-3 w-3" />Encrypted with another key</span>}
                  <p className={cn("text-[10px] mt-1", mine ? "text-white/70" : "text-muted")}>{m.sender} · {timeAgo(m.ts)}</p>
                </li>
              );
            })}
            {!data?.length && <EmptyState title="No messages yet" />}
          </ul>
          <form onSubmit={(e) => { e.preventDefault(); send(); }} className="p-4 flex gap-2 border-t hairline mt-3">
            <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="Encrypted message" disabled={!can} />
            <Button type="submit" variant="primary" size="icon" disabled={!can} aria-label="Send"><Send className="h-4 w-4" /></Button>
          </form>
        </>
      )}
    </Panel>
  );
}

export default function SecureChannel() {
  const identity = useApi<any>("/sensor/identity");
  const sessions = useApi<any[]>("/sensor/sessions", { poll: 15000 });
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Secure channel" sub="Encrypted transport between capture sensors and the platform (X25519 key agreement, HKDF-SHA256, AES-256-GCM with replay protection), and an end-to-end encrypted analyst channel." />
      <div className="grid xl:grid-cols-[1fr_1fr] gap-3">
        <Panel>
          <PanelHeader title="Server identity" sub="Pin this fingerprint in the sensor to prevent man-in-the-middle attacks." />
          <div className="px-5 pb-5 text-xs flex flex-col gap-2">
            <p><span className="text-muted">Algorithm:</span> {identity.data?.algorithm}</p>
            <p><span className="text-muted">Fingerprint:</span> <span className="data text-ink">{identity.data?.fingerprint}</span></p>
            <div className="rounded-xl bg-raised/70 border hairline p-3 data text-2xs text-ink/90 whitespace-pre-wrap break-all">
              <span className="flex items-center gap-1.5 text-muted mb-1"><Terminal className="h-3.5 w-3.5" />Run the sensor (Administrator / root)</span>
              {`python sensor/nexus_sensor.py --server http://<backend>:8000 \\\n  --token $SENSOR_TOKEN --interface <iface> \\\n  --server-fingerprint ${identity.data?.fingerprint ?? "<fingerprint>"}`}
            </div>
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="Sensor sessions" />
          <DataTable dense rows={sessions.data ?? []} rowKey={(s) => s.session_id} empty={<EmptyState title="No sensor has connected" body="Start the sensor agent on a machine that can see the traffic you want to monitor." />} columns={[
            { key: "n", header: "Sensor", render: (s) => <span className="text-ink">{s.sensor_name}</span> },
            { key: "f", header: "Peer key", render: (s) => <span className="data text-2xs text-muted">{s.peer_fingerprint.slice(0, 12)}…</span> },
            { key: "m", header: "Messages", render: (s) => <span className="data">{s.messages}</span> },
            { key: "e", header: "Established", render: (s) => <span className="text-xs text-muted">{dateTime(s.established_at)}</span> },
            { key: "l", header: "Last seen", render: (s) => <span className="text-xs text-muted">{timeAgo(s.last_seen)}</span> },
          ]} />
        </Panel>
      </div>
      <AnalystChat />
    </div>
  );
}
