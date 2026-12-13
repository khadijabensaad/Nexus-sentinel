/**
 * Browser-side end-to-end encryption for the analyst channel.
 * Room key = PBKDF2-SHA256(passphrase, salt="nexus-room:"+room, 210k iterations) → AES-256-GCM.
 * The server only ever receives ciphertext, nonce and a key fingerprint (never the key or passphrase).
 */
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export interface RoomKey { key: CryptoKey; id: string }

export async function deriveRoomKey(passphrase: string, room: string): Promise<RoomKey> {
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(`nexus-room:${room}`), iterations: 210_000 }, base, 256);
  const key = await crypto.subtle.importKey("raw", bits, "AES-GCM", false, ["encrypt", "decrypt"]);
  const fp = await crypto.subtle.digest("SHA-256", new Uint8Array([...new Uint8Array(bits), ...enc.encode("fingerprint")]));
  return { key, id: Array.from(new Uint8Array(fp).slice(0, 8)).map((x) => x.toString(16).padStart(2, "0")).join("") };
}

export async function seal(k: RoomKey, text: string, room: string) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode(room) }, k.key, enc.encode(text));
  return { nonce_b64: b64(nonce), ciphertext_b64: b64(ct), key_id: k.id };
}

export async function open(k: RoomKey, m: { nonce_b64: string; ciphertext_b64: string; key_id: string }, room: string): Promise<string | null> {
  if (m.key_id !== k.id) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(m.nonce_b64), additionalData: enc.encode(room) }, k.key, unb64(m.ciphertext_b64));
    return dec.decode(pt);
  } catch {
    return null;
  }
}
