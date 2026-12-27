import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

type Handler = (payload: unknown) => void;

// Subscribe before React mounts. A listener round trip per tab can otherwise miss
// the first prompt between history replay and pane mount.
const listeners = new Map<string, Set<Handler>>();

function publish(channel: string, payload: unknown): void {
  listeners.get(channel)?.forEach((handler) => handler(payload));
}

// The host sends more terminal output only after earlier batches were handled.
// Waiting for a frame lets xterm.js draw in between. A hidden page has no frames.
function acknowledge(payload: { connectionId: string }): void {
  const answer = () => { void request('terminal:ack', payload.connectionId).catch(() => undefined); };
  if (document.hidden) answer();
  else requestAnimationFrame(answer);
}

export const ready = Promise.all([
  'terminal:data', 'terminal:error', 'terminal:status',
  'window:maximized-changed', 'sftp:progress', 'bulk:job-update', 'ai:stream', 'update:progress'
].map((channel) => listen(channel, (event) => {
  publish(channel, event.payload);
  if (channel === 'terminal:data') acknowledge(event.payload as { connectionId: string });
})));

export async function request<T>(channel: string, payload?: unknown): Promise<T> {
  try {
    return await invoke<T>('shellx', { channel, payload: payload ?? null });
  } catch (error) {
    throw new Error(String(error));
  }
}

// Pictures come as bytes from a command of their own, because JSON would be far too slow.
export async function frame(connectionId: string, viewer: string): Promise<ArrayBuffer> {
  try {
    return await invoke<ArrayBuffer>('screen', { connectionId, viewer });
  } catch (error) {
    throw new Error(String(error));
  }
}

// The host may bring settings, snippets and history of ShellX 0.1 along. They
// must be in place before the page reads them for the first time.
export async function beginUpgrade(): Promise<void> {
  const saved = await request<Record<string, string> | null>('upgrade:begin');
  for (const [key, value] of Object.entries(saved ?? {})) localStorage.setItem(key, value);
}

// Sends run one after another per connection, so paste and keystrokes keep their order.
const pending = new Map<string, Promise<void>>();

export function send<T extends { connectionId: string }>(channel: string, payload: T): void {
  const id = payload.connectionId;
  const sent = (pending.get(id) ?? Promise.resolve())
    .then(() => request<void>(channel, payload))
    .catch((error: Error) => publish('terminal:error', { connectionId: id, message: error.message }))
    .finally(() => {
      if (pending.get(id) === sent) pending.delete(id);
    });
  pending.set(id, sent);
}

export function subscribe<T>(channel: string, callback: (event: T) => void): () => void {
  // A wrapper of its own, so the same callback can be registered twice.
  const handler: Handler = (payload) => callback(payload as T);
  if (!listeners.has(channel)) listeners.set(channel, new Set());
  listeners.get(channel)!.add(handler);
  return () => { listeners.get(channel)?.delete(handler); };
}
