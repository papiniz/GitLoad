type Pending = {
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
};

type EventHandler = (data: unknown) => void;

interface WebView2Bridge {
  postMessage: (msg: unknown) => void;
  postMessageWithAdditionalObjects?: (msg: unknown, objs: ArrayLike<File>) => void;
  addEventListener: (type: 'message', cb: (ev: { data: unknown }) => void) => void;
}

declare global {
  interface Window {
    chrome?: { webview?: WebView2Bridge };
  }
}

const pending = new Map<string, Pending>();
const listeners = new Map<string, Set<EventHandler>>();
let seq = 1;
let wired = false;

function ensureWired() {
  if (wired) return;
  wired = true;
  const wv = window.chrome?.webview;
  if (!wv) return;
  wv.addEventListener('message', (ev) => {
    const msg = typeof ev.data === 'string' ? JSON.parse(ev.data) : (ev.data as Record<string, unknown>);
    if (!msg) return;
    if (msg.type === 'response') {
      const id = String(msg.id ?? '');
      const p = pending.get(id);
      if (!p) return;
      pending.delete(id);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new Error(String(msg.error ?? 'Unknown error')));
    } else if (msg.type === 'event') {
      const name = String(msg.event ?? '');
      const set = listeners.get(name);
      if (set) set.forEach((fn) => fn(msg.data));
    }
  });
}

export function rpc<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  ensureWired();
  const wv = window.chrome?.webview;
  if (!wv) {
    return Promise.reject(new Error('GitLoad native WebView2 bridge is not available.'));
  }
  const id = `rpc_${seq++}`;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    wv.postMessage({ id, method, params });
  });
}

export function onEvent(eventName: string, handler: EventHandler): () => void {
  ensureWired();
  let set = listeners.get(eventName);
  if (!set) {
    set = new Set();
    listeners.set(eventName, set);
  }
  set.add(handler);
  return () => {
    set?.delete(handler);
  };
}

export function sendDroppedFiles(files: FileList) {
  ensureWired();
  const wv = window.chrome?.webview;
  if (wv?.postMessageWithAdditionalObjects) {
    wv.postMessageWithAdditionalObjects({ type: 'dropped_files' }, files);
  }
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
