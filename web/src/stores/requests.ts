import { createSignal } from "solid-js";

// Types
export interface RecordSummary {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  host: string;
  path: string;
  status: number;
  duration: number;
  bodySize: number;
  respSize: number;
  error?: string;
}

export interface RequestRecord extends RecordSummary {
  headers: { [key: string]: string };
  body?: string;
  response?: {
    status: number;
    statusText: string;
    headers: { [key: string]: string };
    body?: string;
    bodySize: number;
  };
}

export interface Stats {
  count: number;
  capacity: number;
  enabled: boolean;
  wsClients?: number;
}

export interface ReplayResult {
  success: boolean;
  status?: number;
  error?: string;
}

// WebSocket message types
interface WSMessage {
  type: string;
  payload?: unknown;
}

const MAX_DISPLAY_RECORDS = 1000;
const BASE_RECONNECT_DELAY_MS = 1000;
const MAX_RECONNECT_DELAY_MS = 30_000;

// Store
const [records, setRecords] = createSignal<RecordSummary[]>([]);
const [selectedId, setSelectedId] = createSignal<string | null>(null);
const [selectedRecord, setSelectedRecord] = createSignal<RequestRecord | null>(null);
const [stats, setStats] = createSignal<Stats>({ count: 0, capacity: 1000, enabled: true });
const [connected, setConnected] = createSignal(false);
const [isPaused, setIsPaused] = createSignal(false);

let ws: WebSocket | null = null;
let reconnectTimer: number | null = null;
let reconnectAttempt = 0;
let disposed = false;
let detailRequestSeq = 0;

function scheduleReconnect() {
  if (disposed) return;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  const delay = Math.min(
    BASE_RECONNECT_DELAY_MS * Math.pow(2, reconnectAttempt),
    MAX_RECONNECT_DELAY_MS
  );
  reconnectAttempt++;
  reconnectTimer = window.setTimeout(connectWebSocket, delay);
}

// WebSocket connection
function connectWebSocket() {
  if (disposed) return;
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${protocol}//${window.location.host}/api/inspector/ws`;

  try {
    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
      if (disposed) {
        ws?.close();
        return;
      }
      reconnectAttempt = 0;
      setConnected(true);
      // Subscribe to get initial data
      ws?.send(JSON.stringify({ type: "subscribe" }));
    };

    ws.onclose = () => {
      setConnected(false);
      ws = null;
      scheduleReconnect();
    };

    ws.onerror = () => {
      ws?.close();
    };

    ws.onmessage = (event) => {
      try {
        const msg: WSMessage = JSON.parse(event.data);
        handleMessage(msg);
      } catch {
        console.error("Failed to parse WebSocket message");
      }
    };
  } catch {
    console.error("Failed to create WebSocket");
    scheduleReconnect();
  }
}

function mergeRecords(existing: RecordSummary[], incoming: RecordSummary[]): RecordSummary[] {
  const seen = new Set<string>();
  const merged: RecordSummary[] = [];
  for (const r of [...incoming, ...existing]) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    merged.push(r);
  }
  merged.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  return merged.slice(0, MAX_DISPLAY_RECORDS);
}

function handleMessage(msg: WSMessage) {
  switch (msg.type) {
    case "record": {
      const record = msg.payload as RecordSummary;
      setStats((prev) => ({
        ...prev,
        count: Math.min(prev.count + 1, prev.capacity || MAX_DISPLAY_RECORDS),
      }));
      if (!isPaused()) {
        setRecords((prev) => {
          if (prev.some((r) => r.id === record.id)) return prev;
          return [record, ...prev].slice(0, MAX_DISPLAY_RECORDS);
        });
      }
      break;
    }

    case "record_list": {
      const list = msg.payload as RecordSummary[] | null;
      if (list) {
        setRecords((prev) => (prev.length === 0 ? list : mergeRecords(prev, list)));
      }
      break;
    }

    case "stats":
      setStats(msg.payload as Stats);
      break;

    case "clear":
      setRecords([]);
      setSelectedId(null);
      setSelectedRecord(null);
      setStats((prev) => ({ ...prev, count: 0 }));
      break;
  }
}

// Actions
export function initStore(): () => void {
  disposed = false;
  reconnectAttempt = 0;
  connectWebSocket();

  return () => {
    disposed = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (ws) {
      ws.close();
      ws = null;
    }
  };
}

export async function fetchRecordDetail(id: string) {
  const seq = ++detailRequestSeq;
  try {
    const resp = await fetch(`/api/inspector/records/${encodeURIComponent(id)}`);
    if (!resp.ok) return;
    const record: RequestRecord = await resp.json();
    // Ignore stale responses if the user selected another record meanwhile.
    if (seq === detailRequestSeq && selectedId() === id) {
      setSelectedRecord(record);
    }
  } catch (e) {
    console.error("Failed to fetch record detail:", e);
  }
}

export function selectRecord(id: string | null) {
  setSelectedId(id);
  setSelectedRecord(null);
  if (id) {
    fetchRecordDetail(id);
  } else {
    detailRequestSeq++;
  }
}

export async function clearRecords() {
  try {
    const resp = await fetch("/api/inspector/clear", { method: "POST" });
    if (resp.ok) {
      setRecords([]);
      setSelectedId(null);
      setSelectedRecord(null);
      setStats((prev) => ({ ...prev, count: 0 }));
    }
  } catch (e) {
    console.error("Failed to clear records:", e);
  }
}

export async function toggleCapture() {
  try {
    const resp = await fetch("/api/inspector/toggle", { method: "POST" });
    if (resp.ok) {
      const data = await resp.json();
      setStats((prev) => ({ ...prev, enabled: data.enabled }));
    }
  } catch (e) {
    console.error("Failed to toggle capture:", e);
  }
}

export async function replayRecord(id: string): Promise<ReplayResult> {
  try {
    const resp = await fetch(`/api/inspector/records/${encodeURIComponent(id)}/replay`, {
      method: "POST",
    });
    const contentType = resp.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      const data = await resp.json();
      return {
        success: Boolean(data.success),
        status: data.status,
        error: data.error,
      };
    }
    const text = await resp.text();
    return {
      success: resp.ok,
      status: resp.status,
      error: resp.ok ? undefined : text.trim() || `HTTP ${resp.status}`,
    };
  } catch (e) {
    return {
      success: false,
      error: e instanceof Error ? e.message : "Replay failed",
    };
  }
}

export function togglePause() {
  setIsPaused((prev) => !prev);
}

// Computed/derived
export function useRecords() {
  return records;
}

export function useSelectedId() {
  return selectedId;
}

export function useSelectedRecord() {
  return selectedRecord;
}

export function useStats() {
  return stats;
}

export function useConnected() {
  return connected;
}

export function useIsPaused() {
  return isPaused;
}

// Utility functions
export function formatDuration(ns: number): string {
  if (ns < 1000000) {
    return `${(ns / 1000).toFixed(0)}µs`;
  }
  if (ns < 1000000000) {
    return `${(ns / 1000000).toFixed(0)}ms`;
  }
  return `${(ns / 1000000000).toFixed(2)}s`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function getMethodColor(method: string): string {
  const colors: Record<string, string> = {
    GET: "text-[var(--color-accent-green)]",
    POST: "text-[var(--color-accent-blue)]",
    PUT: "text-[var(--color-accent-yellow)]",
    PATCH: "text-[var(--color-accent-orange)]",
    DELETE: "text-[var(--color-accent-red)]",
    OPTIONS: "text-[var(--color-accent-purple)]",
    HEAD: "text-[var(--color-text-muted)]",
  };
  return colors[method] || "text-[var(--color-text-secondary)]";
}

export function getStatusColor(status: number): string {
  if (status >= 500) return "bg-[var(--color-accent-red)]";
  if (status >= 400) return "bg-[var(--color-accent-yellow)]";
  if (status >= 300) return "bg-[var(--color-accent-purple)]";
  if (status >= 200) return "bg-[var(--color-accent-green)]";
  return "bg-[var(--color-text-muted)]";
}
