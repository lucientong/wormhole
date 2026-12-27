import { Component, For, createMemo, createSignal } from "solid-js";
import {
  useRecords,
  useSelectedId,
  selectRecord,
  formatDuration,
  formatBytes,
  getMethodColor,
  RecordSummary,
} from "../stores/requests";
import StatusBadge from "./StatusBadge";

const METHODS = ["ALL", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];
const STATUS_FILTERS = ["ALL", "2xx", "3xx", "4xx", "5xx", "ERR"];

const RequestList: Component = () => {
  const records = useRecords();
  const selectedId = useSelectedId();

  const [query, setQuery] = createSignal("");
  const [methodFilter, setMethodFilter] = createSignal("ALL");
  const [statusFilter, setStatusFilter] = createSignal("ALL");

  const extractPath = (url: string) => {
    try {
      const u = new URL(url, "http://localhost");
      return u.pathname + u.search;
    } catch {
      return url;
    }
  };

  const filteredRecords = createMemo(() => {
    const q = query().trim().toLowerCase();
    const method = methodFilter();
    const status = statusFilter();

    return records().filter((r) => {
      if (method !== "ALL" && r.method.toUpperCase() !== method) {
        return false;
      }
      if (status === "ERR") {
        if (!r.error && r.status < 400) return false;
      } else if (status !== "ALL") {
        const prefix = Number(status[0]);
        if (Math.floor(r.status / 100) !== prefix) return false;
      }
      if (q) {
        const hay = `${r.method} ${r.status} ${r.host} ${r.path} ${r.url}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  return (
    <div class="flex flex-col h-full overflow-hidden">
      {/* Filter toolbar */}
      <div class="flex items-center gap-1.5 p-2 border-b border-[var(--color-border-default)] bg-[var(--color-bg-secondary)]">
        <input
          type="search"
          value={query()}
          onInput={(e) => setQuery(e.currentTarget.value)}
          placeholder="Filter path, host, method, status..."
          class="flex-1 min-w-0 px-2 py-1 text-[12px] rounded border border-[var(--color-border-default)] bg-[var(--color-bg-primary)] text-[var(--color-text-primary)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent-blue)]"
        />
        <select
          aria-label="Filter by HTTP method"
          value={methodFilter()}
          onChange={(e) => setMethodFilter(e.currentTarget.value)}
          class="px-1.5 py-1 text-[11px] rounded border border-[var(--color-border-default)] bg-[var(--color-bg-primary)] text-[var(--color-text-primary)] focus:outline-none focus:border-[var(--color-accent-blue)]"
        >
          <For each={METHODS}>{(m) => <option value={m}>{m}</option>}</For>
        </select>
        <select
          aria-label="Filter by status code"
          value={statusFilter()}
          onChange={(e) => setStatusFilter(e.currentTarget.value)}
          class="px-1.5 py-1 text-[11px] rounded border border-[var(--color-border-default)] bg-[var(--color-bg-primary)] text-[var(--color-text-primary)] focus:outline-none focus:border-[var(--color-accent-blue)]"
        >
          <For each={STATUS_FILTERS}>{(s) => <option value={s}>{s}</option>}</For>
        </select>
      </div>

      {/* Header */}
      <div class="flex items-center h-8 px-3 border-b border-[var(--color-border-default)] bg-[var(--color-bg-tertiary)] text-[11px] font-medium text-[var(--color-text-muted)] uppercase tracking-wide">
        <div class="w-12">Status</div>
        <div class="w-16">Method</div>
        <div class="flex-1 min-w-0">Path</div>
        <div class="w-16 text-right">Time</div>
        <div class="w-16 text-right">Size</div>
      </div>

      {/* List */}
      <div class="flex-1 overflow-y-auto">
        <For
          each={filteredRecords()}
          fallback={
            <div class="flex items-center justify-center h-full text-[var(--color-text-muted)] text-sm">
              <div class="text-center">
                <div class="text-2xl mb-2">🕳️</div>
                <div>
                  {records().length === 0
                    ? "No requests captured yet"
                    : "No requests match current filter"}
                </div>
                <div class="text-xs mt-1">
                  {records().length === 0
                    ? "Requests will appear here as they flow through the tunnel"
                    : "Try clearing the search or filter criteria"}
                </div>
              </div>
            </div>
          }
        >
          {(record) => (
            <RequestRow
              record={record}
              isSelected={selectedId() === record.id}
              onClick={() => selectRecord(record.id)}
              extractPath={extractPath}
            />
          )}
        </For>
      </div>
    </div>
  );
};

interface RequestRowProps {
  record: RecordSummary;
  isSelected: boolean;
  onClick: () => void;
  extractPath: (url: string) => string;
}

const RequestRow: Component<RequestRowProps> = (props) => {
  const path = createMemo(() => props.extractPath(props.record.url));

  return (
    <button
      type="button"
      class={`flex items-center w-full h-7 px-3 text-left text-[12px] border-b border-[var(--color-border-default)] transition-colors duration-75 hover:bg-[var(--color-bg-tertiary)] focus:outline-none focus:bg-[var(--color-bg-tertiary)] ${
        props.isSelected
          ? "bg-[var(--color-accent-blue)]/15 border-l-2 border-l-[var(--color-accent-blue)]"
          : ""
      }`}
      onClick={props.onClick}
    >
      <div class="w-12">
        <StatusBadge status={props.record.status} error={props.record.error} />
      </div>
      <div class={`w-16 font-mono font-medium ${getMethodColor(props.record.method)}`}>
        {props.record.method}
      </div>
      <div class="flex-1 min-w-0 truncate text-[var(--color-text-primary)] font-mono">
        {path()}
      </div>
      <div class="w-16 text-right text-[var(--color-text-secondary)] font-mono tabular-nums">
        {formatDuration(props.record.duration)}
      </div>
      <div class="w-16 text-right text-[var(--color-text-muted)] font-mono tabular-nums">
        {formatBytes(props.record.respSize || props.record.bodySize)}
      </div>
    </button>
  );
};

export default RequestList;
